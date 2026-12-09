"""Turn findings into a migration plan and check it against the chip's budget."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pqcfit.data import ALGOS, CHIPS, KEM_LADDER, LINKS, LMS, SIG_LADDER, Chip, Link, estimate_ms

# Recommendation order: NIST level 3 is the common default (what TLS stacks and
# esp-pqc ship), fall back to level 1/2 if it does not fit. Level 5 is shown
# for reference and required only in CNSA 2.0 mode.
KEM_PREFERENCE = ["ML-KEM-768", "ML-KEM-512"]
SIG_PREFERENCE = ["ML-DSA-65", "ML-DSA-44"]
from pqcfit.rules import FAMILIES
from pqcfit.scan import Finding, ScanResult

TIGHT_FRACTION = 0.7  # using more than 70% of the RAM budget counts as tight


@dataclass
class Need:
    """One post-quantum capability the firmware needs, e.g. 'verify signatures'."""

    key: str  # "kex" | "verify" | "sign" | "boot"
    title: str
    replaces: list[str]
    findings: list[Finding] = field(default_factory=list)


@dataclass
class Option:
    algo: str
    op: str
    ms: float | None  # None: no timing data for this algorithm
    ram_kb: float
    code_kb: float
    verdict: str  # "FITS" | "TIGHT" | "NO FIT"
    sizes: dict
    ram_upper_bound: bool = False  # RAM figure is the signing peak, used for a verify op
    frames: dict = field(default_factory=dict)  # per size field: radio frames needed (with --link)


@dataclass
class PlanItem:
    need: Need
    options: list[Option]
    recommended: Option | None
    advice: list[str]


@dataclass
class Plan:
    chip: Chip
    ram_budget_kb: float
    budget_source: str
    items: list[PlanItem]
    weak: list[tuple[str, list[Finding]]]
    already_pq: list[tuple[str, list[Finding]]]
    cnsa: bool
    link: Link | None = None

    @property
    def verdict(self) -> str:
        if not self.items:
            return "NOTHING TO MIGRATE"
        verdicts = [i.recommended.verdict if i.recommended else "NO FIT" for i in self.items]
        if "NO FIT" in verdicts:
            # Blocked only by verify ops whose RAM figure is an upper bound -> not proven.
            hard = [i for i in self.items if i.recommended is None
                    and not all(o.ram_upper_bound for o in i.options)]
            return "BLOCKED" if hard else "UNCERTAIN (measure verify RAM)"
        if "TIGHT" in verdicts:
            return "FEASIBLE, TIGHT"
        return "FEASIBLE"


# Directories that hold bootloader code: a signature check there is a secure-boot check.
_BOOT_PATH = re.compile(r"(?:^|/)(?:bootutil|bootloader\w*|wolfboot|secure_boot\w*|mcuboot)(?:/|$)", re.IGNORECASE)


def _role_of(f: Finding) -> str:
    fam = FAMILIES[f.family]
    if fam.primitive == "signature" and f.role in ("", "verify") and _BOOT_PATH.search(f.path.replace("\\", "/")):
        return "boot"
    if f.role in ("sign", "verify", "kex", "boot"):
        return f.role
    if f.role == "tls":
        return "kex"
    # Unknown role: devices verify far more often than they sign.
    return "verify" if fam.primitive == "signature" else "kex"


NEED_TITLES = {
    "kex": "Key exchange (TLS / ECDH / DH)",
    "verify": "Signature verification (OTA, certificates, peers)",
    "sign": "Signing on the device (attestation, client auth)",
    "boot": "Secure boot / firmware signature check",
}


def _options(need_key: str, chip: Chip, budget_kb: float, cnsa: bool) -> list[Option]:
    if need_key == "kex":
        ladder, op = KEM_LADDER, "handshake"
    else:
        ladder = SIG_LADDER
        op = "sign" if need_key == "sign" else "verify"
    if cnsa:
        ladder = ladder[:1]  # CNSA 2.0 requires the level-5 parameter sets
    opts = []
    for name in ladder:
        a = ALGOS[name]
        upper = a.kind == "sig" and op == "verify" and a.verify_ram_kb is None
        ram = a.verify_ram_kb if (op == "verify" and a.verify_ram_kb) else a.ram_kb
        if ram > budget_kb:
            verdict = "NO FIT"
        elif ram > TIGHT_FRACTION * budget_kb:
            verdict = "TIGHT"
        else:
            verdict = "FITS"
        opts.append(Option(name, op, estimate_ms(a, op, chip), ram, a.code_kb, verdict, a.sizes, upper))
    if need_key == "boot":
        ram = LMS.verify_ram_kb or LMS.ram_kb
        verdict = "NO FIT" if ram > budget_kb else "TIGHT" if ram > TIGHT_FRACTION * budget_kb else "FITS"
        opts.append(Option(LMS.name, "verify", None, ram, LMS.code_kb, verdict, LMS.sizes))
    return opts


def _advice(need_key: str, chip: Chip, rec: Option | None, cnsa: bool) -> list[str]:
    tips: list[str] = []
    is_esp = chip.name.startswith("ESP32")
    if need_key == "kex":
        tips.append("Use hybrid X25519MLKEM768 in TLS 1.3 so classical security is kept during the transition.")
        if rec:
            share = rec.sizes["public_key"] + 32
            tips.append(f"The TLS key share grows from 32 to ~{share} bytes; raise the TLS I/O buffer sizes.")
        if is_esp:
            tips.append("Espressif's esp-pqc component (ESP-IDF v6.0+) provides hybrid TLS 1.3 via an mbedTLS override.")
    if need_key in ("verify", "boot") and rec:
        tips.append(
            f"Certificates and signatures grow: {rec.algo} public key {rec.sizes['public_key']} B, "
            f"signature {rec.sizes['signature']} B (vs ~64 B for ECDSA-P256)."
        )
    if need_key == "boot":
        tips.append("CNSA 2.0 names LMS/XMSS (NIST SP 800-208) for firmware signing. LMS verify is cheap: wolfBoot "
                    "measured 5.7 KB peak RAM and 14.9 KB code for LMS (L=1, H=20, W=8) on a Cortex-M0+. The cost "
                    "is on the build server: signing keys are stateful and a key can sign at most 2^H images. "
                    "MCUboot support is in progress (mcu-tools/mcuboot#2707); wolfBoot ships it.")
        if is_esp:
            tips.append("esp-pqc's pqc_boot_verify example adds ML-DSA-65 to Secure Boot V2 "
                        "(Espressif measured ~78 ms extra boot time at 80 MHz on ESP32-C5).")
    if need_key == "sign":
        tips.append("ML-DSA signing time varies a lot (rejection sampling); budget for the 99th percentile, "
                    "not the mean.")
    if rec is None:
        tips.append("No ML-DSA/ML-KEM variant fits this RAM budget. Options: move the operation to a "
                    "secure element or gateway, free RAM (smaller buffers, static pools), or a bigger chip.")
    if cnsa:
        tips.append("CNSA 2.0 mode: only ML-KEM-1024 / ML-DSA-87 are considered.")
    return tips


def frames_needed(size_bytes: int, link: Link) -> int:
    """Frames to carry one message of size_bytes, ignoring any fragmentation header."""
    return -(-size_bytes // link.payload_bytes)


def _link_advice(need_key: str, rec: Option | None, link: Link) -> list[str]:
    if rec is None or need_key == "boot":  # boot images arrive with the firmware, not per message
        return []
    parts = [f"{label} {rec.sizes[k]} B = {rec.frames[k]} frame{'s' if rec.frames[k] != 1 else ''}"
             for k, label in (("public_key", "public key"), ("ciphertext", "ciphertext"),
                              ("signature", "signature")) if k in rec.sizes]
    tips = [f"Over {link.name} ({link.payload_bytes} B per frame): {', '.join(parts)}."]
    if max(rec.frames.values()) > 1:
        tips.append("These no longer fit in one frame: the protocol needs fragmentation and reassembly, "
                    "and every extra frame costs airtime and duty cycle. Consider sending keys once and "
                    "caching them, or a pre-shared-key or gateway design.")
    return tips


def build_plan(
    result: ScanResult,
    chip_key: str | None = None,
    sram_kb: float | None = None,
    mhz: float | None = None,
    free_ram_kb: float | None = None,
    cnsa: bool = False,
    link_key: str | None = None,
) -> Plan:
    key = (chip_key or result.detected_chip or "esp32").lower()
    if key not in CHIPS:
        raise ValueError(f"unknown chip '{key}'. Known: {', '.join(sorted(CHIPS))}")
    base = CHIPS[key]
    chip = Chip(base.name, base.core, mhz or base.mhz, sram_kb or base.sram_kb,
                base.cycle_factor, base.factor_note)

    if free_ram_kb is not None:
        budget, source = free_ram_kb, "--free-ram-kb"
    else:
        budget, source = chip.sram_kb * 0.5, "assumed 50% of SRAM free for crypto (override with --free-ram-kb)"

    if link_key is not None and link_key not in LINKS:
        raise ValueError(f"unknown link '{link_key}'. Known: {', '.join(sorted(LINKS))}")
    link = LINKS[link_key] if link_key else None

    needs: dict[str, Need] = {}
    weak: dict[str, list[Finding]] = {}
    already: dict[str, list[Finding]] = {}
    for f in result.findings:
        status = FAMILIES[f.family].quantum
        if f.family in ("ML-KEM", "ML-DSA", "LMS"):
            already.setdefault(f.family, []).append(f)
            continue
        if status == "weakened":
            weak.setdefault(f.family, []).append(f)
            continue
        if status != "broken":
            continue
        role = _role_of(f)
        n = needs.setdefault(role, Need(role, NEED_TITLES[role], []))
        if f.family not in n.replaces:
            n.replaces.append(f.family)
        n.findings.append(f)

    items: list[PlanItem] = []
    for role in ("boot", "kex", "verify", "sign"):
        if role not in needs:
            continue
        opts = _options(role, chip, budget, cnsa)
        if link:
            for o in opts:
                o.frames = {k: frames_needed(v, link) for k, v in o.sizes.items()}
        if cnsa:
            pref = [o.algo for o in opts]
        else:
            pref = KEM_PREFERENCE if role == "kex" else SIG_PREFERENCE
        ranked = [o for name in pref for o in opts if o.algo == name]
        rec = next((o for o in ranked if o.verdict == "FITS"), None) or \
            next((o for o in ranked if o.verdict == "TIGHT"), None)
        if role == "boot" and (rec is None or rec.verdict == "TIGHT"):
            # ML-DSA doesn't fit comfortably: stateful LMS verify needs only a few KB.
            lms = next((o for o in opts if o.algo == LMS.name and o.verdict == "FITS"), None)
            rec = lms or rec
        advice = _advice(role, chip, rec, cnsa) + (_link_advice(role, rec, link) if link else [])
        items.append(PlanItem(needs[role], opts, rec, advice))

    return Plan(chip, budget, source, items, sorted(weak.items()), sorted(already.items()), cnsa, link)
