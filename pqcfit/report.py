"""Human-readable reports (terminal text and Markdown) plus a JSON summary."""

from __future__ import annotations

from collections import Counter

from pqcfit.plan import Plan
from pqcfit.rules import FAMILIES
from pqcfit.scan import ScanResult


def _loc(f) -> str:
    """path:line for source; just the image name for binary findings (line 0)."""
    return f.path if f.line == 0 else f"{f.path}:{f.line}"


def _ms(ms: float | None) -> str:
    return "n/a" if ms is None else f"{ms:.1f} ms"


def _table(rows: list[list[str]], headers: list[str]) -> str:
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)] if rows else [len(h) for h in headers]
    line = lambda r: "  ".join(str(c).ljust(w) for c, w in zip(r, widths))
    out = [line(headers), "  ".join("-" * w for w in widths)]
    out += [line(r) for r in rows]
    return "\n".join(out)


def _inventory_rows(result: ScanResult) -> list[list[str]]:
    rows = []
    status_order = {"broken": 0, "weakened": 1, "safe": 2}
    fams = sorted(result.by_family().items(), key=lambda kv: (status_order[FAMILIES[kv[0]].quantum], kv[0]))
    for fam, fs in fams:
        libs = ", ".join(sorted({f.library for f in fs}))
        rows.append([fam, FAMILIES[fam].quantum.upper(), str(len(fs)), libs])
    return rows


def text_report(result: ScanResult, plan: Plan, max_locations: int = 5) -> str:
    c = plan.chip
    lines = [
        f"pqcfit report: {result.root}",
        f"Files scanned: {result.files_scanned}   Crypto call sites: {len(result.findings)}",
        f"Target: {c.name} ({c.core}, {c.mhz:g} MHz, {c.sram_kb:g} KB SRAM)"
        + (f"   [detected from {result.chip_source}]" if result.chip_source else ""),
        f"RAM budget for crypto: {plan.ram_budget_kb:g} KB ({plan.budget_source})",
    ]
    if plan.link:
        lines.append(f"Radio link: {plan.link.name}, {plan.link.payload_bytes} B per frame ({plan.link.note})")
    lines += [
        "",
        f"VERDICT: {plan.verdict}",
        "",
        "Crypto inventory",
        _table(_inventory_rows(result), ["Algorithm", "Quantum", "Sites", "Library"]) if result.findings
        else "  (no cryptography found)",
        "",
    ]

    for item in plan.items:
        n = item.need
        lines += [f"== {n.title}  [replaces {', '.join(n.replaces)}]"]
        rows = []
        for o in item.options:
            mark = " <- recommended" if item.recommended is o else ""
            ram = f"<={o.ram_kb:g} KB" if o.ram_upper_bound else f"{o.ram_kb:g} KB"
            row = [o.algo, o.op, _ms(o.ms), ram, f"{o.code_kb:g} KB"]
            if plan.link and n.key != "boot":
                row.append(" + ".join(str(v) for v in o.frames.values()))
            rows.append(row + [o.verdict + mark])
        headers = ["Option", "Op", "Est. time", "RAM", "Code"]
        if plan.link and n.key != "boot":
            headers.append("Frames (" + " + ".join(k.replace("_", " ") for k in item.options[0].sizes) + ")")
        lines.append(_table(rows, headers + ["Fit"]))
        for tip in item.advice:
            lines.append(f"  - {tip}")
        lines.append("  Where:")
        for f in n.findings[:max_locations]:
            lines.append(f"    {_loc(f)}  {f.snippet}")
        if len(n.findings) > max_locations:
            lines.append(f"    ... and {len(n.findings) - max_locations} more")
        lines.append("")

    if plan.weak:
        lines.append("Weakened by quantum (fix with bigger keys/hashes, no new algorithm):")
        for fam, fs in plan.weak:
            lines.append(f"  - {fam} ({len(fs)} sites): {FAMILIES[fam].note}")
        lines.append("")
    if plan.already_pq:
        lines.append("Already post-quantum: " + ", ".join(f"{fam} ({len(fs)})" for fam, fs in plan.already_pq))
        lines.append("")

    lines += [
        "Estimates scale published Cortex-M0+ measurements (arXiv:2603.19340) by clock and a per-core",
        f"factor ({c.cycle_factor}, {c.factor_note}). ML-DSA verify RAM is a separate measured verify-only peak.",
        "Confirm on hardware before shipping.",
    ]
    return "\n".join(lines) + "\n"


def markdown_report(result: ScanResult, plan: Plan) -> str:
    c = plan.chip
    md = [
        "# Post-quantum readiness report",
        "",
        f"**Verdict: {plan.verdict}**  ",
        (
            f"Target: {c.name} ({c.core}, {c.mhz:g} MHz, {c.sram_kb:g} KB SRAM). "
            f"RAM budget for crypto: {plan.ram_budget_kb:g} KB."
        ),
        "",
        "## Inventory",
        "",
        "| Algorithm | Quantum status | Call sites | Library |",
        "|---|---|---|---|",
    ]
    md += [f"| {a} | {s} | {n} | {lib} |" for a, s, n, lib in _inventory_rows(result)]
    for item in plan.items:
        md += ["", f"## {item.need.title}", "", f"Replaces: {', '.join(item.need.replaces)}", "",
               "| Option | Op | Est. time | RAM | Fit |", "|---|---|---|---|---|"]
        for o in item.options:
            rec = " (recommended)" if item.recommended is o else ""
            md.append(f"| {o.algo} | {o.op} | {_ms(o.ms)} | {o.ram_kb:g} KB | {o.verdict}{rec} |")
        md.append("")
        md += [f"- {t}" for t in item.advice]
    return "\n".join(md) + "\n"


def json_summary(result: ScanResult, plan: Plan) -> dict:
    counts = Counter(FAMILIES[f.family].quantum for f in result.findings)
    return {
        "root": result.root,
        "verdict": plan.verdict,
        "chip": {"name": plan.chip.name, "mhz": plan.chip.mhz, "sram_kb": plan.chip.sram_kb,
                 "detected_from": result.chip_source},
        "ram_budget_kb": plan.ram_budget_kb,
        "link": None if not plan.link else {"name": plan.link.name, "payload_bytes": plan.link.payload_bytes},
        "counts": dict(counts),
        "needs": [
            {
                "need": i.need.key,
                "replaces": i.need.replaces,
                "sites": [_loc(f) + (f" ({f.snippet})" if f.line == 0 else "") for f in i.need.findings],
                "recommended": None if not i.recommended else {
                    "algorithm": i.recommended.algo, "op": i.recommended.op,
                    "est_ms": None if i.recommended.ms is None else round(i.recommended.ms, 2), "ram_kb": i.recommended.ram_kb,
                    "verdict": i.recommended.verdict,
                },
                "options": [
                    {"algorithm": o.algo, "est_ms": None if o.ms is None else round(o.ms, 2), "ram_kb": o.ram_kb, "verdict": o.verdict,
                     "sizes_bytes": o.sizes, **({"frames": o.frames} if o.frames else {})}
                    for o in i.options
                ],
            }
            for i in plan.items
        ],
    }
