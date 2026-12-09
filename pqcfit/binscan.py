"""Scan compiled firmware (.bin, .elf, .hex) for cryptography.

Two signals, both independent of source code:

* Constants. Every elliptic-curve and hash implementation carries its curve parameters
  or round constants. Big numbers are searched both big-endian and fully byte-reversed
  (little-endian limbs, as mbedTLS, micro-ecc and most MCU libraries store them).
* Names. Symbol tables, assert messages and log strings keep function names such as
  `mbedtls_ecdsa_verify`; the source rules' function patterns are reused on the
  binary's printable strings.

A constant means the code is linked in, not that it runs, so treat findings as an inventory.
"""

from __future__ import annotations

import re
from pathlib import Path

from pqcfit.rules import SOURCE_RULES

BINARY_SUFFIXES = {".bin", ".elf", ".hex", ".axf", ".out"}


def _be(n: int, size: int) -> bytes:
    return n.to_bytes(size, "big")


_P25519 = 2**255 - 19
_ED25519_D = (-121665 * pow(121666, -1, _P25519)) % _P25519

# (family, label, big-endian bytes). Searched as-is and byte-reversed.
_BIG_NUMBERS: list[tuple[str, str, bytes]] = [
    ("ECC", "NIST P-256 prime", _be(2**256 - 2**224 + 2**192 + 2**96 - 1, 32)),
    ("ECC", "NIST P-256 group order",
     bytes.fromhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")),
    ("ECC", "NIST P-384 prime", _be(2**384 - 2**128 - 2**96 + 2**32 - 1, 48)),
    ("ECC", "secp256k1 prime", _be(2**256 - 2**32 - 977, 32)),
    ("ECDH", "Curve25519 prime 2^255-19", _be(_P25519, 32)),
    ("EdDSA", "Ed25519 curve constant d", _be(_ED25519_D, 32)),
]

# (family, label, exact bytes). Searched as-is only.
_EXACT: list[tuple[str, str, bytes]] = [
    ("AES", "AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("SHA-2", "SHA-256 round constants (big-endian words)", bytes.fromhex("428a2f9871374491b5c0fbcfe9b5dba5")),
    ("SHA-2", "SHA-256 round constants (little-endian words)", bytes.fromhex("982f8a4291443771cffbc0b5a5dbb5e9")),
    ("RSA", "rsaEncryption OID (DER)", bytes.fromhex("06092a864886f70d010101")),
    ("ECC", "id-ecPublicKey OID (DER)", bytes.fromhex("06072a8648ce3d0201")),
    ("EdDSA", "Ed25519 AlgorithmIdentifier (DER)", bytes.fromhex("300506032b6570")),
]

_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")


def _name_rules() -> list[tuple[str, str, str, re.Pattern[str]]]:
    """Source rules that match a function call, rewritten to match the bare name."""
    out = []
    for rule in SOURCE_RULES:
        pat = rule.pattern.pattern
        if r"\s*\(" not in pat:
            continue
        out.append((rule.family, rule.library, rule.role, re.compile(pat.replace(r"\s*\(", r"\b"))))
    return out


_NAME_RULES = _name_rules()


def _read_ihex(text: str) -> bytes:
    """Intel HEX data records, concatenated in file order (addresses are not needed to find constants)."""
    data = bytearray()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith(":") or len(line) < 11:
            continue
        try:
            raw = bytes.fromhex(line[1:])
        except ValueError:
            continue
        if raw[3] == 0x00:  # data record
            data += raw[4 : 4 + raw[0]]
    return bytes(data)


def load_image(path: Path) -> bytes:
    raw = path.read_bytes()
    if path.suffix.lower() == ".hex" and raw[:1] == b":":
        return _read_ihex(raw.decode("ascii", errors="ignore"))
    return raw


def scan_image(data: bytes) -> list[tuple[str, str, str, int, str]]:
    """Return (family, library, role, offset, detail) for each distinct thing found."""
    found: list[tuple[str, str, str, int, str]] = []
    for family, label, be in _BIG_NUMBERS:
        for form, needle in (("big-endian", be), ("little-endian", be[::-1])):
            at = data.find(needle)
            if at >= 0:
                found.append((family, "binary constant", "", at, f"{label} ({form})"))
    for family, label, needle in _EXACT:
        at = data.find(needle)
        if at >= 0:
            found.append((family, "binary constant", "", at, label))

    seen: set[tuple[str, str]] = set()
    for m in _STRING_RE.finditer(data):
        text = m.group().decode("ascii")
        for family, library, role, pattern in _NAME_RULES:
            hit = pattern.search(text)
            if hit and (family, hit.group()) not in seen:
                seen.add((family, hit.group()))
                found.append((family, library, role, m.start() + hit.start(), f"symbol {hit.group()}"))
    return found
