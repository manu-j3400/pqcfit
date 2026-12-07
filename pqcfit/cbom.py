"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) output."""

from __future__ import annotations

import datetime as _dt
import uuid

from pqcfit import __version__
from pqcfit.rules import FAMILIES
from pqcfit.scan import ScanResult

# CycloneDX 1.6 cryptoProperties.algorithmProperties.primitive values
_PRIMITIVE = {
    "signature": "signature",
    "key-agree": "key-agree",
    "pke": "pke",
    "block-cipher": "block-cipher",
    "ae": "ae",
    "hash": "hash",
    "mac": "mac",
    "kdf": "kdf",
}

_FUNCTIONS = {
    "sign": ["sign"],
    "verify": ["verify"],
    "kex": ["keyderive"],
    "boot": ["verify"],
    "tls": ["keyderive"],
}


def _nist_q_level(family: str) -> int:
    status = FAMILIES[family].quantum
    if status == "broken":
        return 0
    if family in ("ML-KEM", "ML-DSA", "LMS"):
        return 3
    if family in ("AES", "ChaCha20", "SHA-2", "SHA-3", "HMAC", "KDF"):
        return 1
    return 0


def to_cbom(result: ScanResult) -> dict:
    components = []
    for family, findings in sorted(result.by_family().items()):
        fam = FAMILIES[family]
        funcs = sorted({fn for f in findings for fn in _FUNCTIONS.get(f.role, [])}) or ["unknown"]
        libraries = sorted({f.library for f in findings})
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/algorithm/{family.lower()}",
            "name": family,
            "description": fam.note,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": _PRIMITIVE.get(fam.primitive, "other"),
                    "cryptoFunctions": funcs,
                    "classicalSecurityLevel": fam.classical_bits,
                    "nistQuantumSecurityLevel": _nist_q_level(family),
                },
            },
            "properties": [
                {"name": "pqcfit:quantumStatus", "value": fam.quantum},
                {"name": "pqcfit:libraries", "value": ", ".join(libraries)},
            ],
            "evidence": {
                "occurrences": [
                    {"location": f.path, "line": f.line, "additionalContext": f.snippet}
                    for f in findings
                ]
            },
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqcfit", "version": __version__}]},
            "component": {"type": "firmware", "name": result.root.rstrip("/").split("/")[-1],
                          "bom-ref": "firmware"},
        },
        "components": components,
    }
