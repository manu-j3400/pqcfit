"""SARIF 2.1.0 output, so findings show up as GitHub code-scanning alerts on the exact lines."""

from __future__ import annotations

from pqcfit import __version__
from pqcfit.plan import Plan
from pqcfit.rules import FAMILIES
from pqcfit.scan import Finding, ScanResult

_LEVEL = {"broken": "error", "weakened": "warning"}
_RULE_PREFIX = "pqcfit/"


def _rule_id(family: str) -> str:
    return _RULE_PREFIX + family.lower().replace("/", "-").replace(".", "").replace(" ", "-")


def _replacement(f: Finding, plan: Plan) -> str:
    for item in plan.items:
        if f in item.need.findings:
            rec = item.recommended
            if rec is None:
                return f" No ML-KEM/ML-DSA variant fits {plan.chip.name}'s RAM budget for this."
            frames = ""
            if rec.frames and plan.link:
                frames = ", " + " + ".join(str(v) for v in rec.frames.values()) + f" frames on {plan.link.name}"
            when = "" if rec.ms is None else f"~{rec.ms:.0f} ms, "
            return (f" Suggested replacement on {plan.chip.name}: {rec.algo} {rec.op} "
                    f"({when}{rec.ram_kb:g} KB RAM, {rec.verdict}{frames}).")
    return ""


def to_sarif(result: ScanResult, plan: Plan) -> dict:
    flagged = [f for f in result.findings if FAMILIES[f.family].quantum in _LEVEL]
    families = sorted({f.family for f in flagged})
    rules = [
        {
            "id": _rule_id(fam),
            "name": fam.replace("/", "").replace(".", "").replace("-", ""),
            "shortDescription": {"text": f"{fam} is {FAMILIES[fam].quantum} by quantum computers"},
            "fullDescription": {"text": FAMILIES[fam].note or f"{fam} needs a post-quantum migration."},
            "defaultConfiguration": {"level": _LEVEL[FAMILIES[fam].quantum]},
            "properties": {"tags": ["security", "cryptography", "post-quantum"]},
        }
        for fam in families
    ]
    results = [
        {
            "ruleId": _rule_id(f.family),
            "level": _LEVEL[f.quantum],
            "message": {
                "text": f"{f.family} via {f.library} is {f.quantum} by quantum computers."
                + (_replacement(f, plan) if f.quantum == "broken" else
                   " Use 256-bit keys or SHA-256+ instead; no new algorithm is needed.")
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.path.replace("\\", "/"), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(f.line, 1)},
                    }
                }
            ],
        }
        for f in flagged
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqcfit",
                        "version": __version__,
                        "informationUri": "https://github.com/manu-j3400/pqcfit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
