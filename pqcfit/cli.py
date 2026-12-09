"""pqcfit command line."""

from __future__ import annotations

import argparse
import json
import sys

from pqcfit import __version__
from pqcfit.cbom import to_cbom
from pqcfit.data import CHIPS, LINKS
from pqcfit.plan import build_plan
from pqcfit.report import json_summary, markdown_report, text_report
from pqcfit.sarif import to_sarif
from pqcfit.scan import scan


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="pqcfit",
        description="Find the cryptography in embedded firmware and check whether its "
                    "post-quantum replacement fits on your chip.",
    )
    p.add_argument("path", help="Firmware project directory (ESP-IDF, PlatformIO, Zephyr, Arduino, ...) or a compiled image (.bin, .elf, .hex)")
    p.add_argument("--chip", choices=sorted(CHIPS), help="Target chip (default: detect, else esp32)")
    p.add_argument("--sram-kb", type=float, help="Override total SRAM in KB")
    p.add_argument("--mhz", type=float, help="Override CPU clock in MHz")
    p.add_argument("--free-ram-kb", type=float,
                   help="RAM your firmware can spare for crypto at peak (default: 50%% of SRAM)")
    p.add_argument("--link", choices=sorted(LINKS),
                   help="Radio link: report how many frames PQ keys, ciphertexts and signatures need")
    p.add_argument("--cnsa", action="store_true", help="CNSA 2.0 mode: only ML-KEM-1024 / ML-DSA-87")
    p.add_argument("--cbom", metavar="FILE", help="Write a CycloneDX 1.6 CBOM (JSON)")
    p.add_argument("--json", metavar="FILE", help="Write a JSON summary")
    p.add_argument("--md", metavar="FILE", help="Write a Markdown report")
    p.add_argument("--sarif", metavar="FILE", help="Write SARIF 2.1.0 for GitHub code scanning")
    p.add_argument("--fail-on", choices=["blocked", "broken", "never"], default="blocked",
                   help="Exit 1 when a migration is blocked (default), when any quantum-broken "
                        "crypto exists, or never")
    p.add_argument("--version", action="version", version=f"pqcfit {__version__}")
    args = p.parse_args(argv)

    result = scan(args.path)
    try:
        plan = build_plan(result, args.chip, args.sram_kb, args.mhz, args.free_ram_kb, args.cnsa, args.link)
    except ValueError as exc:
        p.error(str(exc))

    sys.stdout.write(text_report(result, plan))
    if args.cbom:
        with open(args.cbom, "w") as f:
            json.dump(to_cbom(result), f, indent=2)
        print(f"CBOM written: {args.cbom}")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(json_summary(result, plan), f, indent=2)
        print(f"JSON written: {args.json}")
    if args.sarif:
        with open(args.sarif, "w") as f:
            json.dump(to_sarif(result, plan), f, indent=2)
        print(f"SARIF written: {args.sarif}")
    if args.md:
        with open(args.md, "w") as f:
            f.write(markdown_report(result, plan))
        print(f"Markdown written: {args.md}")

    if args.fail_on == "never":
        return 0
    if args.fail_on == "broken":
        return 1 if any(f.quantum == "broken" for f in result.findings) else 0
    return 1 if plan.verdict == "BLOCKED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
