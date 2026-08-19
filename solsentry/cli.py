"""
solsentry.cli
=============
Command-line entry point for solsentry.
"""

import argparse
import glob
import os
import sys

from .rules import scan_source

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEVERITY_COLOR = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m"}
RESET = "\033[0m"


def find_sol_files(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            files.extend(glob.glob(os.path.join(p, "**", "*.sol"), recursive=True))
        elif p.endswith(".sol") and os.path.isfile(p):
            files.append(p)
    return sorted(set(files))


def print_findings(file_path, findings, no_color=False):
    if not findings:
        return
    print(f"\n{file_path}")
    print("-" * len(file_path))
    for f in sorted(findings, key=lambda x: (SEVERITY_ORDER[x.severity], x.line_no)):
        color = "" if no_color else SEVERITY_COLOR[f.severity]
        reset = "" if no_color else RESET
        print(f"  {color}[{f.severity:6}] {f.rule_id}{reset}  line {f.line_no}")
        print(f"    {f.line}")
        print(f"    -> {f.message}")


def main():
    parser = argparse.ArgumentParser(
        prog="solsentry",
        description="Fast heuristic pattern scanner for Solidity smart contracts. "
        "A triage tool, not a substitute for symbolic execution or fuzzing.",
    )
    parser.add_argument(
        "paths", nargs="+", help="File(s) or directory(ies) to scan for .sol files"
    )
    parser.add_argument(
        "--no-color", action="store_true", help="Disable colored output"
    )
    parser.add_argument(
        "--min-severity",
        choices=["LOW", "MEDIUM", "HIGH"],
        default="LOW",
        help="Only show findings at or above this severity (default: LOW)",
    )
    args = parser.parse_args()

    files = find_sol_files(args.paths)
    if not files:
        print("No .sol files found in the given path(s).", file=sys.stderr)
        sys.exit(1)

    min_level = SEVERITY_ORDER[args.min_severity]
    total_findings = 0
    total_high = 0

    for file_path in files:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        findings = [
            f for f in scan_source(text) if SEVERITY_ORDER[f.severity] <= min_level
        ]
        total_findings += len(findings)
        total_high += sum(1 for f in findings if f.severity == "HIGH")
        print_findings(file_path, findings, no_color=args.no_color)

    print(f"\n{'=' * 40}")
    print(f"Scanned {len(files)} file(s) — {total_findings} finding(s), "
          f"{total_high} HIGH severity")
    print("Remember: this is a heuristic scanner. Verify every finding "
          "manually — false positives are expected, and it will NOT catch "
          "logic bugs that don't match a known pattern.")

    sys.exit(1 if total_high > 0 else 0)


if __name__ == "__main__":
    main()
