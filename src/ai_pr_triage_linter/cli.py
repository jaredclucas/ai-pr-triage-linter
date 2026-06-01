from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import SEVERITY_ORDER, analyze_diff, render_markdown, report_to_dict


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint PR diffs for AI-generated maintainer risk.")
    parser.add_argument(
        "diff", nargs="?", type=Path, help="Patch/diff file. Reads stdin when omitted."
    )
    parser.add_argument(
        "--issue-text",
        default="",
        help="Issue or PR body text to check for missing reproduction details.",
    )
    parser.add_argument("--issue-file", type=Path, help="Read issue or PR body text from a file.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of markdown.")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="none")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        diff = args.diff.read_text(errors="replace") if args.diff else sys.stdin.read()
        issue_text = args.issue_text
        if args.issue_file:
            issue_text = args.issue_file.read_text(errors="replace")
        report = analyze_diff(diff, issue_text=issue_text)
    except OSError as exc:
        print(f"ai-pr-triage-linter: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report_to_dict(report), indent=2, sort_keys=True))
    else:
        print(render_markdown(report), end="")
    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold and SEVERITY_ORDER[report.summary["highest_severity"]] >= threshold:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
