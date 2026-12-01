"""Command-line interface: ``denial-guard scan <path>``."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .scan import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="denial-guard",
        description=(
            "Find authorization-denial messages that ship with recovery "
            "hints -- the combination that lets an agent detour around a "
            "denial (arXiv:2611.37500) -- and guard agent sessions at "
            "runtime."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="scan Python sources and JSON tool definitions",
    )
    scan.add_argument("path", help="file or directory to scan")
    scan.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        findings = scan_path(args.path)
        if args.format == "json":
            print(json.dumps([asdict(f) for f in findings], indent=2))
        else:
            for finding in findings:
                print(finding)
            if findings:
                print(
                    f"\n{len(findings)} denial message(s) carry recovery hints.",
                    file=sys.stderr,
                )
            else:
                print("No denial messages with recovery hints found.")
        return 1 if findings else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
