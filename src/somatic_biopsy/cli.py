from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from somatic_biopsy import __version__
from somatic_biopsy.engine import load_custom_rules, scan_target
from somatic_biopsy.inventory import (
    build_inventory,
    format_inventory_json,
    format_inventory_sarif,
)
from somatic_biopsy.models import Severity
from somatic_biopsy.pin import create_lockfile
from somatic_biopsy.reporters import format_json, format_sarif, format_terminal


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="biopsy",
        description="Somatic Biopsy — Pre-execution static security scanner for local AI models, Modelfiles, MCP configs, and agent rules.",
    )
    parser.add_argument("--version", action="version", version=f"somatic-biopsy {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a file or directory for AI supply-chain & prompt-injection risks")
    scan_p.add_argument("target", type=Path, help="File or directory path to scan")
    scan_p.add_argument("--format", choices=["terminal", "json", "sarif"], default="terminal", help="Output format")
    scan_p.add_argument("--output", "-o", type=Path, default=None, help="Write report to file instead of stdout")
    scan_p.add_argument("--rules", type=Path, default=None, help="Optional custom JSON rules file")
    scan_p.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "none"],
        default="high",
        help="Exit non-zero if any finding meets or exceeds this severity (default: high)",
    )
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    pin_p = sub.add_parser("pin", help="Write biopsy.lock with per-file SHA-256 hashes for drift detection")
    pin_p.add_argument("target", type=Path, help="Skill or workspace directory to pin")
    pin_p.add_argument("--output", "-o", type=Path, default=None, help="Optional custom lockfile output path")

    inv_p = sub.add_parser("inventory", help="Emit governance inventory of skills, MCP configs, and model artifacts with SHA-256 hashes")
    inv_p.add_argument("target", type=Path, help="File or directory path to inventory")
    inv_p.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format (default: json)")
    inv_p.add_argument("--output", "-o", type=Path, default=None, help="Write inventory to file instead of stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if not args.target.exists():
            print(f"Error: target path does not exist: {args.target}", file=sys.stderr)
            return 2

        try:
            custom_rules = load_custom_rules(args.rules)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Error: invalid custom rules file '{args.rules}': {exc}", file=sys.stderr)
            return 2
        findings, files_scanned = scan_target(args.target, custom_rules=custom_rules)

        if args.format == "json":
            report = format_json(findings, files_scanned)
        elif args.format == "sarif":
            report = format_sarif(findings)
        else:
            report = format_terminal(findings, files_scanned, use_color=False if args.no_color else None)

        if args.output:
            args.output.write_text(report + "\n", encoding="utf-8")
        else:
            print(report)

        if args.fail_on != "none":
            threshold = Severity.from_str(args.fail_on)
            if any(f.severity >= threshold for f in findings):
                return 1
        return 0

    if args.command == "pin":
        if not args.target.exists() or not args.target.is_dir():
            print(f"Error: pin target must be an existing directory: {args.target}", file=sys.stderr)
            return 2
        try:
            out_path, payload = create_lockfile(args.target, lockfile_path=args.output)
        except (OSError, ValueError) as exc:
            print(f"Error: could not write lockfile: {exc}", file=sys.stderr)
            return 2
        print(f"Pinned {len(payload['files'])} file(s) -> {out_path}")
        return 0

    if args.command == "inventory":
        if not args.target.exists():
            print(f"Error: inventory target does not exist: {args.target}", file=sys.stderr)
            return 2
        inv = build_inventory(args.target)
        report = format_inventory_sarif(inv) if args.format == "sarif" else format_inventory_json(inv)
        if args.output:
            args.output.write_text(report + "\n", encoding="utf-8")
        else:
            print(report)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
