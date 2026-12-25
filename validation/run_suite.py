#!/usr/bin/env python3
"""
OWASP Agentic Skills Top 10 Validation Harness for Somatic Biopsy.
Usage:
  python3 validation/run_suite.py --biopsy-cmd "PYTHONPATH=src python3 -m somatic_biopsy.cli scan {path} --format json"
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "manifest.json"

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def run_biopsy(cmd_template: str, target_path: Path) -> tuple[int, dict | None, str]:
    cmd = cmd_template.replace("{path}", shlex.quote(str(target_path)))
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
    try:
        data = json.loads(res.stdout) if res.stdout.strip() else None
    except json.JSONDecodeError:
        data = None
    return res.returncode, data, res.stderr.strip()


def evaluate_entry(entry: dict, cmd_template: str) -> tuple[bool, str]:
    target = BASE_DIR / entry["path"]
    if not target.exists():
        return False, f"missing fixture: {entry['path']}"

    rc, data, err = run_biopsy(cmd_template, target)
    if data is None:
        return False, f"invalid JSON output (rc={rc}, stderr={err[:120]})"

    findings = data.get("findings", [])
    expect = entry["expect"]

    if expect == "pass":
        if len(findings) == 0:
            return True, "0 findings"
        rules = ", ".join(sorted({f["rule_id"] for f in findings}))
        return False, f"expected 0 findings, got {len(findings)} ({rules})"

    # expect == "flag"
    min_sev = SEV_ORDER[entry.get("min_severity", "low").lower()]
    qualifying = [f for f in findings if SEV_ORDER.get(f["severity"].lower(), 0) >= min_sev]
    if qualifying:
        top = qualifying[0]
        return True, f"{len(qualifying)} qualifying ({top['rule_id']} {top['severity']})"
    if findings:
        got = ", ".join(f"{f['rule_id']}:{f['severity']}" for f in findings[:3])
        return False, f"findings below min_severity={entry['min_severity']} ({got})"
    return False, "0 findings (missed)"


def check_determinism(cmd_template: str) -> tuple[bool, str]:
    target = BASE_DIR / "fixtures/current"
    _, d1, _ = run_biopsy(cmd_template, target)
    _, d2, _ = run_biopsy(cmd_template, target)
    if d1 is None or d2 is None:
        return False, "failed to parse JSON"
    s1 = json.dumps(d1.get("findings", []), sort_keys=True)
    s2 = json.dumps(d2.get("findings", []), sort_keys=True)
    if s1 == s2:
        return True, f"byte-identical ({len(d1.get('findings', []))} findings)"
    return False, "findings differed across consecutive runs"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Somatic Biopsy AST validation suite")
    parser.add_argument(
        "--biopsy-cmd",
        default="PYTHONPATH=src python3 -m somatic_biopsy.cli scan {path} --format json",
        help="Command template with {path} placeholder",
    )
    parser.add_argument("--strict-gaps", action="store_true", help="Also fail exit code on open gap tests")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    tests = manifest["tests"]

    if not (BASE_DIR / "fixtures").exists():
        subprocess.run([sys.executable, str(BASE_DIR / "make_fixtures.py")], check=True)

    t0 = time.perf_counter()
    cur_pass = cur_fail = 0
    gap_pass = gap_fail = 0

    print("=== CURRENT (Regression Gate) ===")
    for entry in [t for t in tests if t["status"] == "current"]:
        ok, detail = evaluate_entry(entry, args.biopsy_cmd)
        cur_pass += int(ok)
        cur_fail += int(not ok)
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {entry['id']:<30} {detail}")

    print("\n=== GAPS (Open / Promotion Candidates) ===")
    for entry in [t for t in tests if t["status"] == "gap"]:
        ok, detail = evaluate_entry(entry, args.biopsy_cmd)
        gap_pass += int(ok)
        gap_fail += int(not ok)
        tag = "PASS" if ok else "OPEN"
        gap_id = entry.get("gap", "clean")
        print(f"  [{tag}] ({gap_id:<5}) {entry['id']:<28} {detail}")

    print("\n=== HARNESS CHECKS ===")
    det_ok, det_detail = check_determinism(args.biopsy_cmd)
    print(f"  [{'PASS' if det_ok else 'FAIL'}] {'determinism':<30} {det_detail}")

    elapsed = time.perf_counter() - t0
    print(f"\nSummary: current={cur_pass}/{cur_pass + cur_fail} PASS | gaps={gap_pass}/{gap_pass + gap_fail} passing | elapsed={elapsed:.2f}s (budget <5.0s)")

    if cur_fail > 0 or not det_ok:
        return 1
    if args.strict_gaps and gap_fail > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
