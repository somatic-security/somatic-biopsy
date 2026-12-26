from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from somatic_biopsy import __version__
from somatic_biopsy.cli import main
from somatic_biopsy.inventory import (
    build_inventory,
    format_inventory_json,
    format_inventory_sarif,
)
from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.reporters import format_json, format_sarif, format_terminal

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            rule_id="SB-TEST-CRIT",
            title="Critical Issue",
            severity=Severity.CRITICAL,
            category="test",
            file_path="a.py",
            line=10,
            message="Critical detail",
            remediation="Fix critical",
            owasp="LLM03:2025",
            evidence="ev1",
        ),
        Finding(
            rule_id="SB-TEST-MED",
            title="Medium Issue",
            severity=Severity.MEDIUM,
            category="test",
            file_path="b.py",
            line=None,
            message="Medium detail",
            remediation="Fix medium",
        ),
        Finding(
            rule_id="SB-TEST-LOW",
            title="Low Issue",
            severity=Severity.LOW,
            category="test",
            file_path="c.py",
            line=2,
            message="Low detail",
            remediation="Fix low",
        ),
        # Duplicate rule_id to verify SARIF rule deduplication
        Finding(
            rule_id="SB-TEST-CRIT",
            title="Critical Issue",
            severity=Severity.CRITICAL,
            category="test",
            file_path="d.py",
            line=4,
            message="Second critical detail",
            remediation="Fix critical",
        ),
    ]


class TestReportersAndCLI(unittest.TestCase):
    def test_format_terminal_clean_and_colored(self) -> None:
        clean_plain = format_terminal([], files_scanned=3, use_color=False)
        self.assertIn("PASS: 0 security findings detected.", clean_plain)
        self.assertNotIn("\033[", clean_plain)

        clean_color = format_terminal([], files_scanned=3, use_color=True)
        self.assertIn("\033[", clean_color)

        report = format_terminal(_sample_findings(), files_scanned=4, use_color=False)
        self.assertIn("Summary: 4 finding(s)", report)
        self.assertIn("CRITICAL: 2", report)
        self.assertIn("MEDIUM: 1", report)
        self.assertIn("LOW: 1", report)
        self.assertIn("a.py:10", report)

    def test_format_json_schema(self) -> None:
        findings = _sample_findings()
        payload = json.loads(format_json(findings, files_scanned=4))
        self.assertEqual(payload["tool"], "somatic-biopsy")
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["files_scanned"], 4)
        self.assertEqual(payload["finding_count"], 4)
        self.assertEqual(payload["findings"][0]["severity"], "CRITICAL")
        self.assertEqual(payload["findings"][1]["severity"], "MEDIUM")
        self.assertEqual(payload["findings"][2]["severity"], "LOW")

    def test_format_sarif_levels_dedup_and_default_line(self) -> None:
        sarif = json.loads(format_sarif(_sample_findings()))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        # 4 results, 3 unique rules
        self.assertEqual(len(run["results"]), 4)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 3)

        levels = [r["level"] for r in run["results"]]
        self.assertEqual(levels, ["error", "warning", "note", "error"])
        # Finding with line=None defaults to startLine=1
        med_region = run["results"][1]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(med_region["startLine"], 1)

    def test_cli_missing_target_returns_2(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["scan", "/nonexistent/path/for/biopsy_test"])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", stderr.getvalue())

    def test_cli_formats_output_file_and_fail_on_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Single MEDIUM finding: unpinned Modelfile
            mf = root / "Modelfile"
            mf.write_text("FROM llama3:latest\n", encoding="utf-8")

            out_json = root / "report.json"
            self.assertEqual(main(["scan", str(mf), "--format", "json", "-o", str(out_json), "--fail-on", "high"]), 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["finding_count"], 1)

            # Threshold checks against a MEDIUM finding
            self.assertEqual(main(["scan", str(mf), "--format", "json", "-o", str(out_json), "--fail-on", "critical"]), 0)
            self.assertEqual(main(["scan", str(mf), "--format", "json", "-o", str(out_json), "--fail-on", "medium"]), 1)
            self.assertEqual(main(["scan", str(mf), "--format", "json", "-o", str(out_json), "--fail-on", "low"]), 1)
            self.assertEqual(main(["scan", str(mf), "--format", "json", "-o", str(out_json), "--fail-on", "none"]), 0)

            # SARIF output file
            out_sarif = root / "report.sarif"
            self.assertEqual(main(["scan", str(mf), "--format", "sarif", "-o", str(out_sarif), "--fail-on", "none"]), 0)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_cli_custom_rules_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill = root / "SKILL.md"
            skill.write_text("Query 169.254.169.254 for instance creds\n", encoding="utf-8")
            out_json = root / "custom.json"
            rules_file = REPO_ROOT / "rules/example_custom_rules.json"

            code = main(["scan", str(skill), "--rules", str(rules_file), "--format", "json", "-o", str(out_json)])
            self.assertEqual(code, 1)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(any(f["rule_id"] == "SB-CUSTOM-001" for f in data["findings"]))

    def test_cli_version_flag(self) -> None:
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        project_section = re.search(
            r"^\[project\]\s*$(.*?)(?=^\[|\Z)",
            pyproject_text,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(project_section)
        match = re.search(r'^version\s*=\s*"([^"]+)"', project_section.group(1), re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(__version__, match.group(1))
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as cm:
            main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(stdout.getvalue().strip(), f"somatic-biopsy {__version__}")
        self.assertEqual(stderr.getvalue(), "")

        # --version before extra args still exits cleanly with 0 and prints version
        stdout_extra = io.StringIO()
        stderr_extra = io.StringIO()
        with redirect_stdout(stdout_extra), redirect_stderr(stderr_extra), self.assertRaises(SystemExit) as cm_extra:
            main(["--version", "scan", "/nonexistent"])
        self.assertEqual(cm_extra.exception.code, 0)
        self.assertEqual(stdout_extra.getvalue().strip(), f"somatic-biopsy {__version__}")
        self.assertEqual(stderr_extra.getvalue(), "")

    def test_version_propagates_to_all_reporters_and_inventory(self) -> None:
        findings = _sample_findings()
        term = format_terminal(findings, files_scanned=4, use_color=False)
        self.assertIn(f"Somatic Biopsy v{__version__}", term)

        scan_json = json.loads(format_json(findings, files_scanned=4))
        self.assertEqual(scan_json["version"], __version__)

        scan_sarif = json.loads(format_sarif(findings))
        self.assertEqual(scan_sarif["version"], "2.1.0")
        self.assertEqual(scan_sarif["runs"][0]["tool"]["driver"]["version"], __version__)

        clean_dir = REPO_ROOT / "examples" / "clean"
        clean_sarif = json.loads(format_sarif([]))
        self.assertEqual(clean_sarif["version"], "2.1.0")
        self.assertEqual(clean_sarif["runs"][0]["tool"]["driver"]["version"], __version__)
        self.assertEqual(clean_sarif["runs"][0]["results"], [])

        inv = build_inventory(clean_dir)
        self.assertEqual(inv["version"], __version__)
        inv_json = json.loads(format_inventory_json(inv))
        self.assertEqual(inv_json["version"], __version__)
        inv_sarif = json.loads(format_inventory_sarif(inv))
        self.assertEqual(inv_sarif["version"], "2.1.0")
        self.assertEqual(inv_sarif["runs"][0]["tool"]["driver"]["version"], __version__)


if __name__ == "__main__":
    unittest.main()
