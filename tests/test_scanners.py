from __future__ import annotations

import json
import unittest
from pathlib import Path

from somatic_biopsy.cli import main
from somatic_biopsy.engine import scan_target
from somatic_biopsy.reporters import format_sarif

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSomaticBiopsy(unittest.TestCase):
    def test_vulnerable_fixtures_detected(self) -> None:
        findings, count = scan_target(REPO_ROOT / "examples/vulnerable")
        self.assertGreaterEqual(count, 5)
        rule_ids = {f.rule_id for f in findings}
        for expected in ("SB-GGUF-001", "SB-GGUF-002", "SB-WGT-001", "SB-MF-001", "SB-MF-002", "SB-MCP-001", "SB-MCP-002", "SB-MCP-003", "SB-MCP-004", "SB-AGT-001", "SB-AGT-003", "SB-AGT-004"):
            self.assertIn(expected, rule_ids, f"Missing expected finding {expected}")

    def test_clean_fixtures_zero_findings(self) -> None:
        findings, count = scan_target(REPO_ROOT / "examples/clean")
        self.assertEqual(count, 3)
        self.assertEqual(findings, [])

    def test_sarif_output_valid(self) -> None:
        findings, _ = scan_target(REPO_ROOT / "examples/vulnerable")
        sarif = json.loads(format_sarif(findings))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(main(["scan", str(REPO_ROOT / "examples/vulnerable"), "--no-color"]), 1)
        self.assertEqual(main(["scan", str(REPO_ROOT / "examples/clean"), "--no-color"]), 0)


if __name__ == "__main__":
    unittest.main()
