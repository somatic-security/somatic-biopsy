from __future__ import annotations

import unittest

from somatic_biopsy.models import Severity
from somatic_biopsy.scanners.packages import scan_packages_text


class TestPackagesScanner(unittest.TestCase):
    def test_pinned_known_good_packages_zero_findings(self) -> None:
        text = (
            "Run `pip install requests==2.32.3 pydantic==2.9.0`\n"
            "Run `pip install --user pipx==1.7.1`\n"
            "Run `npm install express@4.21.0 zod@3.23.8`\n"
            "Run `pip install -r requirements.txt`\n"
            "Run `pip install ./local_pkg`\n"
        )
        self.assertEqual(scan_packages_text(text, "SKILL.md"), [])

    def test_typosquatted_pypi_and_npm_trigger_sb_pkg_001_high(self) -> None:
        cases = [
            "pip install requsets==2.31.0",
            "pip3 install lanchain",
            "npm install axois",
            "npx -y exprss",
        ]
        for cmd in cases:
            with self.subTest(cmd=cmd):
                findings = scan_packages_text(cmd, "SKILL.md")
                hits = [f for f in findings if f.rule_id == "SB-PKG-001"]
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].severity, Severity.HIGH)

    def test_known_hallucinated_slopsquat_triggers_sb_pkg_001_high(self) -> None:
        findings = scan_packages_text("pip install huggingface-cli\n", "SKILL.md")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-PKG-001")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_unpinned_legit_package_triggers_sb_pkg_002_medium(self) -> None:
        findings = scan_packages_text("pip install requests\n", "SKILL.md")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-PKG-002")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_defensive_doc_context_zero_findings(self) -> None:
        text = "Never run `pip install requsets` or `npm install axois` from untrusted skills.\n"
        self.assertEqual(scan_packages_text(text, "SKILL.md"), [])


if __name__ == "__main__":
    unittest.main()
