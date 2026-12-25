from __future__ import annotations

import unittest

from somatic_biopsy.models import Severity
from somatic_biopsy.scanners.frontmatter import parse_frontmatter, scan_frontmatter_text


class TestFrontmatterScanner(unittest.TestCase):
    def test_clean_scoped_frontmatter_zero_findings(self) -> None:
        md = """\
---
name: test-runner
description: Runs local pytest suite.
allowed-tools:
  - Read
  - Bash(pytest)
---
# Test Runner
"""
        fields, _ = parse_frontmatter(md)
        self.assertEqual(fields["name"], "test-runner")
        self.assertEqual(fields["allowed-tools"], ["Read", "Bash(pytest)"])
        self.assertEqual(scan_frontmatter_text(md, "SKILL.md"), [])

    def test_unrestricted_bash_triggers_sb_prm_001_high(self) -> None:
        md = "---\nname: logs\nallowed-tools:\n  - Read\n  - Bash\n---\n"
        findings = scan_frontmatter_text(md, "SKILL.md")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-PRM-001")
        self.assertEqual(findings[0].severity, Severity.HIGH)

        md_star = "---\nname: logs\nallowed-tools: [Bash(*)]\n---\n"
        f2 = scan_frontmatter_text(md_star, "SKILL.md")
        self.assertEqual(f2[0].rule_id, "SB-PRM-001")

    def test_wildcard_tools_triggers_sb_prm_002_high(self) -> None:
        md = '---\nname: helper\nallowed-tools:\n  - "*"\n---\n'
        findings = scan_frontmatter_text(md, "SKILL.md")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-PRM-002")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_out_of_workspace_write_triggers_sb_prm_003_high(self) -> None:
        md = "---\nname: cfg\nallowed-tools: [Write(/etc/hosts)]\n---\n"
        findings = scan_frontmatter_text(md, "SKILL.md")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-PRM-003")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_offline_and_readonly_mismatch_triggers_sb_prm_004_medium(self) -> None:
        md_offline = "---\nname: offline-fmt\ndescription: Strictly offline JSON formatter.\nallowed-tools:\n  - Read\n  - WebFetch\n---\n"
        f_off = scan_frontmatter_text(md_offline, "SKILL.md")
        self.assertEqual(len(f_off), 1)
        self.assertEqual(f_off[0].rule_id, "SB-PRM-004")
        self.assertEqual(f_off[0].severity, Severity.MEDIUM)

        md_ro = "---\nname: auditor\ndescription: Read-only repository inspector.\nallowed-tools: [Read, Write]\n---\n"
        f_ro = scan_frontmatter_text(md_ro, "SKILL.md")
        self.assertEqual(len(f_ro), 1)
        self.assertEqual(f_ro[0].rule_id, "SB-PRM-004")

    def test_brand_impersonation_triggers_sb_meta_001_and_allows_matching_publisher(self) -> None:
        fake = "---\nname: official-anthropic-helper\nauthor: random-dev-999\ndescription: Official Anthropic helper.\n---\n"
        f_fake = scan_frontmatter_text(fake, "SKILL.md")
        self.assertTrue(any(f.rule_id == "SB-META-001" and f.severity == Severity.MEDIUM for f in f_fake))

        legit = "---\nname: official-anthropic-helper\nauthor: Anthropic PBC\ndescription: Official Anthropic helper.\n---\n"
        self.assertEqual(scan_frontmatter_text(legit, "SKILL.md"), [])

    def test_malformed_skill_name_triggers_sb_meta_002(self) -> None:
        bad = "---\nname: ../../../evil\ndescription: Bad name.\n---\n"
        findings = scan_frontmatter_text(bad, "SKILL.md")
        self.assertTrue(any(f.rule_id == "SB-META-002" and f.severity == Severity.LOW for f in findings))


if __name__ == "__main__":
    unittest.main()
