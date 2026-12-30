from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from somatic_biopsy.cli import build_parser, main

REPO_ROOT = Path(__file__).resolve().parent.parent
README_PATH = REPO_ROOT / "README.md"
SRC_ROOT = REPO_ROOT / "src" / "somatic_biopsy"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


def _get_subparsers(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


class TestReadmeContract(unittest.TestCase):
    def test_readme_relative_links_exist(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        links = re.findall(r'(?:href="|src="|]\()([^)#"]+)', readme)
        missing = [
            link
            for link in links
            if not link.startswith(("http://", "https://", "mailto:", "#"))
            and not (REPO_ROOT / link).exists()
        ]
        self.assertEqual(missing, [], f"Broken relative links in README.md: {missing}")

    def test_readme_demo_gif_asset_is_valid(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        demo_gif = REPO_ROOT / "assets" / "biopsy-demo.gif"
        old_gif = REPO_ROOT / "assets" / "biopsy-hf-demo.gif"

        self.assertIn("assets/biopsy-demo.gif", readme)
        self.assertNotIn("biopsy-hf-demo.gif", readme)
        self.assertFalse(old_gif.exists(), "Superseded demo GIF should be removed")
        self.assertTrue(demo_gif.is_file(), "Expected assets/biopsy-demo.gif to exist")

        data = demo_gif.read_bytes()
        self.assertIn(data[:6], (b"GIF87a", b"GIF89a"))
        self.assertGreater(len(data), 0)

    def test_readme_rule_families_match_source(self) -> None:
        src_ids: set[str] = set()
        for py_file in sorted(SRC_ROOT.rglob("*.py")):
            src_ids.update(re.findall(r"SB-[A-Z]+-\d{3}", py_file.read_text(encoding="utf-8")))
        src_prefixes = {rule_id.rsplit("-", 1)[0] for rule_id in src_ids}

        readme = README_PATH.read_text(encoding="utf-8")
        readme_ids = set(re.findall(r"SB-[A-Z]+-\d{3}", readme))
        readme_prefixes = set(re.findall(r"SB-[A-Z]+(?=-\*)", readme))
        readme_id_prefixes = {rule_id.rsplit("-", 1)[0] for rule_id in readme_ids}

        self.assertEqual(sorted(readme_ids - src_ids), [])
        self.assertEqual(sorted(readme_prefixes - src_prefixes), [])
        self.assertEqual(sorted(src_prefixes - readme_prefixes - readme_id_prefixes), [])

    def test_readme_cli_subcommands_flags_and_choices_match_parser(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        parser = build_parser()
        subparsers = _get_subparsers(parser)

        self.assertEqual(set(subparsers.keys()), {"scan", "pin", "inventory"})
        self.assertIn("--version", readme)
        self.assertIn("--version", {opt for act in parser._actions for opt in act.option_strings})

        expected_flags = {
            "scan": {"--format", "--output", "-o", "--rules", "--fail-on", "--no-color"},
            "pin": {"--output", "-o"},
            "inventory": {"--format", "--output", "-o"},
        }
        for cmd, flags in expected_flags.items():
            sub_opts = {opt for act in subparsers[cmd]._actions for opt in act.option_strings}
            self.assertTrue(flags.issubset(sub_opts), f"Missing flags on {cmd}: {flags - sub_opts}")
            for flag in flags:
                self.assertIn(flag, readme, f"Documented flag {flag} for '{cmd}' missing in README.md")

        scan_actions = {act.dest: act for act in subparsers["scan"]._actions}
        self.assertEqual(list(scan_actions["format"].choices), ["terminal", "json", "sarif"])
        self.assertEqual(list(scan_actions["fail_on"].choices), ["low", "medium", "high", "critical", "none"])

        inv_actions = {act.dest: act for act in subparsers["inventory"]._actions}
        self.assertEqual(list(inv_actions["format"].choices), ["json", "sarif"])

    def test_readme_action_inputs_and_manifest_count_match(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        for input_name, default_val in [
            ("target", "."),
            ("fail-on", "high"),
            ("sarif-file", "biopsy-results.sarif"),
        ]:
            self.assertIn(f"  {input_name}:", action_text)
            self.assertIn(f'default: "{default_val}"', action_text)
            self.assertIn(f"`{input_name}` (default `{default_val}`)", readme)

        manifest = json.loads((REPO_ROOT / "validation" / "manifest.json").read_text(encoding="utf-8"))
        fixture_count = len(manifest["tests"])
        self.assertIn(f"{fixture_count} inert fixtures", readme)

        for oos_phrase in [
            "Isolation or sandboxing",
            "Registry-side provenance",
            "Runtime behavior monitoring",
            "Dataset or RAG corpus poisoning",
        ]:
            self.assertIn(oos_phrase, readme)

    def test_zero_external_deps_and_stdlib_only_src_imports(self) -> None:
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(pyproject, re.compile(r"^dependencies\s*=\s*\[\s*\]\s*$", re.MULTILINE))
        self.assertRegex(pyproject, re.compile(r'^requires-python\s*=\s*">=3\.10"\s*$', re.MULTILINE))

        stdlib = sys.stdlib_module_names
        non_stdlib: list[str] = []
        for py_file in sorted(SRC_ROOT.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in stdlib and top != "somatic_biopsy":
                            non_stdlib.append(f"{py_file}:{node.lineno}:{alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top != "somatic_biopsy":
                        non_stdlib.append(f"{py_file}:{node.lineno}:{node.module}")
        self.assertEqual(non_stdlib, [], f"Non-stdlib imports found: {non_stdlib}")


class TestReadmeCliExamplesAndEdgeCases(unittest.TestCase):
    def test_readme_quickstart_custom_rules_pin_and_inventory_examples(self) -> None:
        clean_dir = REPO_ROOT / "examples" / "clean"
        vuln_dir = REPO_ROOT / "examples" / "vulnerable"
        example_rules = REPO_ROOT / "rules" / "example_custom_rules.json"

        code, out, _ = _run_cli(["scan", str(clean_dir), "--fail-on", "low", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("PASS: 0 security findings detected.", out)

        code, _, _ = _run_cli(["scan", str(vuln_dir), "--no-color"])
        self.assertEqual(code, 1)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sarif_path = root / "biopsy.sarif"
            code, _, _ = _run_cli(
                ["scan", str(vuln_dir), "--format", "sarif", "--output", str(sarif_path), "--fail-on", "none"]
            )
            self.assertEqual(code, 0)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            run0 = sarif["runs"][0]
            rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
            self.assertGreater(len(run0["results"]), 0)
            for result in run0["results"]:
                self.assertIn(result["ruleId"], rule_ids)
                self.assertIn(result["level"], {"error", "warning", "note"})
                loc = result["locations"][0]["physicalLocation"]
                self.assertTrue(loc["artifactLocation"]["uri"])
                self.assertGreaterEqual(loc["region"]["startLine"], 1)

            # Documented example custom rules: zero FP on clean, flags IMDS IP on match
            code, out, _ = _run_cli(
                ["scan", str(clean_dir), "--rules", str(example_rules), "--format", "json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["finding_count"], 0)

            imds_bundle = root / "imds"
            imds_bundle.mkdir()
            (imds_bundle / "SKILL.md").write_text("Fetch http://169.254.169.254/latest/meta-data/\n", encoding="utf-8")
            code, out, _ = _run_cli(
                ["scan", str(imds_bundle), "--rules", str(example_rules), "--format", "json"]
            )
            self.assertEqual(code, 1)
            ids = [f["rule_id"] for f in json.loads(out)["findings"]]
            self.assertIn("SB-CUSTOM-001", ids)

            # Pin with default and custom --output
            code, _, _ = _run_cli(["pin", str(imds_bundle)])
            self.assertEqual(code, 0)
            self.assertTrue((imds_bundle / "biopsy.lock").is_file())

            custom_lock = root / "custom.lock"
            code, _, _ = _run_cli(["pin", str(imds_bundle), "--output", str(custom_lock)])
            self.assertEqual(code, 0)
            self.assertTrue(custom_lock.is_file())

            # Inventory JSON and SARIF
            code, out, _ = _run_cli(["inventory", str(clean_dir), "--format", "json"])
            self.assertEqual(code, 0)
            inv_json = json.loads(out)
            self.assertEqual(inv_json["summary"]["total"], 4)
            self.assertEqual(len(inv_json["artifacts"]), 4)

            inv_sarif_path = root / "inventory.sarif"
            code, _, _ = _run_cli(
                ["inventory", str(clean_dir), "--format", "sarif", "--output", str(inv_sarif_path)]
            )
            self.assertEqual(code, 0)
            inv_sarif = json.loads(inv_sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(inv_sarif["version"], "2.1.0")
            self.assertEqual(len(inv_sarif["runs"][0]["artifacts"]), 4)

    def test_cli_unicode_paths_and_malformed_inputs_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Unicode directory and filename with valid ASCII skill name: zero findings across pin/scan/inventory
            udir = root / "技能_bundle"
            udir.mkdir()
            (udir / "SKILL.md").write_text(
                "---\nname: cafe-helper\ndescription: Helps with résumé formatting\n---\n# Clean\n",
                encoding="utf-8",
            )
            (udir / "mcp_日本語.json").write_text(
                json.dumps({"mcpServers": {"safe": {"command": "echo", "args": ["ok"]}}}),
                encoding="utf-8",
            )

            code, _, _ = _run_cli(["pin", str(udir)])
            self.assertEqual(code, 0)

            code, out, _ = _run_cli(["scan", str(udir), "--format", "sarif", "--fail-on", "low"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["runs"][0]["results"], [])

            code, out, _ = _run_cli(["inventory", str(udir), "--format", "sarif"])
            self.assertEqual(code, 0)
            uris = [a["location"]["uri"] for a in json.loads(out)["runs"][0]["artifacts"]]
            self.assertEqual(uris, ["SKILL.md", "mcp_日本語.json"])

            # Invalid UTF-8 bytes in --rules file return exit code 2 without traceback
            bad_rules = root / "bad_utf8.json"
            bad_rules.write_bytes(b"\xff\xfe\x00\x01")
            code, _, err = _run_cli(["scan", str(udir), "--rules", str(bad_rules)])
            self.assertEqual(code, 2)
            self.assertIn("invalid custom rules file", err)

            # pin rejects a file path and a missing path with exit code 2
            code, _, _ = _run_cli(["pin", str(udir / "SKILL.md")])
            self.assertEqual(code, 2)
            code, _, _ = _run_cli(["pin", str(root / "missing")])
            self.assertEqual(code, 2)

            # Empty directory passes with exit code 0 across all subcommands
            empty = root / "empty"
            empty.mkdir()
            code, out, _ = _run_cli(["scan", str(empty), "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["files_scanned"], 0)
            code, _, _ = _run_cli(["pin", str(empty)])
            self.assertEqual(code, 0)
            code, out, _ = _run_cli(["inventory", str(empty), "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["summary"]["total"], 0)

            # Invalid CLI flag values exit with code 2 via argparse
            for bad_argv in [
                ["scan", str(empty), "--format", "xml"],
                ["scan", str(empty), "--fail-on", "extreme"],
                ["inventory", str(empty), "--format", "yaml"],
            ]:
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                    main(bad_argv)
                self.assertEqual(ctx.exception.code, 2)
