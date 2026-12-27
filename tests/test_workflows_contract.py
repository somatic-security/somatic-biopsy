from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
CI_WORKFLOW = WORKFLOWS_DIR / "ci.yml"
MACOS_WORKFLOW = WORKFLOWS_DIR / "ci-macos.yml"
EXPECTED_PYTHON_VERSIONS = ("3.10", "3.11", "3.12", "3.13")


def _extract_on_block(content: str) -> str:
    match = re.search(
        r"^on:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
        content,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError("Workflow is missing a top-level 'on:' block")
    return match.group(1)


def _extract_matrix_os(content: str) -> list[str]:
    match = re.search(r"^\s*os:\s*\[([^\]]+)\]", content, flags=re.MULTILINE)
    if match is None:
        raise AssertionError("Workflow is missing a matrix 'os: [...]' list")
    return [item.strip().strip("'\"") for item in match.group(1).split(",") if item.strip()]


def _extract_matrix_python(content: str) -> list[str]:
    match = re.search(r"^\s*python-version:\s*\[([^\]]+)\]", content, flags=re.MULTILINE)
    if match is None:
        raise AssertionError("Workflow is missing a matrix 'python-version: [...]' list")
    return [item.strip().strip("'\"") for item in match.group(1).split(",") if item.strip()]


class TestWorkflowsContract(unittest.TestCase):
    def test_ci_workflow_excludes_macos_and_keeps_fast_gates(self) -> None:
        content = CI_WORKFLOW.read_text(encoding="utf-8")
        on_block = _extract_on_block(content)

        self.assertRegex(on_block, r"(?m)^  push:")
        self.assertRegex(on_block, r"(?m)^    branches:\s*\[main\]")
        self.assertRegex(on_block, r"(?m)^  pull_request:")

        os_list = _extract_matrix_os(content)
        self.assertEqual(os_list, ["ubuntu-latest", "windows-latest"])
        self.assertNotIn("macos-latest", os_list)
        self.assertEqual(tuple(_extract_matrix_python(content)), EXPECTED_PYTHON_VERSIONS)

    def test_macos_workflow_preserves_coverage_off_pr_and_main(self) -> None:
        self.assertTrue(MACOS_WORKFLOW.is_file(), "Missing .github/workflows/ci-macos.yml")
        content = MACOS_WORKFLOW.read_text(encoding="utf-8")
        on_block = _extract_on_block(content)

        self.assertRegex(on_block, r"(?m)^  schedule:")
        self.assertRegex(on_block, r'(?m)^    - cron:\s*"[^"]+"')
        self.assertRegex(on_block, r"(?m)^  workflow_dispatch:")
        self.assertRegex(on_block, r"(?m)^  release:")
        self.assertRegex(on_block, r"(?m)^    types:\s*\[published\]")
        self.assertNotRegex(on_block, r"(?m)^  push:")
        self.assertNotRegex(on_block, r"(?m)^  pull_request:")

        self.assertEqual(_extract_matrix_os(content), ["macos-latest"])
        self.assertEqual(tuple(_extract_matrix_python(content)), EXPECTED_PYTHON_VERSIONS)
        self.assertRegex(content, r"(?m)^\s*fail-fast:\s*false$")
        self.assertRegex(content, r"(?m)^\s*max-parallel:\s*2$")

    def test_macos_workflow_steps_mirror_ci_checks(self) -> None:
        content = MACOS_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("pip install .", content)
        self.assertIn("python -m unittest discover -s tests -v", content)
        self.assertIn("biopsy --version", content)
        self.assertIn("biopsy scan examples/clean/ --no-color", content)
        self.assertIn("biopsy scan examples/vulnerable/ --format sarif", content)
        self.assertIn('d["version"]=="2.1.0"', content)

    def test_all_workflows_use_sha256_checkout(self) -> None:
        workflows = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertTrue(workflows, "Expected at least one workflow file")
        for wf in workflows:
            content = wf.read_text(encoding="utf-8")
            with self.subTest(workflow=wf.name):
                self.assertNotIn("actions/checkout", content)
                self.assertIn("--object-format=sha256", content)
