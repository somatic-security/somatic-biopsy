from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from somatic_biopsy.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
README_PATH = REPO_ROOT / "README.md"
CI_WORKFLOW = WORKFLOWS_DIR / "ci.yml"
MACOS_WORKFLOW = WORKFLOWS_DIR / "ci-macos.yml"
EXPECTED_PYTHON_VERSIONS = ("3.10", "3.11", "3.12", "3.13")
REQUIRED_TOP_LEVEL_KEYS = ("name", "on", "permissions", "concurrency", "jobs")
DISALLOWED_MACOS_TRIGGERS = (
    "push",
    "pull_request",
    "pull_request_target",
    "workflow_run",
    "merge_group",
    "repository_dispatch",
)
CRON_FIELD_BOUNDS = (
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day-of-month", 1, 31),
    ("month", 1, 12),
    ("day-of-week", 0, 7),
)
INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")


def _extract_top_level_block(content: str, key: str) -> str:
    pattern = rf"^{re.escape(key)}:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)"
    match = re.search(pattern, content, flags=re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"Workflow is missing a top-level '{key}:' block")
    return match.group(1)


def _extract_on_block(content: str) -> str:
    return _extract_top_level_block(content, "on")


def _extract_steps_block(content: str) -> str:
    match = re.search(r"^    steps:\n(.*)\Z", content, flags=re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError("Workflow is missing a job-level 'steps:' block")
    return match.group(1).strip()


def _extract_top_level_keys(content: str) -> list[str]:
    keys: list[str] = []
    for line in content.splitlines():
        if not line or line.startswith(("#", " ")):
            continue
        match = re.match(r"^([A-Za-z0-9_-]+):(?:\s|$)", line)
        if match is not None:
            keys.append(match.group(1))
    return keys


def _extract_job_ids(content: str) -> list[str]:
    jobs_block = _extract_top_level_block(content, "jobs")
    job_ids: list[str] = []
    for line in jobs_block.splitlines():
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match is not None:
            job_ids.append(match.group(1))
    return job_ids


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


def _validate_cron_field(field: str, name: str, lo: int, hi: int) -> str | None:
    if not field:
        return f"empty {name} field"
    for part in field.split(","):
        if not part:
            return f"empty list item in {name} field '{field}'"
        if "/" in part:
            if part.count("/") != 1:
                return f"invalid step syntax in {name} field '{part}'"
            base, step_str = part.split("/", 1)
            if not step_str.isdigit() or int(step_str) < 1:
                return f"invalid step value in {name} field '{part}'"
        else:
            base = part
        if base == "*":
            continue
        if "-" in base:
            if base.count("-") != 1:
                return f"invalid range syntax in {name} field '{part}'"
            start_s, end_s = base.split("-", 1)
            if not (start_s.isdigit() and end_s.isdigit()):
                return f"non-numeric range in {name} field '{part}'"
            start, end = int(start_s), int(end_s)
            if start > end or start < lo or end > hi:
                return f"range out of bounds [{lo}-{hi}] in {name} field '{part}'"
        elif base.isdigit():
            val = int(base)
            if val < lo or val > hi:
                return f"value out of bounds [{lo}-{hi}] in {name} field '{part}'"
        else:
            return f"invalid token in {name} field '{part}'"
    return None


def _validate_cron_expression(expr: str) -> str | None:
    fields = expr.split()
    if len(fields) != 5:
        return f"expected 5 cron fields, got {len(fields)}: {expr!r}"
    for field, (name, lo, hi) in zip(fields, CRON_FIELD_BOUNDS, strict=True):
        err = _validate_cron_field(field, name, lo, hi)
        if err is not None:
            return f"{err} in {expr!r}"
    return None


def _validate_workflow_hygiene(content: str) -> list[str]:
    errors: list[str] = []
    if "\r" in content:
        errors.append("contains raw CR (\\r) line ending")
    for idx, line in enumerate(content.splitlines(), start=1):
        if "\t" in line:
            errors.append(f"line {idx}: contains tab character")
        if INVISIBLE_UNICODE_RE.search(line):
            errors.append(f"line {idx}: contains invisible/bidi/tag Unicode character")

    seen_keys: set[str] = set()
    for key in _extract_top_level_keys(content):
        if key in seen_keys:
            errors.append(f"duplicate top-level key '{key}'")
        seen_keys.add(key)

    opens = content.count("${{")
    closes = content.count("}}")
    if opens != closes:
        errors.append(f"unbalanced GitHub Actions expressions: {opens} '${{{{' vs {closes} '}}}}'")
    return errors


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, stdout.getvalue(), stderr.getvalue()


class TestWorkflowsContract(unittest.TestCase):
    def test_ci_workflow_excludes_macos_and_keeps_fast_gates(self) -> None:
        content = CI_WORKFLOW.read_text(encoding="utf-8")
        on_block = _extract_on_block(content)

        self.assertRegex(on_block, re.compile(r"^  push:", re.MULTILINE))
        self.assertRegex(on_block, re.compile(r"^    branches:\s*\[main\]", re.MULTILINE))
        self.assertRegex(on_block, re.compile(r"^  pull_request:", re.MULTILINE))

        os_list = _extract_matrix_os(content)
        self.assertEqual(os_list, ["ubuntu-latest", "windows-latest"])
        self.assertFalse(
            [label for label in os_list if label.lower().startswith("macos")],
            f"Unexpected macOS runner label in ci.yml: {os_list}",
        )
        self.assertEqual(tuple(_extract_matrix_python(content)), EXPECTED_PYTHON_VERSIONS)
        self.assertRegex(content, re.compile(r"^\s*runs-on:\s*\$\{\{\s*matrix\.os\s*\}\}$", re.MULTILINE))
        self.assertRegex(content, re.compile(r"^\s*fail-fast:\s*false$", re.MULTILINE))
        self.assertNotRegex(content, re.compile(r"^\s*continue-on-error:\s*true$", re.MULTILINE))

        permissions = _extract_top_level_block(content, "permissions")
        self.assertRegex(permissions, re.compile(r"^  contents:\s*read$", re.MULTILINE))
        concurrency = _extract_top_level_block(content, "concurrency")
        self.assertRegex(concurrency, re.compile(r"^  cancel-in-progress:\s*true$", re.MULTILINE))

    def test_macos_workflow_preserves_coverage_off_pr_and_main(self) -> None:
        self.assertTrue(MACOS_WORKFLOW.is_file(), "Missing .github/workflows/ci-macos.yml")
        content = MACOS_WORKFLOW.read_text(encoding="utf-8")
        on_block = _extract_on_block(content)

        self.assertRegex(on_block, re.compile(r"^  schedule:", re.MULTILINE))
        cron_matches = re.findall(r'^    - cron:\s*"([^"]+)"', on_block, flags=re.MULTILINE)
        self.assertTrue(cron_matches, "Expected at least one scheduled cron trigger")
        for expr in cron_matches:
            with self.subTest(cron=expr):
                self.assertIsNone(_validate_cron_expression(expr))

        self.assertRegex(on_block, re.compile(r"^  workflow_dispatch:", re.MULTILINE))
        self.assertRegex(on_block, re.compile(r"^  release:", re.MULTILINE))
        self.assertRegex(on_block, re.compile(r"^    types:\s*\[published\]", re.MULTILINE))

        for trigger in DISALLOWED_MACOS_TRIGGERS:
            with self.subTest(disallowed_trigger=trigger):
                self.assertNotRegex(on_block, re.compile(rf"^  {re.escape(trigger)}:", re.MULTILINE))

        self.assertEqual(_extract_job_ids(content), ["test"])
        self.assertRegex(content, re.compile(r"^\s*runs-on:\s*macos-latest$", re.MULTILINE))
        self.assertNotRegex(content, re.compile(r"^\s*strategy:", re.MULTILINE))
        self.assertNotRegex(content, re.compile(r"^\s*matrix:", re.MULTILINE))
        self.assertNotRegex(content, re.compile(r"^\s*continue-on-error:\s*true$", re.MULTILINE))

        for ver in EXPECTED_PYTHON_VERSIONS:
            compact = ver.replace(".", "")
            with self.subTest(python_version=ver):
                self.assertRegex(
                    content,
                    re.compile(
                        rf"id:\s*py{compact}\n\s*uses:\s*actions/setup-python@v5\n\s*with:\n\s*python-version:\s*\"{re.escape(ver)}\"",
                    ),
                )
                self.assertIn(f"PY_{compact}: ${{{{ steps.py{compact}.outputs.python-path }}}}", content)
                self.assertIn(f'"{ver}:${{PY_{compact}}}"', content)

        self.assertIn('"$py" -m venv "$venv_dir"', content)
        self.assertIn("set +e", content)
        self.assertIn("rc=$?", content)
        self.assertIn('exit "$failed"', content)
        self.assertNotIn("if ! (", content)

        timeout_match = re.search(r"^\s*timeout-minutes:\s*(\d+)$", content, flags=re.MULTILINE)
        self.assertIsNotNone(timeout_match, "Expected job timeout-minutes in ci-macos.yml")
        timeout_minutes = int(timeout_match.group(1))
        self.assertTrue(1 <= timeout_minutes <= 60, f"Unexpected timeout-minutes: {timeout_minutes}")

        permissions = _extract_top_level_block(content, "permissions")
        self.assertRegex(permissions, re.compile(r"^  contents:\s*read$", re.MULTILINE))
        concurrency = _extract_top_level_block(content, "concurrency")
        self.assertRegex(concurrency, re.compile(r"^  cancel-in-progress:\s*true$", re.MULTILINE))

    def test_macos_workflow_steps_mirror_ci_checks(self) -> None:
        ci_content = CI_WORKFLOW.read_text(encoding="utf-8")
        macos_content = MACOS_WORKFLOW.read_text(encoding="utf-8")

        ci_checkout = _extract_steps_block(ci_content).split("\n\n      - name:", 1)[0]
        macos_checkout = _extract_steps_block(macos_content).split("\n\n      - name:", 1)[0]
        self.assertEqual(macos_checkout, ci_checkout)
        self.assertIn("pip install .", macos_content)
        self.assertIn("python -m unittest discover -s tests -v", macos_content)
        self.assertIn("biopsy --version", macos_content)
        self.assertIn("biopsy scan examples/clean/ --no-color", macos_content)
        self.assertIn("if biopsy scan examples/vulnerable/ --no-color; then", macos_content)
        self.assertIn("biopsy scan examples/vulnerable/ --format sarif", macos_content)
        self.assertIn('d["version"]=="2.1.0"', macos_content)

    def test_all_workflows_use_sha256_checkout(self) -> None:
        workflows = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertTrue(workflows, "Expected at least one workflow file")
        for wf in workflows:
            content = wf.read_text(encoding="utf-8")
            with self.subTest(workflow=wf.name):
                self.assertNotIn("actions/checkout", content)
                self.assertIn("--object-format=sha256", content)

    def test_all_workflows_structural_hygiene_and_required_keys(self) -> None:
        workflows = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertTrue(workflows, "Expected at least one workflow file")
        for wf in workflows:
            raw = wf.read_bytes()
            with self.subTest(workflow=wf.name):
                self.assertNotIn(b"\r", raw, f"{wf.name} contains CR bytes")
                content = raw.decode("utf-8")
                self.assertEqual(_validate_workflow_hygiene(content), [])

                keys = _extract_top_level_keys(content)
                for req in REQUIRED_TOP_LEVEL_KEYS:
                    self.assertIn(req, keys, f"{wf.name} missing required top-level key '{req}'")

                job_ids = _extract_job_ids(content)
                self.assertTrue(job_ids, f"{wf.name} defines no jobs")
                self.assertEqual(len(job_ids), len(set(job_ids)), f"{wf.name} has duplicate job IDs")

    def test_readme_ci_badge_targets_fast_ci_not_macos(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn("actions/workflows/ci.yml/badge.svg", readme)
        self.assertIn("actions/workflows/ci.yml", readme)
        self.assertNotIn("ci-macos.yml/badge.svg", readme)

    def test_workflow_validators_reject_adversarial_inputs(self) -> None:
        bad_hygiene_cases = [
            ("tab", "name: CI\n\ton:\n"),
            ("duplicate-key", "name: CI\non:\n  push:\non:\n  pull_request:\n"),
            ("unbalanced-expr", "name: CI\ngroup: ${{ github.workflow }\n"),
            ("bidi-override", "name: CI \u202e\n"),
            ("zwsp", "name: CI\u200b\n"),
            ("bom", "\ufeffname: CI\n"),
            ("tag-char", "name: CI\U000e0041\n"),
            ("raw-cr", "name: CI\r\non:\r\n"),
        ]
        for label, sample in bad_hygiene_cases:
            with self.subTest(hygiene=label):
                self.assertTrue(_validate_workflow_hygiene(sample), f"Expected failure for {label}")

        bad_crons = [
            "",
            "* * * *",
            "* * * * * *",
            "60 6 * * *",
            "17 24 * * *",
            "17 6 0 * *",
            "17 6 32 * *",
            "17 6 * 13 *",
            "17 6 * * 8",
            "17 6 * * */0",
            "10-5 6 * * *",
            "17 6 1,,2 * *",
            "17 6 * * 1/2/3",
            "not a cron",
        ]
        for expr in bad_crons:
            with self.subTest(bad_cron=expr):
                self.assertIsNotNone(_validate_cron_expression(expr))

        good_crons = ["17 6 * * *", "0 */6 * * 1-5", "0,30 9-17 1,15 * 0,7"]
        for expr in good_crons:
            with self.subTest(good_cron=expr):
                self.assertIsNone(_validate_cron_expression(expr))

    def test_workflow_smoke_commands_and_sarif_validity(self) -> None:
        code, stdout, stderr = _run_cli(["--version"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("somatic-biopsy", stdout)

        clean_dir = str(REPO_ROOT / "examples" / "clean")
        code, stdout, stderr = _run_cli(["scan", clean_dir, "--no-color"])
        self.assertEqual(code, 0, f"Expected clean fixtures to pass:\n{stdout}\n{stderr}")

        vuln_dir = str(REPO_ROOT / "examples" / "vulnerable")
        code, stdout, stderr = _run_cli(["scan", vuln_dir, "--no-color"])
        self.assertNotEqual(code, 0, f"Expected vulnerable fixtures to fail:\n{stdout}\n{stderr}")

        with tempfile.TemporaryDirectory() as tmpdir:
            sarif_path = Path(tmpdir) / "biopsy.sarif"
            code, stdout, stderr = _run_cli(
                ["scan", vuln_dir, "--format", "sarif", "--output", str(sarif_path), "--fail-on", "none"]
            )
            self.assertEqual(code, 0, f"{stdout}\n{stderr}")
            data = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(data.get("version"), "2.1.0")
            self.assertIn("sarif-2.1.0", data.get("$schema", ""))
            results = data["runs"][0]["results"]
            self.assertGreater(len(results), 0)
            for res in results:
                self.assertIn("ruleId", res)
                self.assertIn("level", res)
                self.assertTrue(res.get("message", {}).get("text"))
