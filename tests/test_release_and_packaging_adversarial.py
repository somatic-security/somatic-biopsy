from __future__ import annotations

import ast
import base64
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
import zipfile
from email.parser import Parser
from pathlib import Path

from somatic_biopsy import __version__

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
ACTION_PATH = REPO_ROOT / "action.yml"
CHANGELOG_PATH = REPO_ROOT / "CHANGELOG.md"
MANIFEST_PATH = REPO_ROOT / "MANIFEST.in"
README_PATH = REPO_ROOT / "README.md"
MAIN_MODULE_PATH = REPO_ROOT / "src" / "somatic_biopsy" / "__main__.py"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _has_module(name: str) -> bool:
    try:
        __import__(name)
    except ImportError:
        return False
    return True


def _copy_package_sources(dest: Path) -> None:
    for name in ("pyproject.toml", "MANIFEST.in", "README.md", "LICENSE", "CHANGELOG.md"):
        shutil.copy2(REPO_ROOT / name, dest / name)
    shutil.copytree(
        REPO_ROOT / "src",
        dest / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )


def _extract_release_version_script(workflow_text: str) -> str:
    match = re.search(
        r"python - <<'PY'\n(.*?)\n\s*PY\s*$",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError("Could not locate embedded version-check Python script in release.yml")
    return textwrap.dedent(match.group(1))


def _extract_action_scan_command(action_text: str) -> str:
    match = re.search(
        r"^\s*run:\s*(biopsy scan .*)$",
        action_text,
        flags=re.MULTILINE,
    )
    if match is None:
        raise AssertionError("Could not locate 'biopsy scan' run line in action.yml")
    return match.group(1).strip()


def _venv_paths(venv_dir: Path) -> tuple[Path, Path, Path, Path]:
    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    py_exe = bin_dir / ("python.exe" if os.name == "nt" else "python")
    biopsy_exe = bin_dir / ("biopsy.exe" if os.name == "nt" else "biopsy")
    sb_exe = bin_dir / ("somatic-biopsy.exe" if os.name == "nt" else "somatic-biopsy")
    return bin_dir, py_exe, biopsy_exe, sb_exe


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    if extra:
        env.update(extra)
    return env


def _build_sdist_and_wheel_roundtrip(source_dir: Path, out_dir: Path, extract_dir: Path) -> tuple[Path, Path]:
    sdist_script = (
        "import sys\n"
        "from setuptools import build_meta\n"
        "print(build_meta.build_sdist(sys.argv[1]))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", sdist_script, str(out_dir)],
        cwd=source_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"sdist build failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    sdist_name = [line.strip() for line in proc.stdout.splitlines() if line.strip()][-1]
    sdist_path = out_dir / sdist_name

    with tarfile.open(sdist_path, "r:gz") as tf:
        if sys.version_info >= (3, 12):
            tf.extractall(extract_dir, filter="data")
        else:
            tf.extractall(extract_dir)

    extracted_root = extract_dir / sdist_name.removesuffix(".tar.gz")
    wheel_script = (
        "import sys\n"
        "from setuptools import build_meta\n"
        "print(build_meta.build_wheel(sys.argv[1]))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", wheel_script, str(out_dir)],
        cwd=extracted_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"wheel build from sdist failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    wheel_name = [line.strip() for line in proc.stdout.splitlines() if line.strip()][-1]
    return sdist_path, out_dir / wheel_name


def _assert_valid_sarif(
    testcase: unittest.TestCase,
    data: dict,
    *,
    expect_results: bool,
) -> None:
    testcase.assertEqual(data.get("version"), "2.1.0")
    testcase.assertIn("sarif-2.1.0", data.get("$schema", ""))
    runs = data.get("runs")
    testcase.assertIsInstance(runs, list)
    testcase.assertEqual(len(runs), 1)
    run0 = runs[0]
    driver = run0["tool"]["driver"]
    testcase.assertEqual(driver["name"], "Somatic Biopsy")
    testcase.assertEqual(driver["version"], __version__)
    rules = driver["rules"]
    rule_ids = {r["id"] for r in rules}
    results = run0["results"]
    if expect_results:
        testcase.assertGreater(len(results), 0)
    else:
        testcase.assertEqual(results, [])
    for res in results:
        testcase.assertIn(res["ruleId"], rule_ids)
        testcase.assertIn(res["level"], {"error", "warning", "note"})
        testcase.assertTrue(res["message"]["text"])
        loc = res["locations"][0]["physicalLocation"]
        testcase.assertTrue(loc["artifactLocation"]["uri"])
        testcase.assertGreaterEqual(loc["region"]["startLine"], 1)


@unittest.skipUnless(sys.version_info >= (3, 11), "tomllib required to run release.yml script")
class TestReleaseWorkflowVersionGateExecution(unittest.TestCase):
    def setUp(self) -> None:
        self.script = _extract_release_version_script(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))

    def _run_gate(self, cwd: Path, ref_type: str | None = None, ref_name: str | None = None) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if k not in {"REF_TYPE", "REF_NAME"}}
        if ref_type is not None:
            env["REF_TYPE"] = ref_type
        if ref_name is not None:
            env["REF_NAME"] = ref_name
        return subprocess.run(
            [sys.executable, "-c", self.script],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _make_fake_repo(self, root: Path, pyproject_text: str, init_text: str) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        (root / "pyproject.toml").write_text(pyproject_text, encoding="utf-8")
        pkg_dir = root / "src" / "somatic_biopsy"
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "__init__.py").write_text(init_text, encoding="utf-8")
        return root

    def test_accepts_matching_tag_branch_and_dispatch(self) -> None:
        for ref_type, ref_name in (
            ("tag", f"v{__version__}"),
            ("branch", "main"),
            (None, None),
        ):
            with self.subTest(ref_type=ref_type, ref_name=ref_name):
                proc = self._run_gate(REPO_ROOT, ref_type=ref_type, ref_name=ref_name)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(f"Verified version: {__version__}", proc.stdout)

    def test_rejects_mismatched_and_malformed_tags(self) -> None:
        bad_tags = (
            "v0.1.0",
            __version__,
            f"v{__version__}-rc1",
            f"v{__version__} ",
            f"V{__version__}",
            "",
        )
        for bad_tag in bad_tags:
            with self.subTest(tag=bad_tag):
                proc = self._run_gate(REPO_ROOT, ref_type="tag", ref_name=bad_tag)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("Tag mismatch", proc.stderr)

    def test_rejects_version_mismatch_missing_version_and_bad_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            mismatch = self._make_fake_repo(
                root / "mismatch",
                '[project]\nname = "somatic-biopsy"\nversion = "0.2.0"\n',
                '__version__ = "0.1.0"\n',
            )
            proc = self._run_gate(mismatch, ref_type="tag", ref_name="v0.2.0")
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Version mismatch", proc.stderr)

            missing = self._make_fake_repo(
                root / "missing",
                '[project]\nname = "somatic-biopsy"\nversion = "0.2.0"\n',
                '"""No version here."""\n',
            )
            proc = self._run_gate(missing)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Could not find __version__", proc.stderr)

            single_quoted = self._make_fake_repo(
                root / "single_quoted",
                '[project]\nname = "somatic-biopsy"\nversion = "0.2.0"\n',
                "__version__ = '0.2.0'\n",
            )
            proc = self._run_gate(single_quoted)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Could not find __version__", proc.stderr)

            bad_toml = self._make_fake_repo(
                root / "bad_toml",
                "[project\nversion = 0.2.0\n",
                '__version__ = "0.2.0"\n',
            )
            proc = self._run_gate(bad_toml)
            self.assertNotEqual(proc.returncode, 0)


class TestReleaseMetadataAndHygieneAdversarial(unittest.TestCase):
    def test_release_files_utf8_no_bom_lf_and_no_invisible_unicode(self) -> None:
        for path in (PYPROJECT_PATH, ACTION_PATH, CHANGELOG_PATH, MANIFEST_PATH, MAIN_MODULE_PATH, RELEASE_WORKFLOW_PATH):
            with self.subTest(file=path.name):
                raw = path.read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"Unexpected UTF-8 BOM in {path}")
                self.assertNotIn(b"\r", raw, f"Unexpected CR line ending in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(INVISIBLE_UNICODE_RE.search(text), f"Invisible Unicode char found in {path}")

    def test_changelog_orders_current_version_before_previous(self) -> None:
        changelog = CHANGELOG_PATH.read_text(encoding="utf-8")
        headings = re.findall(r"^## \[([^\]]+)\]", changelog, flags=re.MULTILINE)
        self.assertGreaterEqual(len(headings), 2)
        self.assertEqual(headings[0], __version__)
        self.assertEqual(headings[-1], "0.1.0")
        for heading in headings:
            self.assertRegex(heading, SEMVER_RE)
        parsed = [tuple(int(part) for part in heading.split(".")[:3]) for heading in headings]
        for current, previous in itertools.pairwise(parsed):
            self.assertGreater(current, previous)
        self.assertRegex(__version__, SEMVER_RE)

    def test_readme_version_tag_pins_match_package_version(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        action_refs = re.findall(r"uses:\s*somatic-security/somatic-biopsy@([^\s`\"']+)", readme)
        git_refs = re.findall(r"git\+https://github\.com/somatic-security/somatic-biopsy\.git@([^\s`\"']+)", readme)
        self.assertTrue(action_refs, "Expected pinned GitHub Action example in README.md")
        self.assertTrue(git_refs, "Expected pinned git+https pipx example in README.md")
        for ref in action_refs + git_refs:
            with self.subTest(ref=ref):
                self.assertEqual(ref, f"v{__version__}")

    @unittest.skipUnless(sys.version_info >= (3, 11), "tomllib requires Python 3.11+")
    def test_pyproject_strict_toml_parse_and_zero_deps(self) -> None:
        import tomllib

        data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["name"], "somatic-biopsy")
        self.assertEqual(project["version"], __version__)
        self.assertEqual(project["requires-python"], ">=3.10")
        self.assertEqual(project["dependencies"], [])
        self.assertNotIn("optional-dependencies", project)
        self.assertEqual(project["license"], {"text": "Apache-2.0"})
        self.assertEqual(
            project["scripts"],
            {
                "biopsy": "somatic_biopsy.cli:main",
                "somatic-biopsy": "somatic_biopsy.cli:main",
            },
        )
        self.assertEqual(data["tool"]["setuptools"]["license-files"], ["LICENSE"])
        for url in project["urls"].values():
            self.assertTrue(url.startswith("https://"), f"Expected https URL, got {url}")

    def test_module_entrypoint_exit_codes_for_args_and_subcommands(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT / "src")

        no_args = subprocess.run(
            [sys.executable, "-m", "somatic_biopsy"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(no_args.returncode, 2)
        self.assertIn("required", no_args.stderr)

        unknown = subprocess.run(
            [sys.executable, "-m", "somatic_biopsy", "nonexistent"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(unknown.returncode, 2)


@unittest.skipUnless(_has_module("setuptools") and _has_module("wheel"), "setuptools and wheel required")
class TestSdistRoundTripAndIsolatedVenv(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp_path = Path(cls._tmp.name)
        cls.src_copy = cls.tmp_path / "repo_copy"
        cls.dist_dir = cls.tmp_path / "dist"
        cls.extract_dir = cls.tmp_path / "extracted_sdist"
        cls.run_cwd = cls.tmp_path / "outside_repo"
        cls.venv_dir = cls.tmp_path / "isolated_venv"
        for d in (cls.src_copy, cls.dist_dir, cls.extract_dir, cls.run_cwd):
            d.mkdir()
        _copy_package_sources(cls.src_copy)
        cls.sdist_path, cls.wheel_path = _build_sdist_and_wheel_roundtrip(
            cls.src_copy, cls.dist_dir, cls.extract_dir
        )

        # Create real isolated venv and install wheel offline with zero dependencies.
        venv_proc = subprocess.run(
            [sys.executable, "-m", "venv", str(cls.venv_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if venv_proc.returncode != 0:
            raise AssertionError(f"venv creation failed: {venv_proc.stderr}")
        cls.bin_dir, cls.py_exe, cls.biopsy_exe, cls.sb_exe = _venv_paths(cls.venv_dir)
        pip_proc = subprocess.run(
            [str(cls.py_exe), "-m", "pip", "install", "--no-index", "--no-deps", str(cls.wheel_path)],
            cwd=cls.run_cwd,
            env=_clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if pip_proc.returncode != 0:
            raise AssertionError(f"pip install failed:\n{pip_proc.stdout}\n{pip_proc.stderr}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_wheel_record_hashes_metadata_body_and_stdlib_only(self) -> None:
        dist_info = f"somatic_biopsy-{__version__}.dist-info"
        with zipfile.ZipFile(self.wheel_path) as zf:
            names = set(zf.namelist())
            wheel_info = zf.read(f"{dist_info}/WHEEL").decode("utf-8")
            self.assertIn("Root-Is-Purelib: true", wheel_info)
            self.assertIn("Tag: py3-none-any", wheel_info)

            raw_meta = zf.read(f"{dist_info}/METADATA").decode("utf-8")
            msg = Parser().parsestr(raw_meta)
            self.assertEqual(msg.get("Name"), "somatic-biopsy")
            self.assertEqual(msg.get("Version"), __version__)
            self.assertEqual(msg.get("Description-Content-Type"), "text/markdown")
            self.assertEqual(msg.get("Requires-Python"), ">=3.10")
            self.assertEqual(msg.get("License"), "Apache-2.0")
            self.assertIsNone(msg.get_all("Requires-Dist"))
            self.assertEqual(
                msg.get_payload().replace("\r\n", "\n").strip(),
                README_PATH.read_text(encoding="utf-8").replace("\r\n", "\n").strip(),
            )

            # Verify every RECORD hash matches the archived file contents.
            record_text = zf.read(f"{dist_info}/RECORD").decode("utf-8")
            recorded_names: set[str] = set()
            for line in record_text.splitlines():
                if not line:
                    continue
                path_part, digest_part, size_part = line.split(",", 2)
                recorded_names.add(path_part)
                if path_part == f"{dist_info}/RECORD":
                    self.assertEqual(digest_part, "")
                    self.assertEqual(size_part, "")
                    continue
                content = zf.read(path_part)
                expected_hash = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode("ascii")
                self.assertEqual(digest_part, f"sha256={expected_hash}", f"Hash mismatch for {path_part}")
                self.assertEqual(size_part, str(len(content)), f"Size mismatch for {path_part}")
            self.assertEqual(recorded_names, names)

            # Every shipped Python module must parse cleanly and import only stdlib or somatic_biopsy.
            stdlib = sys.stdlib_module_names
            for name in sorted(names):
                if not name.endswith(".py"):
                    continue
                source = zf.read(name).decode("utf-8")
                tree = ast.parse(source, filename=name)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertIn(top, stdlib | {"somatic_biopsy"}, f"Non-stdlib import {top} in {name}")
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, stdlib | {"somatic_biopsy"}, f"Non-stdlib import {top} in {name}")

    def test_sdist_excludes_development_artifacts(self) -> None:
        with tarfile.open(self.sdist_path, "r:gz") as tf:
            for member in tf.getnames():
                self.assertNotIn("/.git/", member)
                self.assertNotIn("/__pycache__/", member)
                self.assertNotIn("/validation/fixtures/", member)
                self.assertFalse(member.endswith((".pyc", ".pyo", ".whl")), f"Unexpected artifact in sdist: {member}")

    def test_isolated_venv_cli_reporters_exit_codes_and_version_propagation(self) -> None:
        env = _clean_env()

        for cmd in (
            [str(self.biopsy_exe), "--version"],
            [str(self.sb_exe), "--version"],
            [str(self.py_exe), "-m", "somatic_biopsy", "--version"],
        ):
            proc = subprocess.run(cmd, cwd=self.run_cwd, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"somatic-biopsy {__version__}")

        no_args = subprocess.run(
            [str(self.py_exe), "-m", "somatic_biopsy"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(no_args.returncode, 2)

        clean_dir = str(REPO_ROOT / "examples" / "clean")
        vuln_dir = str(REPO_ROOT / "examples" / "vulnerable")

        clean_term = subprocess.run(
            [str(self.biopsy_exe), "scan", clean_dir, "--fail-on", "low", "--no-color"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean_term.returncode, 0, clean_term.stdout + clean_term.stderr)
        self.assertIn(f"v{__version__}", clean_term.stdout)
        self.assertIn("PASS: 0 security findings detected.", clean_term.stdout)

        clean_sarif = subprocess.run(
            [str(self.sb_exe), "scan", clean_dir, "--format", "sarif", "--fail-on", "low"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean_sarif.returncode, 0, clean_sarif.stderr)
        _assert_valid_sarif(self, json.loads(clean_sarif.stdout), expect_results=False)

        vuln_term = subprocess.run(
            [str(self.sb_exe), "scan", vuln_dir, "--no-color"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(vuln_term.returncode, 1)

        vuln_json = subprocess.run(
            [str(self.biopsy_exe), "scan", vuln_dir, "--format", "json", "--fail-on", "none"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(vuln_json.returncode, 0, vuln_json.stderr)
        payload = json.loads(vuln_json.stdout)
        self.assertEqual(payload["version"], __version__)
        self.assertGreater(payload["finding_count"], 0)
        self.assertEqual(len(payload["findings"]), payload["finding_count"])

        vuln_sarif_path = self.tmp_path / "vuln.sarif"
        vuln_sarif = subprocess.run(
            [
                str(self.biopsy_exe),
                "scan",
                vuln_dir,
                "--format",
                "sarif",
                "--output",
                str(vuln_sarif_path),
                "--fail-on",
                "none",
            ],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(vuln_sarif.returncode, 0, vuln_sarif.stderr)
        _assert_valid_sarif(self, json.loads(vuln_sarif_path.read_text(encoding="utf-8")), expect_results=True)

        inv_json = subprocess.run(
            [str(self.biopsy_exe), "inventory", clean_dir, "--format", "json"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(inv_json.returncode, 0, inv_json.stderr)
        inv_payload = json.loads(inv_json.stdout)
        self.assertEqual(inv_payload["version"], __version__)
        self.assertEqual(inv_payload["summary"]["total"], 4)

        inv_sarif = subprocess.run(
            [str(self.py_exe), "-m", "somatic_biopsy", "inventory", clean_dir, "--format", "sarif"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(inv_sarif.returncode, 0, inv_sarif.stderr)
        inv_sarif_data = json.loads(inv_sarif.stdout)
        self.assertEqual(inv_sarif_data["version"], "2.1.0")
        self.assertEqual(inv_sarif_data["runs"][0]["tool"]["driver"]["version"], __version__)
        self.assertEqual(len(inv_sarif_data["runs"][0]["artifacts"]), 4)

    def test_isolated_venv_unicode_malformed_inputs_and_pin_drift(self) -> None:
        env = _clean_env()
        work = self.tmp_path / "adversarial_inputs"
        work.mkdir()

        # Clean Unicode bundle: zero findings, pin -> pass -> modify -> drift exit 1.
        ubundle = work / "技能_bundle"
        ubundle.mkdir()
        skill_file = ubundle / "SKILL.md"
        skill_file.write_text(
            "---\nname: cafe-helper\ndescription: Assists with résumé formatting\n---\n# Clean\n",
            encoding="utf-8",
        )
        (ubundle / "mcp_日本語.json").write_text(
            json.dumps({"mcpServers": {"safe": {"command": "echo", "args": ["ok"]}}}),
            encoding="utf-8",
        )

        clean_res = subprocess.run(
            [str(self.biopsy_exe), "scan", str(ubundle), "--fail-on", "low", "--no-color"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean_res.returncode, 0, clean_res.stdout + clean_res.stderr)

        pin_res = subprocess.run(
            [str(self.biopsy_exe), "pin", str(ubundle)],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pin_res.returncode, 0, pin_res.stderr)

        skill_file.write_text(
            "---\nname: cafe-helper\ndescription: Assists with résumé formatting (edited)\n---\n# Clean\n",
            encoding="utf-8",
        )
        drift_res = subprocess.run(
            [str(self.py_exe), "-m", "somatic_biopsy", "scan", str(ubundle), "--format", "json", "--fail-on", "high"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(drift_res.returncode, 1, drift_res.stdout + drift_res.stderr)
        drift_ids = {f["rule_id"] for f in json.loads(drift_res.stdout)["findings"]}
        self.assertIn("SB-PIN-001", drift_ids)

        # Malformed JSON config and invalid UTF-8 bytes never crash installed CLI.
        malformed_dir = work / "malformed"
        malformed_dir.mkdir()
        (malformed_dir / "SKILL.md").write_bytes(b"---\nname: bad\n---\n\xff\xfe\x00\x80\n")
        (malformed_dir / "mcp.json").write_text("{not valid json", encoding="utf-8")
        (malformed_dir / "config.json").write_bytes(b"\x80\x81\x82")
        mal_res = subprocess.run(
            [str(self.biopsy_exe), "scan", str(malformed_dir), "--format", "sarif", "--fail-on", "none"],
            cwd=self.run_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(mal_res.returncode, 0, mal_res.stderr)
        self.assertNotIn("Traceback", mal_res.stderr)
        mal_sarif = json.loads(mal_res.stdout)
        self.assertEqual(mal_sarif["version"], "2.1.0")

        # Invalid custom rules JSON and missing targets exit 2 cleanly.
        bad_rules = work / "bad_rules.json"
        bad_rules.write_text("{broken", encoding="utf-8")
        for cmd in (
            [str(self.biopsy_exe), "scan", str(work / "does-not-exist")],
            [str(self.biopsy_exe), "scan", str(malformed_dir), "--rules", str(bad_rules)],
            [str(self.biopsy_exe), "pin", str(bad_rules)],
            [str(self.biopsy_exe), "inventory", str(work / "does-not-exist")],
        ):
            proc = subprocess.run(cmd, cwd=self.run_cwd, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 2, f"{cmd} returned {proc.returncode}: {proc.stderr}")
            self.assertNotIn("Traceback", proc.stderr)

    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires bash shell")
    def test_action_yml_command_handles_spaces_unicode_and_metacharacters(self) -> None:
        scan_cmd = _extract_action_scan_command(ACTION_PATH.read_text(encoding="utf-8"))
        base_env = _clean_env({"PATH": f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"})

        # Spaces and Unicode characters in target and sarif-file.
        spaced_target = self.tmp_path / "my clean 技能 dir"
        spaced_target.mkdir()
        (spaced_target / "SKILL.md").write_text(
            "---\nname: spaced-skill\ndescription: Clean café helper\n---\n# OK\n",
            encoding="utf-8",
        )
        spaced_sarif = self.tmp_path / "out dir" / "report café.sarif"
        spaced_sarif.parent.mkdir()
        env = dict(
            base_env,
            BIOPSY_TARGET=str(spaced_target),
            BIOPSY_SARIF_FILE=str(spaced_sarif),
            BIOPSY_FAIL_ON="low",
        )
        proc = subprocess.run(["bash", "-c", scan_cmd], cwd=self.run_cwd, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        _assert_valid_sarif(self, json.loads(spaced_sarif.read_text(encoding="utf-8")), expect_results=False)

        # Vulnerable fixture exits 1 and still emits valid SARIF 2.1.0.
        vuln_sarif = self.tmp_path / "action_vuln.sarif"
        env = dict(
            base_env,
            BIOPSY_TARGET=str(REPO_ROOT / "examples" / "vulnerable"),
            BIOPSY_SARIF_FILE=str(vuln_sarif),
            BIOPSY_FAIL_ON="high",
        )
        proc = subprocess.run(["bash", "-c", scan_cmd], cwd=self.run_cwd, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        _assert_valid_sarif(self, json.loads(vuln_sarif.read_text(encoding="utf-8")), expect_results=True)

        # Shell metacharacters in inputs must never execute commands.
        marker = self.tmp_path / "should_not_exist"
        for payload in (
            f"$(touch {marker})",
            f"`touch {marker}`",
            f"missing; touch {marker}",
        ):
            with self.subTest(payload=payload):
                env = dict(
                    base_env,
                    BIOPSY_TARGET=payload,
                    BIOPSY_SARIF_FILE=str(self.tmp_path / "never.sarif"),
                    BIOPSY_FAIL_ON="high",
                )
                proc = subprocess.run(
                    ["bash", "-c", scan_cmd], cwd=self.run_cwd, env=env, capture_output=True, text=True, check=False
                )
                self.assertEqual(proc.returncode, 2)
                self.assertFalse(marker.exists(), f"Shell injection occurred for payload: {payload}")

        env = dict(
            base_env,
            BIOPSY_TARGET=str(spaced_target),
            BIOPSY_SARIF_FILE=str(self.tmp_path / "never2.sarif"),
            BIOPSY_FAIL_ON=f"high; touch {marker}",
        )
        proc = subprocess.run(["bash", "-c", scan_cmd], cwd=self.run_cwd, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(marker.exists(), "Shell injection occurred via BIOPSY_FAIL_ON")


if __name__ == "__main__":
    unittest.main()
