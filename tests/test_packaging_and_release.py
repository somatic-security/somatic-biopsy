from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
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
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"


def _extract_toml_section(content: str, section: str) -> str:
    pattern = rf"^\[{re.escape(section)}\]\s*$(.*?)(?=^\[|\Z)"
    match = re.search(pattern, content, flags=re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"Missing TOML section [{section}] in pyproject.toml")
    return match.group(1)


def _extract_top_level_block(content: str, key: str) -> str:
    pattern = rf"^{re.escape(key)}:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)"
    match = re.search(pattern, content, flags=re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"Missing top-level YAML key '{key}:'")
    return match.group(1)


def _copy_package_sources(dest: Path) -> None:
    for name in ("pyproject.toml", "MANIFEST.in", "README.md", "LICENSE", "CHANGELOG.md"):
        shutil.copy2(REPO_ROOT / name, dest / name)
    shutil.copytree(
        REPO_ROOT / "src",
        dest / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )


def _build_wheel_and_sdist(source_dir: Path, out_dir: Path) -> tuple[Path, Path]:
    script = """
import sys
from pathlib import Path
from setuptools import build_meta

out_dir = Path(sys.argv[1])
wheel_name = build_meta.build_wheel(str(out_dir))
sdist_name = build_meta.build_sdist(str(out_dir))
print(wheel_name)
print(sdist_name)
"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(out_dir)],
        cwd=source_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"Package build failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    wheel_path = out_dir / lines[-2]
    sdist_path = out_dir / lines[-1]
    return wheel_path, sdist_path


def _has_module(name: str) -> bool:
    try:
        __import__(name)
    except ImportError:
        return False
    return True


class TestPackagingMetadataAndReleaseReadiness(unittest.TestCase):
    def test_pyproject_metadata_zero_deps_and_entry_points(self) -> None:
        raw = PYPROJECT_PATH.read_text(encoding="utf-8")

        build_sys = _extract_toml_section(raw, "build-system")
        self.assertIn("setuptools>=68.0", build_sys)
        self.assertIn('build-backend = "setuptools.build_meta"', build_sys)

        project = _extract_toml_section(raw, "project")
        self.assertRegex(project, re.compile(r'^name\s*=\s*"somatic-biopsy"\s*$', re.MULTILINE))
        self.assertRegex(project, re.compile(rf'^version\s*=\s*"{re.escape(__version__)}"\s*$', re.MULTILINE))
        self.assertRegex(project, re.compile(r'^requires-python\s*=\s*">=3\.10"\s*$', re.MULTILINE))
        self.assertRegex(project, re.compile(r"^dependencies\s*=\s*\[\s*\]\s*$", re.MULTILINE))
        self.assertIn('readme = "README.md"', project)
        self.assertNotIn("optional-dependencies", raw)

        for py_ver in ("3.10", "3.11", "3.12", "3.13"):
            self.assertIn(f'"Programming Language :: Python :: {py_ver}"', project)
        self.assertIn('"Programming Language :: Python :: 3 :: Only"', project)
        self.assertIn('"Operating System :: OS Independent"', project)
        self.assertIn('"License :: OSI Approved :: Apache Software License"', project)

        scripts = _extract_toml_section(raw, "project.scripts")
        self.assertRegex(scripts, re.compile(r'^biopsy\s*=\s*"somatic_biopsy\.cli:main"\s*$', re.MULTILINE))
        self.assertRegex(scripts, re.compile(r'^somatic-biopsy\s*=\s*"somatic_biopsy\.cli:main"\s*$', re.MULTILINE))

        urls = _extract_toml_section(raw, "project.urls")
        for key in ("Homepage", "Documentation", "Repository", "Issues", "Changelog"):
            self.assertRegex(urls, re.compile(rf"^{key}\s*=", re.MULTILINE))

        tool_st = _extract_toml_section(raw, "tool.setuptools")
        self.assertIn('license-files = ["LICENSE"]', tool_st)

        self.assertTrue(MANIFEST_PATH.is_file())
        manifest_text = MANIFEST_PATH.read_text(encoding="utf-8")
        for name in ("LICENSE", "README.md", "CHANGELOG.md"):
            self.assertIn(name, manifest_text)

    def test_changelog_matches_version_and_release_notes(self) -> None:
        self.assertTrue(CHANGELOG_PATH.is_file(), "Missing CHANGELOG.md")
        changelog = CHANGELOG_PATH.read_text(encoding="utf-8")
        self.assertIn(f"## [{__version__}]", changelog)
        self.assertIn("## [0.1.0]", changelog)
        self.assertNotIn("\r", CHANGELOG_PATH.read_bytes().decode("utf-8"))

    def test_action_yml_supports_version_tag_pinning_safely(self) -> None:
        raw = ACTION_PATH.read_bytes()
        self.assertNotIn(b"\r", raw, "action.yml must use LF line endings")
        content = raw.decode("utf-8")
        self.assertNotIn("\t", content)
        self.assertEqual(content.count("${{"), content.count("}}"))

        # External callers run composite actions in github.workspace, not action dir.
        self.assertNotIn("pip install .", content)
        self.assertIn("github.action_path", content)
        self.assertIn("--no-deps", content)
        self.assertIn('BIOPSY_ACTION_PATH: ${{ github.action_path }}', content)
        self.assertIn('pip install --no-deps "$BIOPSY_ACTION_PATH"', content)

        # Action inputs must be passed via env rather than raw bash interpolation.
        self.assertNotIn('"${{ inputs.', content)
        for env_name, input_name in (
            ("BIOPSY_TARGET", "target"),
            ("BIOPSY_SARIF_FILE", "sarif-file"),
            ("BIOPSY_FAIL_ON", "fail-on"),
        ):
            self.assertIn(f"{env_name}: ${{{{ inputs.{input_name} }}}}", content)

    def test_release_workflow_validates_tag_and_publishes_safely(self) -> None:
        self.assertTrue(RELEASE_WORKFLOW_PATH.is_file(), "Missing .github/workflows/release.yml")
        content = RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")

        on_block = _extract_top_level_block(content, "on")
        self.assertIn('tags: ["v*"]', on_block)
        self.assertIn("release:", on_block)
        self.assertIn("types: [published]", on_block)
        self.assertIn("workflow_dispatch:", on_block)

        top_perms = _extract_top_level_block(content, "permissions")
        self.assertIn("contents: read", top_perms)
        self.assertNotIn("id-token: write", top_perms)

        self.assertIn("python -m build", content)
        self.assertIn("twine check --strict dist/*", content)
        self.assertIn('pip" install --no-deps dist/*.whl', content)
        self.assertIn('python" -m somatic_biopsy --version', content)
        self.assertIn("if: github.event_name == 'release'", content)
        self.assertIn("id-token: write", content)
        self.assertIn("pypa/gh-action-pypi-publish@release/v1", content)

    def test_readme_features_pipx_pip_and_pinned_action_tag(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn("pipx install somatic-biopsy", readme)
        self.assertIn("pip install somatic-biopsy", readme)
        self.assertIn(f"git+https://github.com/somatic-security/somatic-biopsy.git@v{__version__}", readme)
        self.assertIn(f"uses: somatic-security/somatic-biopsy@v{__version__}", readme)
        self.assertIn("python3 -m somatic_biopsy", readme)
        self.assertIn("CHANGELOG.md", readme)

    def test_module_entrypoint_prints_version(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "somatic_biopsy", "--version"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), f"somatic-biopsy {__version__}")


class TestWheelAndSdistBuildAndInstall(unittest.TestCase):
    @unittest.skipUnless(_has_module("setuptools") and _has_module("wheel"), "setuptools and wheel required to build distributions")
    def test_wheel_and_sdist_contents_zero_deps_and_isolated_cli_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_copy = tmp_path / "pkg_src"
            dist_dir = tmp_path / "dist"
            src_copy.mkdir()
            dist_dir.mkdir()
            _copy_package_sources(src_copy)

            wheel_path, sdist_path = _build_wheel_and_sdist(src_copy, dist_dir)
            self.assertTrue(wheel_path.is_file(), f"Wheel not created: {wheel_path}")
            self.assertTrue(sdist_path.is_file(), f"Sdist not created: {sdist_path}")
            self.assertEqual(wheel_path.name, f"somatic_biopsy-{__version__}-py3-none-any.whl")
            self.assertIn(
                sdist_path.name,
                {f"somatic_biopsy-{__version__}.tar.gz", f"somatic-biopsy-{__version__}.tar.gz"},
            )

            # Inspect wheel archive contents, metadata, entry points, and license.
            with zipfile.ZipFile(wheel_path) as zf:
                names = set(zf.namelist())
                for required in (
                    "somatic_biopsy/__init__.py",
                    "somatic_biopsy/__main__.py",
                    "somatic_biopsy/cli.py",
                    "somatic_biopsy/engine.py",
                    "somatic_biopsy/scanners/gguf.py",
                    "somatic_biopsy/scanners/archive.py",
                    "somatic_biopsy/scanners/packages.py",
                ):
                    self.assertIn(required, names)

                forbidden = [n for n in names if n.startswith(("tests/", "examples/", "validation/", ".git/"))]
                self.assertEqual(forbidden, [], f"Unexpected non-package files in wheel: {forbidden}")

                dist_info = f"somatic_biopsy-{__version__}.dist-info"
                meta_msg = Parser().parsestr(zf.read(f"{dist_info}/METADATA").decode("utf-8"))
                self.assertEqual(meta_msg.get("Name"), "somatic-biopsy")
                self.assertEqual(meta_msg.get("Version"), __version__)
                self.assertEqual(meta_msg.get("Requires-Python"), ">=3.10")
                self.assertIsNone(meta_msg.get_all("Requires-Dist"), "Wheel must declare zero runtime dependencies")

                entry_points = zf.read(f"{dist_info}/entry_points.txt").decode("utf-8")
                self.assertIn("biopsy = somatic_biopsy.cli:main", entry_points)
                self.assertIn("somatic-biopsy = somatic_biopsy.cli:main", entry_points)

                license_files = [n for n in names if n.startswith(f"{dist_info}/") and "LICENSE" in n]
                self.assertTrue(license_files, f"Expected LICENSE in {dist_info}, got {sorted(names)}")

            # Inspect sdist archive contents and PKG-INFO metadata.
            with tarfile.open(sdist_path, "r:gz") as tf:
                members = set(tf.getnames())
                prefix = sdist_path.name.removesuffix(".tar.gz")
                for required in (
                    f"{prefix}/pyproject.toml",
                    f"{prefix}/README.md",
                    f"{prefix}/LICENSE",
                    f"{prefix}/CHANGELOG.md",
                    f"{prefix}/PKG-INFO",
                    f"{prefix}/src/somatic_biopsy/__init__.py",
                    f"{prefix}/src/somatic_biopsy/__main__.py",
                    f"{prefix}/src/somatic_biopsy/cli.py",
                ):
                    self.assertIn(required, members)

                pkg_info_fp = tf.extractfile(f"{prefix}/PKG-INFO")
                self.assertIsNotNone(pkg_info_fp)
                assert pkg_info_fp is not None
                pkg_meta = Parser().parsestr(pkg_info_fp.read().decode("utf-8"))
                self.assertEqual(pkg_meta.get("Name"), "somatic-biopsy")
                self.assertEqual(pkg_meta.get("Version"), __version__)
                self.assertEqual(pkg_meta.get("Requires-Python"), ">=3.10")
                self.assertIsNone(pkg_meta.get_all("Requires-Dist"), "Sdist must declare zero runtime dependencies")

            # Install the built wheel offline into an isolated prefix (zero deps) and smoke-test CLIs.
            prefix_dir = tmp_path / "install_prefix"
            run_cwd = tmp_path / "outside_repo"
            run_cwd.mkdir()
            pip_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "install",
                    "--no-index",
                    "--no-deps",
                    "--no-compile",
                    "--ignore-installed",
                    "--prefix",
                    str(prefix_dir),
                    str(wheel_path),
                ],
                cwd=run_cwd,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pip_proc.returncode, 0, f"pip install failed:\n{pip_proc.stdout}\n{pip_proc.stderr}")

            site_candidates = [
                p.parent.parent
                for p in prefix_dir.rglob("somatic_biopsy/__init__.py")
                if p.is_file()
            ]
            if not site_candidates:
                installed_files = sorted(str(p.relative_to(prefix_dir)) for p in prefix_dir.rglob("*"))
                self.fail(
                    f"Could not find installed site-packages under {prefix_dir}\n"
                    f"pip stdout:\n{pip_proc.stdout}\n"
                    f"contents: {installed_files}"
                )
            site_dir = site_candidates[0]

            biopsy_name = "biopsy.exe" if os.name == "nt" else "biopsy"
            sb_name = "somatic-biopsy.exe" if os.name == "nt" else "somatic-biopsy"
            bin_dir = prefix_dir / ("Scripts" if os.name == "nt" else "bin")
            if not (bin_dir / biopsy_name).is_file():
                matches = [p.parent for p in prefix_dir.rglob(biopsy_name) if p.is_file()]
                if matches:
                    bin_dir = matches[0]
            biopsy_bin = bin_dir / biopsy_name
            sb_bin = bin_dir / sb_name
            self.assertTrue(biopsy_bin.is_file(), f"Missing console script: {biopsy_bin}")
            self.assertTrue(sb_bin.is_file(), f"Missing console script: {sb_bin}")

            env = {
                k: v
                for k, v in os.environ.items()
                if k != "PYTHONPATH"
            }
            env["PYTHONPATH"] = str(site_dir)

            for cmd in (
                [str(biopsy_bin), "--version"],
                [str(sb_bin), "--version"],
                [sys.executable, "-m", "somatic_biopsy", "--version"],
            ):
                proc = subprocess.run(cmd, cwd=run_cwd, env=env, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"{cmd} failed: {proc.stderr}")
                self.assertEqual(proc.stdout.strip(), f"somatic-biopsy {__version__}")

            clean_proc = subprocess.run(
                [str(biopsy_bin), "scan", str(REPO_ROOT / "examples" / "clean"), "--no-color"],
                cwd=run_cwd,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean_proc.returncode, 0, clean_proc.stdout + clean_proc.stderr)

            vuln_proc = subprocess.run(
                [str(biopsy_bin), "scan", str(REPO_ROOT / "examples" / "vulnerable"), "--no-color"],
                cwd=run_cwd,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(vuln_proc.returncode, 1, vuln_proc.stdout + vuln_proc.stderr)


if __name__ == "__main__":
    unittest.main()
