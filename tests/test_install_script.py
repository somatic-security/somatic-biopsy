from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from somatic_biopsy.scanners.code import scan_code_file

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install.sh"
README_PATH = REPO_ROOT / "README.md"


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_fake_repo(root: Path, clean_rc: int = 0, vuln_rc: int = 1, create_venv: bool = True) -> Path:
    repo = root / "repo"
    (repo / "src" / "somatic_biopsy").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "examples" / "clean").mkdir(parents=True)
    (repo / "examples" / "vulnerable").mkdir(parents=True)
    (repo / "pyproject.toml").write_text("[project]\nname = 'somatic-biopsy'\n", encoding="utf-8")

    script_copy = repo / "scripts" / "install.sh"
    shutil.copy2(INSTALL_SCRIPT, script_copy)
    script_copy.chmod(script_copy.stat().st_mode | stat.S_IXUSR)

    if create_venv:
        venv_bin = repo / ".venv" / "bin"
        venv_bin.mkdir(parents=True)
        _write_executable(
            venv_bin / "python",
            "#!/bin/sh\nexit 0\n",
        )
        _write_executable(
            venv_bin / "pip",
            f"""#!/bin/sh
printf '%s\\n' "$*" >> "{repo / 'pip.log'}"
cat > "{venv_bin / 'biopsy'}" <<'BIN'
#!/bin/sh
case "$*" in
  *examples/clean/*) exit {clean_rc} ;;
  *examples/vulnerable/*) exit {vuln_rc} ;;
  *) exit 2 ;;
esac
BIN
cat > "{venv_bin / 'somatic-biopsy'}" <<'BIN'
#!/bin/sh
exit 0
BIN
chmod +x "{venv_bin / 'biopsy'}" "{venv_bin / 'somatic-biopsy'}"
""",
        )

    return repo


def _make_env(home: Path, path: str, python_bin: str | None = None) -> dict[str, str]:
    env = {
        "HOME": str(home),
        "PATH": path,
        "LC_ALL": "C",
    }
    if python_bin is not None:
        env["PYTHON"] = python_bin
    return env


class TestInstallScriptContract(unittest.TestCase):
    def test_script_exists_lf_only_executable_and_biopsy_clean(self) -> None:
        self.assertTrue(INSTALL_SCRIPT.is_file(), "Missing scripts/install.sh")
        raw = INSTALL_SCRIPT.read_bytes()
        self.assertNotIn(b"\r", raw, "scripts/install.sh must use LF line endings")
        self.assertTrue(raw.startswith(b"#!/bin/sh\n"), "scripts/install.sh must start with #!/bin/sh")
        if os.name != "nt":
            mode = INSTALL_SCRIPT.stat().st_mode
            self.assertTrue(mode & stat.S_IXUSR, "scripts/install.sh must be executable")
        self.assertEqual(scan_code_file(INSTALL_SCRIPT), [])

    def test_readme_quickstart_uses_install_script_and_avoids_bare_pip(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"^## 30-Second Quickstart\n(.*?)(?=^## )",
            readme,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "Missing '## 30-Second Quickstart' section in README.md")
        section = match.group(1)

        self.assertIn("./scripts/install.sh", section)
        self.assertIn("python3 -m venv .venv", section)
        self.assertIn(".venv/bin/pip install -e .", section)
        self.assertIn("examples/clean/", section)
        self.assertIn("examples/vulnerable/", section)
        self.assertIn("exit 0", section)
        self.assertIn("exit 1", section)
        self.assertIn("curl | sh", section)
        self.assertNotIn("&& pip install -e .", section)
        self.assertNotRegex(section, re.compile(r"(?<!\.venv/bin/)pip install -e \."))

    @unittest.skipIf(os.name == "nt", "POSIX shell syntax checks run on Unix")
    def test_shell_syntax_valid(self) -> None:
        for shell in ("sh", "bash"):
            shell_path = shutil.which(shell)
            if shell_path is None:
                continue
            with self.subTest(shell=shell):
                proc = subprocess.run(
                    [shell_path, "-n", str(INSTALL_SCRIPT)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)


@unittest.skipIf(os.name == "nt", "POSIX install script execution tests run on Unix")
class TestInstallScriptBehavior(unittest.TestCase):
    def test_fails_cleanly_outside_repository_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            standalone = tmp_path / "install.sh"
            shutil.copy2(INSTALL_SCRIPT, standalone)
            standalone.chmod(standalone.stat().st_mode | stat.S_IXUSR)

            proc = subprocess.run(
                [str(standalone)],
                cwd=tmp_path,
                env=_make_env(tmp_path / "home", os.environ.get("PATH", "/usr/bin:/bin")),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("repository root", proc.stderr)
            self.assertIn("git clone", proc.stderr)

    def test_help_and_unexpected_argument(self) -> None:
        help_proc = subprocess.run(
            [str(INSTALL_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("Usage:", help_proc.stdout)

        bad_proc = subprocess.run(
            [str(INSTALL_SCRIPT), "--bogus"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_proc.returncode, 2)
        self.assertIn("Unexpected argument", bad_proc.stderr)

    def test_rejects_python_below_3_10_and_missing_venv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _make_fake_repo(tmp_path)
            home = tmp_path / "home"
            base_path = os.environ.get("PATH", "/usr/bin:/bin")

            old_py = tmp_path / "python39"
            _write_executable(
                old_py,
                """#!/bin/sh
case "$*" in
  *sys.version_info*)
    case "$*" in
      *print*) printf '3.9.18\\n'; exit 0 ;;
      *) exit 1 ;;
    esac
    ;;
esac
exit 0
""",
            )
            proc = subprocess.run(
                [str(repo / "scripts" / "install.sh")],
                cwd=repo,
                env=_make_env(home, base_path, python_bin=str(old_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Python 3.10+", proc.stderr)
            self.assertIn("3.9.18", proc.stderr)

            no_venv_py = tmp_path / "python_no_venv"
            _write_executable(
                no_venv_py,
                """#!/bin/sh
case "$*" in
  *ensurepip*) exit 1 ;;
  *) exit 0 ;;
esac
""",
            )
            proc = subprocess.run(
                [str(repo / "scripts" / "install.sh")],
                cwd=repo,
                env=_make_env(home, base_path, python_bin=str(no_venv_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("venv", proc.stderr)
            self.assertIn("python3-venv", proc.stderr)

    def test_creates_venv_when_missing_and_reuses_on_rerun(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _make_fake_repo(tmp_path, create_venv=False)
            home = tmp_path / "home"
            base_path = os.environ.get("PATH", "/usr/bin:/bin")

            fake_py = tmp_path / "fake_python3"
            _write_executable(
                fake_py,
                """#!/bin/sh
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  venv_dir="$3"
  mkdir -p "$venv_dir/bin"
  cat > "$venv_dir/bin/python" <<'PY'
#!/bin/sh
exit 0
PY
  cat > "$venv_dir/bin/pip" <<PIP
#!/bin/sh
printf '%s\\n' "\\$*" >> "$venv_dir/pip.log"
cat > "$venv_dir/bin/biopsy" <<'BIN'
#!/bin/sh
case "\\$*" in
  *examples/clean/*) exit 0 ;;
  *examples/vulnerable/*) exit 1 ;;
  *) exit 2 ;;
esac
BIN
cat > "$venv_dir/bin/somatic-biopsy" <<'BIN'
#!/bin/sh
exit 0
BIN
chmod +x "$venv_dir/bin/biopsy" "$venv_dir/bin/somatic-biopsy"
PIP
  chmod +x "$venv_dir/bin/python" "$venv_dir/bin/pip"
  exit 0
fi
exit 0
""",
            )

            # First run: creates .venv, links binaries, warns about missing PATH entry
            proc1 = subprocess.run(
                [str(repo / "scripts" / "install.sh")],
                cwd=tmp_path,
                env=_make_env(home, base_path, python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            self.assertIn("Creating virtual environment", proc1.stdout)
            self.assertIn("not on your PATH", proc1.stderr)

            local_bin = home / ".local" / "bin"
            biopsy_link = local_bin / "biopsy"
            sb_link = local_bin / "somatic-biopsy"
            self.assertTrue(biopsy_link.is_symlink())
            self.assertTrue(sb_link.is_symlink())
            self.assertEqual(biopsy_link.resolve(), (repo / ".venv" / "bin" / "biopsy").resolve())
            self.assertEqual(sb_link.resolve(), (repo / ".venv" / "bin" / "somatic-biopsy").resolve())

            pip_log = (repo / ".venv" / "pip.log").read_text(encoding="utf-8")
            self.assertIn(f"install -e {repo.resolve()}", pip_log)

            # Replace biopsy link with a dangling symlink and add ~/.local/bin to PATH
            biopsy_link.unlink()
            biopsy_link.symlink_to(tmp_path / "nonexistent-target")
            proc2 = subprocess.run(
                [str(repo / "scripts" / "install.sh")],
                cwd=repo,
                env=_make_env(home, f"{local_bin}:{base_path}", python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("Reusing existing virtual environment", proc2.stdout)
            self.assertNotIn("not on your PATH", proc2.stderr)
            self.assertEqual(biopsy_link.resolve(), (repo / ".venv" / "bin" / "biopsy").resolve())

    def test_refuses_to_overwrite_non_symlink_and_checks_verification_exit_codes(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _make_fake_repo(tmp_path)
            home = tmp_path / "home"
            local_bin = home / ".local" / "bin"
            local_bin.mkdir(parents=True)
            existing = local_bin / "biopsy"
            existing.write_text("user binary\n", encoding="utf-8")

            proc = subprocess.run(
                [str(repo / "scripts" / "install.sh")],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("non-symlink", proc.stderr)
            self.assertEqual(existing.read_text(encoding="utf-8"), "user binary\n")

        for label, clean_rc, vuln_rc, expected_err in [
            ("clean-fails", 1, 1, "Clean fixture verification failed"),
            ("vuln-passes", 0, 0, "Vulnerable fixture verification failed"),
            ("vuln-errors", 0, 2, "Vulnerable fixture verification failed"),
        ]:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                repo = _make_fake_repo(tmp_path, clean_rc=clean_rc, vuln_rc=vuln_rc)
                proc = subprocess.run(
                    [str(repo / "scripts" / "install.sh")],
                    cwd=repo,
                    env=_make_env(tmp_path / "home", base_path),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(expected_err, proc.stderr)
