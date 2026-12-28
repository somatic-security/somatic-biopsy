from __future__ import annotations

import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from somatic_biopsy.cli import main as cli_main
from somatic_biopsy.scanners.code import scan_code_file

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install_source.sh"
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

    script_copy = repo / "scripts" / "install_source.sh"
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


def _make_fake_python_script(
    path: Path,
    *,
    version_ok: bool = True,
    version_str: str = "3.12.3",
    has_venv: bool = True,
    venv_fail: bool = False,
    pip_exit: int = 0,
    create_biopsy: bool = True,
    biopsy_executable: bool = True,
    create_sb: bool = True,
    sb_executable: bool = True,
    clean_rc: int = 0,
    vuln_rc: int = 1,
) -> None:
    biopsy_setup = ""
    if create_biopsy:
        biopsy_chmod = 'chmod +x "$venv_dir/bin/biopsy"' if biopsy_executable else 'chmod 644 "$venv_dir/bin/biopsy"'
        biopsy_setup = f"""cat > "$venv_dir/bin/biopsy" <<'BIN'
#!/bin/sh
case "$*" in
  *examples/clean/*) exit {clean_rc} ;;
  *examples/vulnerable/*) exit {vuln_rc} ;;
  *) exit 2 ;;
esac
BIN
{biopsy_chmod}"""

    sb_setup = ""
    if create_sb:
        sb_chmod = (
            'chmod +x "$venv_dir/bin/somatic-biopsy"'
            if sb_executable
            else 'chmod 644 "$venv_dir/bin/somatic-biopsy"'
        )
        sb_setup = """cat > "$venv_dir/bin/somatic-biopsy" <<'BIN'
#!/bin/sh
exit 0
BIN
""" + sb_chmod

    venv_exit = 1 if venv_fail else 0
    ver_check_exit = 0 if version_ok else 1
    venv_import_exit = 0 if has_venv else 1
    print_version_cmd = (
        f"printf '%s\\n' '{version_str}'; exit 0" if version_str else "exit 1"
    )

    script = f"""#!/bin/sh
case "$*" in
  *sys.version_info*)
    case "$*" in
      *print*)
        {print_version_cmd}
        ;;
      *) exit {ver_check_exit} ;;
    esac
    ;;
  *ensurepip*)
    exit {venv_import_exit}
    ;;
esac
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  if [ "{venv_exit}" -ne 0 ]; then
    exit 1
  fi
  venv_dir="$3"
  mkdir -p "$venv_dir/bin" || exit 1
  cat > "$venv_dir/bin/python" <<'PY'
#!/bin/sh
exit 0
PY
  cat > "$venv_dir/bin/pip" <<'PIP'
#!/bin/sh
venv_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
printf '%s\\n' "$*" >> "$venv_dir/pip.log"
if [ "{pip_exit}" -ne 0 ]; then
  exit {pip_exit}
fi
{biopsy_setup}
{sb_setup}
PIP
  chmod +x "$venv_dir/bin/python" "$venv_dir/bin/pip"
  exit 0
fi
exit 0
"""
    _write_executable(path, script)


def _make_env(home: Path | None, path: str | None, python_bin: str | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    env: dict[str, str] = {"LC_ALL": "C"}
    if home is not None:
        env["HOME"] = str(home)
    if path is not None:
        env["PATH"] = path
    if python_bin is not None:
        env["PYTHON"] = python_bin
    if extra:
        env.update(extra)
    return env


class TestInstallScriptContract(unittest.TestCase):
    def test_script_exists_lf_only_executable_and_biopsy_clean(self) -> None:
        self.assertTrue(INSTALL_SCRIPT.is_file(), "Missing scripts/install_source.sh")
        raw = INSTALL_SCRIPT.read_bytes()
        self.assertNotIn(b"\r", raw, "scripts/install_source.sh must use LF line endings")
        self.assertTrue(raw.startswith(b"#!/bin/sh\n"), "scripts/install_source.sh must start with #!/bin/sh")
        if os.name != "nt":
            mode = INSTALL_SCRIPT.stat().st_mode
            self.assertTrue(mode & stat.S_IXUSR, "scripts/install_source.sh must be executable")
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

        self.assertNotIn("scripts/install.sh", section)
        self.assertIn("./scripts/install_source.sh", section)
        self.assertIn("scripts/install_source.sh", section)
        self.assertIn("./scripts/install_pip.sh", section)
        self.assertIn("scripts/install_pip.sh", section)
        self.assertIn("pipx", section)
        self.assertIn("PEP 668", section)
        self.assertIn("externally-managed-environment", section)
        self.assertIn("#### Linux", section)
        self.assertIn("#### macOS", section)
        self.assertIn("#### Windows", section)
        self.assertIn("python3 -m venv .venv", section)
        self.assertIn(".venv/bin/pip install -e .", section)
        self.assertIn("examples/clean/ --no-color", section)
        self.assertIn("examples/vulnerable/ --no-color", section)
        self.assertIn("exit 0", section)
        self.assertIn("exit 1", section)
        self.assertIn("curl | sh", section)
        self.assertNotIn("&& pip install -e .", section)
        self.assertNotIn("sudo pip", section)
        self.assertNotIn("--break-system-packages", section)
        self.assertNotRegex(section, re.compile(r"(?<!\.venv/bin/)pip install -e \."))

        code_blocks = "\n".join(re.findall(r"```[a-zA-Z]*\n(.*?)```", section, flags=re.DOTALL))
        self.assertNotRegex(code_blocks, re.compile(r"curl\b.*\|\s*(?:ba)?sh", re.IGNORECASE))
        self.assertIn("./scripts/install_source.sh", code_blocks)
        self.assertIn("./scripts/install_pip.sh", code_blocks)
        self.assertIn("pipx install somatic-biopsy", code_blocks)
        self.assertIn("python3 -m venv .venv", code_blocks)
        self.assertIn(".venv/bin/pip install -e .", code_blocks)
        self.assertIn("PYTHONPATH=src python3 -m somatic_biopsy.cli scan examples/clean/ --no-color", code_blocks)

    def test_git_tracks_executable_bit_on_install_script(self) -> None:
        git_bin = shutil.which("git")
        if git_bin is None or not (REPO_ROOT / ".git").exists():
            self.skipTest("git checkout unavailable")
        proc = subprocess.run(
            [git_bin, "ls-files", "-s", "--", "scripts/install_source.sh"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        line = proc.stdout.strip()
        self.assertTrue(line, "scripts/install_source.sh must be tracked in git")
        mode = line.split()[0]
        self.assertEqual(mode, "100755", f"Expected git mode 100755, got {mode!r}")

    def test_example_fixtures_no_color_and_sarif_validity(self) -> None:
        for name, expected_rc in [("clean", 0), ("vulnerable", 1)]:
            target = REPO_ROOT / "examples" / name
            with self.subTest(fixture=name, fmt="terminal"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["scan", str(target), "--no-color"])
                self.assertEqual(rc, expected_rc)
                self.assertNotIn("\x1b[", buf.getvalue(), "--no-color must not emit ANSI escapes")

            with self.subTest(fixture=name, fmt="sarif"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["scan", str(target), "--format", "sarif"])
                self.assertEqual(rc, expected_rc)
                sarif = json.loads(buf.getvalue())
                self.assertEqual(sarif["version"], "2.1.0")
                run0 = sarif["runs"][0]
                declared_rules = {r["id"] for r in run0["tool"]["driver"]["rules"]}
                results = run0["results"]
                if name == "clean":
                    self.assertEqual(results, [])
                else:
                    self.assertGreater(len(results), 0)
                    for item in results:
                        self.assertIn(item["ruleId"], declared_rules)
                        self.assertIn(item["level"], {"error", "warning", "note"})
                        loc = item["locations"][0]["physicalLocation"]
                        self.assertTrue(loc["artifactLocation"]["uri"])
                        self.assertGreaterEqual(loc["region"]["startLine"], 1)

    @unittest.skipIf(os.name == "nt", "POSIX shell syntax checks run on Unix")
    def test_shell_syntax_valid(self) -> None:
        for shell in ("sh", "dash", "bash"):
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
            standalone = tmp_path / "install_source.sh"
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
                [str(repo / "scripts" / "install_source.sh")],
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
                [str(repo / "scripts" / "install_source.sh")],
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
  mkdir -p "$venv_dir/bin" || exit 1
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
                [str(repo / "scripts" / "install_source.sh")],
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
            installed_paths = [
                Path(line.removeprefix("install -e ")).resolve()
                for line in pip_log.splitlines()
                if line.startswith("install -e ")
            ]
            self.assertIn(repo.resolve(), installed_paths, pip_log)

            # Replace biopsy link with a dangling symlink and add ~/.local/bin to PATH
            biopsy_link.unlink()
            biopsy_link.symlink_to(tmp_path / "nonexistent-target")
            proc2 = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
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
                [str(repo / "scripts" / "install_source.sh")],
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
                    [str(repo / "scripts" / "install_source.sh")],
                    cwd=repo,
                    env=_make_env(tmp_path / "home", base_path),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(expected_err, proc.stderr)

    def test_stdin_and_symlink_and_cdpath_resolution(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin)
        script_bytes = INSTALL_SCRIPT.read_bytes()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path, create_venv=False)
            fake_py = tmp_path / "fake_py"
            _make_fake_python_script(fake_py)

            # Piped stdin outside repo root fails cleanly with clone instructions
            proc_out = subprocess.run(
                [sh_bin],
                input=script_bytes,
                cwd=tmp_path,
                env=_make_env(home, base_path, python_bin=str(fake_py)),
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc_out.returncode, 1)
            self.assertIn(b"repository root", proc_out.stderr)
            self.assertIn(b"git clone", proc_out.stderr)

            # Symlink placed outside repo root invoked from outside repo fails cleanly
            ext_link = tmp_path / "install-link.sh"
            ext_link.symlink_to(repo / "scripts" / "install_source.sh")
            proc_sym = subprocess.run(
                [str(ext_link)],
                cwd=tmp_path,
                env=_make_env(home, base_path, python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sym.returncode, 1)
            self.assertIn("repository root", proc_sym.stderr)

            # Piped stdin inside repo root resolves cwd and succeeds
            proc_in = subprocess.run(
                [sh_bin],
                input=script_bytes,
                cwd=repo,
                env=_make_env(home, base_path, python_bin=str(fake_py)),
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc_in.returncode, 0, proc_in.stderr.decode("utf-8", "replace"))
            self.assertIn(b"Verification passed", proc_in.stdout)

            # Running ./install_source.sh from repo/scripts with hostile CDPATH set still resolves repo root
            decoy_dir = tmp_path / "decoy"
            decoy_dir.mkdir()
            proc_sub = subprocess.run(
                ["./install_source.sh"],
                cwd=repo / "scripts",
                env=_make_env(
                    home,
                    base_path,
                    python_bin=str(fake_py),
                    extra={"CDPATH": str(decoy_dir)},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sub.returncode, 0, proc_sub.stderr)
            self.assertIn("Reusing existing virtual environment", proc_sub.stdout)

    def test_unicode_spaces_and_special_chars_in_paths(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            parent = tmp_path / "my [biopsy] テスト repo"
            parent.mkdir()
            repo = _make_fake_repo(parent, create_venv=False)
            home_dir = tmp_path / "home dir ユーザー"
            home_dir.mkdir()
            py_dir = tmp_path / "py dir"
            py_dir.mkdir()
            fake_py = py_dir / "python 3"
            _make_fake_python_script(fake_py)

            # Trailing slash on HOME must not leave double slashes or break PATH match
            local_bin = home_dir / ".local" / "bin"
            proc = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=tmp_path,
                env=_make_env(None, f"{local_bin}:{base_path}", python_bin=str(fake_py), extra={"HOME": f"{home_dir}/"}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("not on your PATH", proc.stderr)
            self.assertNotIn("//.local/bin", proc.stdout)
            biopsy_link = local_bin / "biopsy"
            sb_link = local_bin / "somatic-biopsy"
            self.assertEqual(biopsy_link.resolve(), (repo / ".venv" / "bin" / "biopsy").resolve())
            self.assertEqual(sb_link.resolve(), (repo / ".venv" / "bin" / "somatic-biopsy").resolve())
            pip_log = (repo / ".venv" / "pip.log").read_text(encoding="utf-8")
            installed_paths = [
                Path(line.removeprefix("install -e ")).resolve()
                for line in pip_log.splitlines()
                if line.startswith("install -e ")
            ]
            self.assertIn(repo.resolve(), installed_paths, pip_log)

    def test_env_errors_partial_venv_and_install_failures(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")

        # -h exits 0; empty arg exits 2
        proc_h = subprocess.run([str(INSTALL_SCRIPT), "-h"], capture_output=True, text=True, check=False)
        self.assertEqual(proc_h.returncode, 0)
        self.assertIn("Usage:", proc_h.stdout)
        proc_empty_arg = subprocess.run([str(INSTALL_SCRIPT), ""], capture_output=True, text=True, check=False)
        self.assertEqual(proc_empty_arg.returncode, 2)
        self.assertIn("Unexpected argument", proc_empty_arg.stderr)

        # HOME unset or empty
        for label, home_val in [("unset", None), ("empty", Path(""))]:
            with self.subTest(home=label), tempfile.TemporaryDirectory() as tmp:
                repo = _make_fake_repo(Path(tmp))
                env = _make_env(None, base_path)
                if home_val is not None:
                    env["HOME"] = ""
                proc = subprocess.run([str(repo / "scripts" / "install_source.sh")], cwd=repo, env=env, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("HOME is not set", proc.stderr)

        # PYTHON missing / broken version printer
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _make_fake_repo(tmp_path)
            home = tmp_path / "home"
            proc_missing = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path, python_bin="definitely-missing-python399"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn("not found", proc_missing.stderr)

            unknown_py = tmp_path / "unknown_py"
            _make_fake_python_script(unknown_py, version_ok=False, version_str="")
            proc_unk = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path, python_bin=str(unknown_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_unk.returncode, 1)
            self.assertIn("unknown", proc_unk.stderr)

        # Existing .venv with Python < 3.10 fails cleanly
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _make_fake_repo(tmp_path, create_venv=True)
            _write_executable(repo / ".venv" / "bin" / "python", "#!/bin/sh\nexit 1\n")
            proc_old_venv = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(tmp_path / "home", base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_old_venv.returncode, 1)
            self.assertIn("older than 3.10", proc_old_venv.stderr)

        # Partial .venv (python exists, pip missing) is recreated cleanly
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _make_fake_repo(tmp_path, create_venv=False)
            venv_bin = repo / ".venv" / "bin"
            venv_bin.mkdir(parents=True)
            _write_executable(venv_bin / "python", "#!/bin/sh\nexit 0\n")
            fake_py = tmp_path / "fake_py"
            _make_fake_python_script(fake_py)
            proc_partial = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(tmp_path / "home", base_path, python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_partial.returncode, 0, proc_partial.stderr)
            self.assertIn("Creating virtual environment", proc_partial.stdout)

        # Failure modes: venv creation fails, pip fails, missing/non-exec installed bins
        failure_cases = [
            ("venv-create-fails", {"venv_fail": True}, "Failed to create virtual environment"),
            ("pip-fails", {"pip_exit": 1}, ""),
            ("missing-biopsy", {"create_biopsy": False}, "Expected installed executable not found"),
            ("non-exec-biopsy", {"biopsy_executable": False}, "Expected installed executable not found"),
            ("missing-somatic-biopsy", {"create_sb": False}, "Expected installed executable not found"),
            ("non-exec-somatic-biopsy", {"sb_executable": False}, "Expected installed executable not found"),
        ]
        for label, py_kwargs, expected_msg in failure_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                home = tmp_path / "home"
                repo = _make_fake_repo(tmp_path, create_venv=False)
                fake_py = tmp_path / "fake_py"
                _make_fake_python_script(fake_py, **py_kwargs)
                proc = subprocess.run(
                    [str(repo / "scripts" / "install_source.sh")],
                    cwd=repo,
                    env=_make_env(home, base_path, python_bin=str(fake_py)),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                if expected_msg:
                    self.assertIn(expected_msg, proc.stderr)
                if label in {"venv-create-fails", "pip-fails"}:
                    self.assertFalse((home / ".local" / "bin" / "biopsy").exists())

        # Non-symlink directory at biopsy and non-symlink file at somatic-biopsy
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            local_bin = home / ".local" / "bin"
            (local_bin / "biopsy").mkdir(parents=True)
            proc_dir = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_dir.returncode, 1)
            self.assertIn("non-symlink", proc_dir.stderr)
            self.assertTrue((local_bin / "biopsy").is_dir())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            local_bin = home / ".local" / "bin"
            local_bin.mkdir(parents=True)
            sb_existing = local_bin / "somatic-biopsy"
            sb_existing.write_text("custom wrapper\n", encoding="utf-8")
            proc_sb = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sb.returncode, 1)
            self.assertIn("non-symlink", proc_sb.stderr)
            self.assertEqual(sb_existing.read_text(encoding="utf-8"), "custom wrapper\n")

    def test_path_warning_edge_cases(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            local_bin = home / ".local" / "bin"
            repo = _make_fake_repo(tmp_path, create_venv=False)
            fake_py = tmp_path / "fake_py"
            _make_fake_python_script(fake_py)

            # First create venv using real python_bin
            cases = [
                ("path-prefix-only", f"{local_bin}2:{base_path}", True),
                ("path-suffix-only", f"{local_bin}/sub:{base_path}", True),
                ("path-glob-chars", f"/tmp/nonexistent*?:{base_path}", True),
                ("path-at-start", f"{local_bin}:{base_path}", False),
                ("path-in-middle", f"/usr/local/bin:{local_bin}:{base_path}", False),
                ("path-at-end", f"{base_path}:{local_bin}", False),
            ]
            for label, path_val, expect_warning in cases:
                with self.subTest(case=label):
                    proc = subprocess.run(
                        [str(repo / "scripts" / "install_source.sh")],
                        cwd=repo,
                        env=_make_env(home, path_val, python_bin=str(fake_py)),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    if expect_warning:
                        self.assertIn("not on your PATH", proc.stderr)
                    else:
                        self.assertNotIn("not on your PATH", proc.stderr)

    def test_shadow_biopsy_on_path_is_not_used_during_verification(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            shadow_dir = tmp_path / "shadow_bin"
            shadow_dir.mkdir()
            sentinel = tmp_path / "shadow_invoked"
            _write_executable(
                shadow_dir / "biopsy",
                f"""#!/bin/sh
printf 'hit\\n' > "{sentinel}"
exit 99
""",
            )
            proc = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, f"{shadow_dir}:{base_path}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(sentinel.exists(), "install_source.sh must invoke $BIN_DIR/biopsy, not PATH shadow")
            self.assertIn("Verification passed", proc.stdout)

    def test_command_substitution_single_quotes_and_home_glob_chars(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            injected_sentinel = tmp_path / "pwned"
            repo_parent = tmp_path / "repo'$(touch pwned)"
            repo_parent.mkdir()
            repo = _make_fake_repo(repo_parent, create_venv=False)
            fake_py = tmp_path / "fake_py"
            _make_fake_python_script(fake_py)

            glob_home = tmp_path / "home*user"
            decoy_home = tmp_path / "homeXuser"
            glob_home.mkdir()
            decoy_local_bin = decoy_home / ".local" / "bin"
            decoy_local_bin.mkdir(parents=True)

            # HOME with '*' must NOT glob-match 'homeXuser/.local/bin' on PATH
            proc_warn = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=tmp_path,
                env=_make_env(glob_home, f"{decoy_local_bin}:{base_path}", python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_warn.returncode, 0, proc_warn.stderr)
            self.assertFalse(injected_sentinel.exists(), "Repo path must not trigger command substitution")
            self.assertIn("not on your PATH", proc_warn.stderr)

            # Literal match for 'home*user/.local/bin' suppresses the warning
            actual_local_bin = glob_home / ".local" / "bin"
            proc_ok = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=tmp_path,
                env=_make_env(glob_home, f"{actual_local_bin}:{base_path}", python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertFalse(injected_sentinel.exists(), "Repo path must not trigger command substitution")
            self.assertNotIn("not on your PATH", proc_ok.stderr)
            self.assertEqual(
                (actual_local_bin / "biopsy").resolve(),
                (repo / ".venv" / "bin" / "biopsy").resolve(),
            )

    def test_symlink_to_dir_and_file_collisions(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")

        # Existing biopsy symlink pointing to a directory is replaced without deleting target contents
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            target_dir = tmp_path / "keep_dir"
            target_dir.mkdir()
            keep_file = target_dir / "keep.txt"
            keep_file.write_text("preserve me\n", encoding="utf-8")
            local_bin = home / ".local" / "bin"
            local_bin.mkdir(parents=True)
            (local_bin / "biopsy").symlink_to(target_dir)

            proc = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual((local_bin / "biopsy").resolve(), (repo / ".venv" / "bin" / "biopsy").resolve())
            self.assertTrue(keep_file.is_file())
            self.assertEqual(keep_file.read_text(encoding="utf-8"), "preserve me\n")

        # ~/.local/bin occupied by a regular file fails cleanly
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            local_dir = home / ".local"
            local_dir.mkdir(parents=True)
            (local_dir / "bin").write_text("not a dir\n", encoding="utf-8")
            proc = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)

        # .venv occupied by a regular file fails cleanly and links nothing
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path, create_venv=False)
            (repo / ".venv").write_text("not a venv\n", encoding="utf-8")
            fake_py = tmp_path / "fake_py"
            _make_fake_python_script(fake_py)
            proc = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path, python_bin=str(fake_py)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Failed to create virtual environment", proc.stderr)
            self.assertFalse((home / ".local" / "bin" / "biopsy").exists())

        # PYTHON set to a directory path fails cleanly
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            proc = subprocess.run(
                [str(repo / "scripts" / "install_source.sh")],
                cwd=repo,
                env=_make_env(home, base_path, python_bin=str(tmp_path)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_relative_invocation_and_multiple_args(self) -> None:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            repo = _make_fake_repo(tmp_path)
            sibling = tmp_path / "sibling"
            sibling.mkdir()

            proc_multi = subprocess.run(
                [str(repo / "scripts" / "install_source.sh"), "--foo", "bar"],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_multi.returncode, 2)
            self.assertIn("Unexpected argument", proc_multi.stderr)

            proc_sh = subprocess.run(
                [sh_bin, "scripts/install_source.sh"],
                cwd=repo,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sh.returncode, 0, proc_sh.stderr)
            self.assertIn("Verification passed", proc_sh.stdout)

            proc_rel = subprocess.run(
                ["../repo/scripts/install_source.sh"],
                cwd=sibling,
                env=_make_env(home, base_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_rel.returncode, 0, proc_rel.stderr)
            self.assertIn("Verification passed", proc_rel.stdout)

    def test_clean_and_vulnerable_cli_thresholds_and_json(self) -> None:
        clean_dir = REPO_ROOT / "examples" / "clean"
        vuln_dir = REPO_ROOT / "examples" / "vulnerable"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", str(clean_dir), "--fail-on", "low", "--format", "json"])
        self.assertEqual(rc, 0)
        clean_payload = json.loads(buf.getvalue())
        self.assertEqual(clean_payload["finding_count"], 0)
        self.assertEqual(clean_payload["findings"], [])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", str(vuln_dir), "--fail-on", "none", "--format", "sarif"])
        self.assertEqual(rc, 0)
        vuln_sarif = json.loads(buf.getvalue())
        self.assertEqual(vuln_sarif["version"], "2.1.0")
        self.assertGreater(len(vuln_sarif["runs"][0]["results"]), 0)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", str(clean_dir), "--no-color"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS: 0 security findings detected.", buf.getvalue())
