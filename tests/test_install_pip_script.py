from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from somatic_biopsy.scanners.code import scan_code_file

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_PIP_SCRIPT = REPO_ROOT / "scripts" / "install_pip.sh"


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_stub_uname(bin_dir: Path, output: str) -> None:
    _write_executable(bin_dir / "uname", f"#!/bin/sh\nprintf '%s\\n' '{output}'\n")


def _make_sys_bin(root: Path) -> Path:
    """Expose only core shell utilities so host pipx/package managers cannot leak into tests."""
    sys_bin = root / "sys_bin"
    sys_bin.mkdir()
    for tool in ("mkdir", "chmod", "dirname", "cat", "rm", "env"):
        found = shutil.which(tool)
        if found is not None:
            (sys_bin / tool).symlink_to(found)
    return sys_bin


def _make_stub_pipx(bin_dir: Path, log_path: Path, exit_code: int = 0) -> None:
    _write_executable(
        bin_dir / "pipx",
        f"""#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log_path}"
exit {exit_code}
""",
    )


def _make_stub_python(
    bin_dir: Path,
    log_path: Path,
    *,
    name: str = "python3",
    version_ok: bool = True,
    version_str: str = "3.12.3",
    has_venv: bool = True,
    windows_layout: bool = False,
    create_biopsy: bool = True,
    pip_exit: int = 0,
) -> Path:
    py_path = bin_dir / name
    venv_sub = "Scripts" if windows_layout else "bin"
    py_exe = "python.exe" if windows_layout else "python"
    pip_exe = "pip.exe" if windows_layout else "pip"
    biopsy_exe = "biopsy.exe" if windows_layout else "biopsy"
    biopsy_block = (
        f"""cat > "$venv_dir/{venv_sub}/{biopsy_exe}" <<'BIN'
#!/bin/sh
printf 'biopsy 0.2.0\\n'
exit 0
BIN
chmod +x "$venv_dir/{venv_sub}/{biopsy_exe}" """
        if create_biopsy
        else ""
    )
    ver_rc = 0 if version_ok else 1
    venv_rc = 0 if has_venv else 1

    script = f"""#!/bin/sh
case "$*" in
  *sys.version_info*)
    case "$*" in
      *print*) printf '%s\\n' '{version_str}'; exit 0 ;;
      *) exit {ver_rc} ;;
    esac
    ;;
  *ensurepip*)
    exit {venv_rc}
    ;;
esac
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  venv_dir="$3"
  printf 'venv %s\\n' "$venv_dir" >> "{log_path}"
  mkdir -p "$venv_dir/{venv_sub}" || exit 1
  cat > "$venv_dir/{venv_sub}/{py_exe}" <<'PY'
#!/bin/sh
exit 0
PY
  cat > "$venv_dir/{venv_sub}/{pip_exe}" <<'PIP'
#!/bin/sh
printf 'pip %s\\n' "$*" >> "{log_path}"
if [ "{pip_exit}" -ne 0 ]; then
  exit {pip_exit}
fi
venv_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
{biopsy_block}
exit 0
PIP
  chmod +x "$venv_dir/{venv_sub}/{py_exe}" "$venv_dir/{venv_sub}/{pip_exe}"
  exit 0
fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then
  printf 'py-pip %s\\n' "$*" >> "{log_path}"
  exit {pip_exit}
fi
exit 0
"""
    _write_executable(py_path, script)
    return py_path


def _base_env(
    home: Path | None,
    path: str,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {"LC_ALL": "C", "PATH": path}
    if home is not None:
        env["HOME"] = str(home)
    if extra:
        env.update(extra)
    return env


class TestInstallPipScriptContract(unittest.TestCase):
    def test_script_exists_lf_only_executable_and_biopsy_clean(self) -> None:
        self.assertTrue(INSTALL_PIP_SCRIPT.is_file(), "Missing scripts/install_pip.sh")
        raw = INSTALL_PIP_SCRIPT.read_bytes()
        self.assertNotIn(b"\r", raw, "scripts/install_pip.sh must use LF line endings")
        self.assertTrue(raw.startswith(b"#!/bin/sh\n"), "scripts/install_pip.sh must start with #!/bin/sh")
        if os.name != "nt":
            mode = INSTALL_PIP_SCRIPT.stat().st_mode
            self.assertTrue(mode & stat.S_IXUSR, "scripts/install_pip.sh must be executable")
        self.assertEqual(
            [f for f in scan_code_file(INSTALL_PIP_SCRIPT) if f.rule_id != "SB-PKG-002"],
            [],
        )

    def test_no_dangerous_install_flags_in_script(self) -> None:
        text = INSTALL_PIP_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("--break-system-packages", text)
        self.assertNotIn("sudo pip", text)
        self.assertNotIn("curl ", text)

    def test_git_tracks_executable_bit_on_install_pip_script(self) -> None:
        git_bin = shutil.which("git")
        if git_bin is None or not (REPO_ROOT / ".git").exists():
            self.skipTest("git checkout unavailable")
        proc = subprocess.run(
            [git_bin, "ls-files", "-s", "--", "scripts/install_pip.sh"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        line = proc.stdout.strip()
        self.assertTrue(line, "scripts/install_pip.sh must be tracked in git")
        mode = line.split()[0]
        self.assertEqual(mode, "100755", f"Expected git mode 100755, got {mode!r}")

    @unittest.skipIf(os.name == "nt", "POSIX shell syntax checks run on Unix")
    def test_shell_syntax_valid(self) -> None:
        for shell in ("sh", "dash", "bash"):
            shell_path = shutil.which(shell)
            if shell_path is None:
                continue
            with self.subTest(shell=shell):
                proc = subprocess.run(
                    [shell_path, "-n", str(INSTALL_PIP_SCRIPT)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_old_install_sh_removed(self) -> None:
        self.assertFalse((REPO_ROOT / "scripts" / "install.sh").exists())
        self.assertTrue((REPO_ROOT / "scripts" / "install_source.sh").is_file())


@unittest.skipIf(os.name == "nt", "POSIX install_pip.sh execution tests run on Unix")
class TestInstallPipScriptBehavior(unittest.TestCase):
    def test_help_and_unexpected_argument(self) -> None:
        help_proc = subprocess.run([str(INSTALL_PIP_SCRIPT), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("Usage: ./scripts/install_pip.sh", help_proc.stdout)

        short_help = subprocess.run([str(INSTALL_PIP_SCRIPT), "-h"], capture_output=True, text=True, check=False)
        self.assertEqual(short_help.returncode, 0)
        self.assertIn("--install-pipx", short_help.stdout)

        bad_proc = subprocess.run([str(INSTALL_PIP_SCRIPT), "--bogus"], capture_output=True, text=True, check=False)
        self.assertEqual(bad_proc.returncode, 2)
        self.assertIn("Unexpected argument", bad_proc.stderr)

    def test_uses_pipx_when_available_across_platforms(self) -> None:
        for uname_out, expected_platform in [
            ("Linux", "linux"),
            ("Darwin", "macos"),
            ("MINGW64_NT-10.0-22621", "windows"),
            ("CYGWIN_NT-10.0", "windows"),
            ("MSYS_NT-10.0", "windows"),
            ("FreeBSD", "unknown"),
        ]:
            with self.subTest(uname=uname_out), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                stub_bin = tmp_path / "bin"
                stub_bin.mkdir()
                log = tmp_path / "calls.log"
                _make_stub_uname(stub_bin, uname_out)
                _make_stub_pipx(stub_bin, log)

                proc = subprocess.run(
                    [str(INSTALL_PIP_SCRIPT)],
                    env=_base_env(
                        tmp_path / "home",
                        f"{stub_bin}:/usr/bin:/bin",
                        extra={"PACKAGE": "somatic-biopsy==0.2.0"},
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(f"Detected platform: {expected_platform}", proc.stdout)
                self.assertEqual(log.read_text(encoding="utf-8").strip(), "pipx install somatic-biopsy==0.2.0")

    def test_windows_os_env_fallback_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            _make_stub_uname(stub_bin, "UnknownOS")
            _make_stub_pipx(stub_bin, log)

            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT)],
                env=_base_env(tmp_path / "home", f"{stub_bin}:/usr/bin:/bin", extra={"OS": "Windows_NT"}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Detected platform: windows", proc.stdout)
            self.assertEqual(log.read_text(encoding="utf-8").strip(), "pipx install somatic-biopsy")

    def test_falls_back_to_venv_with_platform_hints_when_pipx_missing(self) -> None:
        cases = [
            ("Linux", "linux", "sudo apt install pipx", False),
            ("Darwin", "macos", "brew install pipx", False),
            ("MINGW64_NT-10.0", "windows", "py -m pip install --user pipx", True),
        ]
        for uname_out, expected_platform, expected_hint, win_layout in cases:
            with self.subTest(platform=expected_platform), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                stub_bin = tmp_path / "bin"
                stub_bin.mkdir()
                log = tmp_path / "calls.log"
                home = tmp_path / "home"
                _make_stub_uname(stub_bin, uname_out)
                _make_stub_python(
                    stub_bin,
                    log,
                    name="python" if win_layout else "python3",
                    windows_layout=win_layout,
                )

                sys_bin = _make_sys_bin(tmp_path)
                env = _base_env(home, f"{stub_bin}:{sys_bin}")
                if win_layout:
                    env["LOCALAPPDATA"] = str(tmp_path / "localappdata")

                proc = subprocess.run(
                    [str(INSTALL_PIP_SCRIPT)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(f"Detected platform: {expected_platform}", proc.stdout)
                self.assertIn(expected_hint, proc.stderr)
                self.assertIn("not on your PATH", proc.stderr)
                calls = log.read_text(encoding="utf-8").splitlines()
                self.assertTrue(any(c.startswith("venv ") for c in calls), calls)
                self.assertIn("pip install somatic-biopsy", calls)

                expected_venv = (
                    (tmp_path / "localappdata" / "somatic-biopsy" / "venv")
                    if win_layout
                    else (home / ".local" / "share" / "somatic-biopsy" / "venv")
                )
                expected_biopsy = (
                    expected_venv / "Scripts" / "biopsy.exe"
                    if win_layout
                    else expected_venv / "bin" / "biopsy"
                )
                self.assertTrue(expected_biopsy.is_file())

    def test_force_venv_skips_pipx_and_reuses_existing_venv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            venv_dir = tmp_path / "custom venv*dir"
            _make_stub_uname(stub_bin, "Linux")
            _make_stub_pipx(stub_bin, log)
            _make_stub_python(stub_bin, log)

            # First run creates venv and warns because venv/bin is not on PATH
            proc1 = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(
                    tmp_path / "home",
                    f"{stub_bin}:/usr/bin:/bin",
                    extra={"VENV_DIR": str(venv_dir)},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            self.assertIn("Creating virtual environment", proc1.stdout)
            self.assertIn("not on your PATH", proc1.stderr)
            calls1 = log.read_text(encoding="utf-8").splitlines()
            self.assertFalse(any(c.startswith("pipx ") for c in calls1), calls1)
            self.assertIn("pip install somatic-biopsy", calls1)

            # Decoy matching glob expansion must NOT suppress PATH warning
            decoy_bin = tmp_path / "custom venvXdir" / "bin"
            decoy_bin.mkdir(parents=True)
            proc2 = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(
                    tmp_path / "home",
                    f"{decoy_bin}:{stub_bin}:/usr/bin:/bin",
                    extra={"VENV_DIR": str(venv_dir)},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("Reusing existing virtual environment", proc2.stdout)
            self.assertIn("not on your PATH", proc2.stderr)

            # Literal match suppresses PATH warning
            proc3 = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(
                    tmp_path / "home",
                    f"{venv_dir / 'bin'}:{stub_bin}:/usr/bin:/bin",
                    extra={"VENV_DIR": str(venv_dir)},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc3.returncode, 0, proc3.stderr)
            self.assertNotIn("not on your PATH", proc3.stderr)

    def test_install_pipx_flag_per_platform(self) -> None:
        # macOS: brew installs pipx, then script runs pipx install
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            _make_stub_uname(stub_bin, "Darwin")
            _write_executable(
                stub_bin / "brew",
                f"""#!/bin/sh
printf 'brew %s\\n' "$*" >> "{log}"
cat > "{stub_bin / 'pipx'}" <<'PX'
#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log}"
exit 0
PX
chmod +x "{stub_bin / 'pipx'}"
exit 0
""",
            )
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--install-pipx"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                ["brew install pipx", "pipx install somatic-biopsy"],
            )

        # Linux: apt-get with sudo installs pipx
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            _make_stub_uname(stub_bin, "Linux")
            _write_executable(stub_bin / "id", "#!/bin/sh\nprintf '1000\\n'\n")
            _write_executable(stub_bin / "apt-get", "#!/bin/sh\nexit 0\n")
            _write_executable(
                stub_bin / "sudo",
                f"""#!/bin/sh
printf 'sudo %s\\n' "$*" >> "{log}"
if [ "$1" = "apt-get" ] && [ "$2" = "install" ]; then
  cat > "{stub_bin / 'pipx'}" <<'PX'
#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log}"
exit 0
PX
  chmod +x "{stub_bin / 'pipx'}"
fi
exit 0
""",
            )
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--install-pipx"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                [
                    "sudo apt-get update",
                    "sudo apt-get install -y pipx",
                    "pipx install somatic-biopsy",
                ],
            )

        # Windows: scoop installs pipx
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            _make_stub_uname(stub_bin, "MINGW64_NT-10.0")
            _write_executable(
                stub_bin / "scoop",
                f"""#!/bin/sh
printf 'scoop %s\\n' "$*" >> "{log}"
cat > "{stub_bin / 'pipx'}" <<'PX'
#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log}"
exit 0
PX
chmod +x "{stub_bin / 'pipx'}"
exit 0
""",
            )
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--install-pipx"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                ["scoop install pipx", "pipx install somatic-biopsy"],
            )

        # Failed pipx install falls back cleanly to venv
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            _make_stub_uname(stub_bin, "Darwin")
            _write_executable(stub_bin / "brew", "#!/bin/sh\nexit 1\n")
            _make_stub_python(stub_bin, log)
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--install-pipx"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Falling back to isolated virtual environment", proc.stderr)
            self.assertIn("pip install somatic-biopsy", log.read_text(encoding="utf-8").splitlines())

    def test_error_conditions_in_venv_fallback(self) -> None:
        # Python < 3.10
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            _make_stub_uname(stub_bin, "Linux")
            _make_stub_python(stub_bin, tmp_path / "calls.log", version_ok=False, version_str="3.9.18")
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Python 3.10+", proc.stderr)
            self.assertIn("3.9.18", proc.stderr)

        # Missing venv/ensurepip
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            _make_stub_uname(stub_bin, "Linux")
            _make_stub_python(stub_bin, tmp_path / "calls.log", has_venv=False)
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("python3-venv", proc.stderr)

        # Missing biopsy executable after pip install
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            _make_stub_uname(stub_bin, "Linux")
            _make_stub_python(stub_bin, tmp_path / "calls.log", create_biopsy=False)
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Expected installed executable not found", proc.stderr)

        # HOME unset and VENV_DIR unset
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            _make_stub_uname(stub_bin, "Linux")
            _make_stub_python(stub_bin, tmp_path / "calls.log")
            sys_bin = _make_sys_bin(tmp_path)
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(None, f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("HOME is not set", proc.stderr)

    def test_cygwin_and_msys_posix_venv_layout_create_and_reuse(self) -> None:
        for uname_out in ("CYGWIN_NT-10.0", "MSYS_NT-10.0"):
            with self.subTest(uname=uname_out), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                stub_bin = tmp_path / "bin"
                stub_bin.mkdir()
                log = tmp_path / "calls.log"
                sys_bin = _make_sys_bin(tmp_path)
                _make_stub_uname(stub_bin, uname_out)
                _make_stub_python(stub_bin, log, name="python3", windows_layout=False)
                venv_dir = tmp_path / "msys_venv"

                env = _base_env(
                    tmp_path / "home",
                    f"{stub_bin}:{sys_bin}",
                    extra={"VENV_DIR": str(venv_dir)},
                )
                proc1 = subprocess.run([str(INSTALL_PIP_SCRIPT), "--venv"], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(proc1.returncode, 0, proc1.stderr)
                self.assertIn("Creating virtual environment", proc1.stdout)
                self.assertTrue((venv_dir / "bin" / "biopsy").is_file())

                proc2 = subprocess.run([str(INSTALL_PIP_SCRIPT), "--venv"], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(proc2.returncode, 0, proc2.stderr)
                self.assertIn("Reusing existing virtual environment", proc2.stdout)

    def test_windows_localappdata_trailing_backslash_and_cygpath_path_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            sys_bin = _make_sys_bin(tmp_path)
            _make_stub_uname(stub_bin, "MINGW64_NT-10.0")
            _make_stub_python(stub_bin, log, name="python", windows_layout=True)

            mapped_local = tmp_path / "Local"
            mapped_local.mkdir()
            win_local = r"C:\Users\alice\AppData\Local"
            _write_executable(
                stub_bin / "cygpath",
                f"""#!/bin/sh
if [ "$1" = "-u" ]; then
  case "$2" in
    "{win_local}"*)
      suffix="${{2#"{win_local}"}}"
      printf '%s%s\\n' "{mapped_local}" "$suffix"
      exit 0
      ;;
  esac
  printf '%s\\n' "$2"
  exit 0
fi
exit 1
""",
            )
            expected_scripts = mapped_local / "somatic-biopsy" / "venv" / "Scripts"
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--venv"],
                env=_base_env(
                    tmp_path / "home",
                    f"{expected_scripts}:{stub_bin}:{sys_bin}",
                    extra={"LOCALAPPDATA": win_local + "\\"},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("\\\\", proc.stdout)
            self.assertNotIn("\\/", proc.stdout)
            self.assertNotIn("not on your PATH", proc.stderr)
            self.assertTrue((expected_scripts / "biopsy.exe").is_file())

    def test_windows_install_pipx_without_scoop_uses_module_and_skips_store_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log = tmp_path / "calls.log"
            sys_bin = _make_sys_bin(tmp_path)
            _make_stub_uname(stub_bin, "MINGW64_NT-10.0")

            # Simulate non-functional Microsoft Store python3 alias stub
            _write_executable(stub_bin / "python3", "#!/bin/sh\nexit 49\n")

            # Functional py launcher (no python either -> falls through python3 -> python -> py)
            _write_executable(
                stub_bin / "py",
                f"""#!/bin/sh
if [ "$1" = "-c" ]; then
  exit 0
fi
printf 'py %s\\n' "$*" >> "{log}"
exit 0
""",
            )
            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--install-pipx"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("Falling back to isolated virtual environment", proc.stderr)
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                [
                    "py -m pip install --user pipx",
                    "py -m pipx ensurepath",
                    "py -m pipx --version",
                    "py -m pipx install somatic-biopsy",
                ],
            )
            self.assertIn('py -m pipx ensurepath', proc.stdout)

    def test_windows_install_pipx_missing_python_reports_error_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            sys_bin = _make_sys_bin(tmp_path)
            _make_stub_uname(stub_bin, "MINGW64_NT-10.0")
            # Non-functional python3 Store stub and no python/py
            _write_executable(stub_bin / "python3", "#!/bin/sh\nexit 49\n")

            proc = subprocess.run(
                [str(INSTALL_PIP_SCRIPT), "--install-pipx"],
                env=_base_env(tmp_path / "home", f"{stub_bin}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(
                proc.stderr.count("python3 not found"),
                1,
                proc.stderr,
            )
