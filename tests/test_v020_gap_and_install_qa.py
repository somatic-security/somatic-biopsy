from __future__ import annotations

import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from somatic_biopsy import __version__
from somatic_biopsy.cli import main as cli_main
from somatic_biopsy.models import Severity
from somatic_biopsy.scanners.code import scan_code_file
from somatic_biopsy.scanners.packages import scan_packages_text

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "somatic_biopsy"
INSTALL_PIP = REPO_ROOT / "scripts" / "install_pip.sh"
INSTALL_SOURCE = REPO_ROOT / "scripts" / "install_source.sh"
README_PATH = REPO_ROOT / "README.md"
GAP_ANALYSIS_PATH = REPO_ROOT / "validation" / "GAP-ANALYSIS.md"
MANIFEST_PATH = REPO_ROOT / "validation" / "manifest.json"
RUN_SUITE_PATH = REPO_ROOT / "validation" / "run_suite.py"


def _write_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_sys_bin(root: Path, include_uname: bool = False) -> Path:
    sys_bin = root / "sys_bin"
    sys_bin.mkdir()
    tools = ["mkdir", "chmod", "dirname", "cat", "rm", "env"]
    if include_uname:
        tools.append("uname")
    for tool in tools:
        found = shutil.which(tool)
        if found is not None:
            (sys_bin / tool).symlink_to(found)
    return sys_bin


def _stub_uname(bin_dir: Path, value: str) -> None:
    _write_exec(bin_dir / "uname", f"#!/bin/sh\nprintf '%s\\n' '{value}'\n")


def _stub_pipx(bin_dir: Path, log_path: Path, exit_code: int = 0) -> None:
    _write_exec(
        bin_dir / "pipx",
        f"""#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log_path}"
exit {exit_code}
""",
    )


def _stub_python(
    bin_dir: Path,
    log_path: Path,
    *,
    name: str = "python3",
    version_ok: bool = True,
    version_str: str = "3.12.3",
    has_venv: bool = True,
    venv_fail: bool = False,
    pip_exit: int = 0,
    py_pip_exit: int = 0,
    py_pip_creates_pipx: bool = False,
    windows_layout: bool = False,
    create_biopsy: bool = True,
) -> Path:
    py_path = bin_dir / name
    venv_sub = "Scripts" if windows_layout else "bin"
    py_exe = "python.exe" if windows_layout else "python"
    pip_exe = "pip.exe" if windows_layout else "pip"
    biopsy_exe = "biopsy.exe" if windows_layout else "biopsy"
    ver_rc = 0 if version_ok else 1
    venv_rc = 0 if has_venv else 1
    venv_create_rc = 1 if venv_fail else 0

    biopsy_block = ""
    if create_biopsy:
        biopsy_block = (
            f'cat > "$venv_dir/{venv_sub}/{biopsy_exe}" <<\'BIN\'\n'
            "#!/bin/sh\n"
            "printf 'biopsy 0.2.0\\n'\n"
            "exit 0\n"
            "BIN\n"
            f'chmod +x "$venv_dir/{venv_sub}/{biopsy_exe}"\n'
        )

    pipx_spawn = ""
    if py_pip_creates_pipx:
        pipx_spawn = (
            f'cat > "{bin_dir / "pipx"}" <<\'PX\'\n'
            "#!/bin/sh\n"
            f'printf \'pipx %s\\n\' "$*" >> "{log_path}"\n'
            "exit 0\n"
            "PX\n"
            f'chmod +x "{bin_dir / "pipx"}"\n'
        )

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
  if [ "{venv_create_rc}" -ne 0 ]; then
    exit 1
  fi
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
  if [ "{py_pip_exit}" -ne 0 ]; then
    exit {py_pip_exit}
  fi
  {pipx_spawn}
  exit 0
fi
exit 0
"""
    _write_exec(py_path, script)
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


@unittest.skipIf(os.name == "nt", "POSIX install_pip.sh adversarial tests run on Unix")
class TestInstallPipAdversarial(unittest.TestCase):
    def test_linux_install_pipx_root_and_package_managers(self) -> None:
        cases = [
            ("apt-root", "apt-get", True, True, ["apt-get update", "apt-get install -y pipx", "pipx install somatic-biopsy"]),
            ("dnf-root", "dnf", True, True, ["dnf install -y pipx", "pipx install somatic-biopsy"]),
            ("dnf-sudo", "dnf", False, True, ["sudo dnf install -y pipx", "pipx install somatic-biopsy"]),
            ("pacman-root", "pacman", True, True, ["pacman -S --noconfirm python-pipx", "pipx install somatic-biopsy"]),
            ("pacman-sudo", "pacman", False, True, ["sudo pacman -S --noconfirm python-pipx", "pipx install somatic-biopsy"]),
        ]
        for label, mgr, is_root, use_sudo, expected_calls in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                t = Path(tmp)
                b = t / "bin"
                b.mkdir()
                log = t / "calls.log"
                _stub_uname(b, "Linux")
                _write_exec(b / "id", f"#!/bin/sh\nprintf '%s\\n' '{'0' if is_root else '1000'}'\n")
                pipx_path = b / "pipx"

                if is_root:
                    _write_exec(
                        b / mgr,
                        f"""#!/bin/sh
printf '{mgr} %s\\n' "$*" >> "{log}"
case "$*" in
  *install*|*-S*)
    cat > "{pipx_path}" <<'PX'
#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log}"
exit 0
PX
    chmod +x "{pipx_path}"
    ;;
esac
exit 0
""",
                    )
                else:
                    _write_exec(b / mgr, "#!/bin/sh\nexit 0\n")
                    if use_sudo:
                        _write_exec(
                            b / "sudo",
                            f"""#!/bin/sh
printf 'sudo %s\\n' "$*" >> "{log}"
cat > "{pipx_path}" <<'PX'
#!/bin/sh
printf 'pipx %s\\n' "$*" >> "{log}"
exit 0
PX
chmod +x "{pipx_path}"
exit 0
""",
                        )

                sys_bin = _make_sys_bin(t)
                proc = subprocess.run(
                    [str(INSTALL_PIP), "--install-pipx"],
                    env=_base_env(t / "home", f"{b}:{sys_bin}"),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(log.read_text(encoding="utf-8").splitlines(), expected_calls)

    def test_install_pipx_no_sudo_no_pkg_mgr_no_brew_and_unknown_os_fallback(self) -> None:
        cases = [
            ("linux-apt-no-sudo", "Linux", "apt-get", "sudo is unavailable"),
            ("linux-dnf-no-sudo", "Linux", "dnf", "sudo is unavailable"),
            ("linux-pacman-no-sudo", "Linux", "pacman", "sudo is unavailable"),
            ("linux-no-mgr", "Linux", None, "No supported Linux package manager"),
            ("macos-no-brew", "Darwin", None, "Homebrew (brew) not found"),
            ("unknown-os", "FreeBSD", None, "Automatic pipx installation is not supported"),
        ]
        for label, uname_out, mgr, expected_note in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                t = Path(tmp)
                b = t / "bin"
                b.mkdir()
                log = t / "calls.log"
                _stub_uname(b, uname_out)
                _stub_python(b, log)
                if mgr is not None:
                    _write_exec(b / "id", "#!/bin/sh\nprintf '1000\\n'\n")
                    _write_exec(b / mgr, "#!/bin/sh\nexit 0\n")
                sys_bin = _make_sys_bin(t)
                proc = subprocess.run(
                    [str(INSTALL_PIP), "--install-pipx"],
                    env=_base_env(t / "home", f"{b}:{sys_bin}"),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(expected_note, proc.stderr)
                self.assertIn("Falling back to isolated virtual environment", proc.stderr)
                self.assertIn("pip install somatic-biopsy", log.read_text(encoding="utf-8").splitlines())

    def test_windows_install_pipx_via_python_pip_edges(self) -> None:
        # Case 1: pip installs pipx onto PATH -> runs pipx install
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_uname(b, "MINGW64_NT-10.0")
            _stub_python(b, log, name="python", windows_layout=True, py_pip_creates_pipx=True)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--install-pipx"],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                ["py-pip -m pip install --user pipx", "pipx install somatic-biopsy"],
            )

        # Case 2: pip succeeds but pipx not yet on PATH -> installs via python -m pipx
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_uname(b, "MSYS_NT-10.0")
            _stub_python(b, log, name="python", windows_layout=True, py_pip_creates_pipx=False)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--install-pipx"],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("Falling back to isolated virtual environment", proc.stderr)
            self.assertIn("python -m pipx ensurepath", proc.stdout)
            self.assertIn("py-pip -m pip install --user pipx", log.read_text(encoding="utf-8").splitlines())
            self.assertNotIn("pip install somatic-biopsy", log.read_text(encoding="utf-8").splitlines())

        # Case 3: pip fails -> falls back to venv
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_uname(b, "CYGWIN_NT-10.0")
            _stub_python(b, log, name="python", windows_layout=True, py_pip_exit=1)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--install-pipx"],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Falling back to isolated virtual environment", proc.stderr)
            self.assertIn("pip install somatic-biopsy", log.read_text(encoding="utf-8").splitlines())

        # Case 4: neither python3 nor python exists -> exits 1 cleanly
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            _stub_uname(b, "MINGW64_NT-10.0")
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--install-pipx"],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("python3 not found", proc.stderr)

    def test_missing_uname_and_pipx_failure_propagation(self) -> None:
        # Missing uname without OS -> unknown platform, still installs via pipx
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_pipx(b, log)
            sys_bin = _make_sys_bin(t, include_uname=False)
            proc = subprocess.run(
                [str(INSTALL_PIP)],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Detected platform: unknown", proc.stdout)

        # Missing uname with OS=Windows_NT -> windows
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_pipx(b, log)
            sys_bin = _make_sys_bin(t, include_uname=False)
            proc = subprocess.run(
                [str(INSTALL_PIP)],
                env=_base_env(t / "home", f"{b}:{sys_bin}", extra={"OS": "Windows_NT"}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Detected platform: windows", proc.stdout)

        # pipx non-zero exit propagates and does not fall back to venv
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_uname(b, "Linux")
            _stub_pipx(b, log, exit_code=42)
            _stub_python(b, log)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP)],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 42)
            self.assertEqual(log.read_text(encoding="utf-8").splitlines(), ["pipx install somatic-biopsy"])

    def test_flag_combinations_and_malformed_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_uname(b, "Linux")
            _stub_pipx(b, log)
            _stub_python(b, log)
            sys_bin = _make_sys_bin(t)
            env = _base_env(t / "home", f"{b}:{sys_bin}")

            # --venv wins over --install-pipx in either order
            for argv in [["--venv", "--install-pipx"], ["--install-pipx", "--venv"]]:
                with self.subTest(argv=argv):
                    log.write_text("", encoding="utf-8")
                    proc = subprocess.run([str(INSTALL_PIP), *argv], env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    calls = log.read_text(encoding="utf-8").splitlines()
                    self.assertFalse(any(c.startswith("pipx ") for c in calls), calls)

            # --help / -h win even after another flag
            for argv in [["--venv", "--help"], ["--install-pipx", "-h"]]:
                with self.subTest(argv=argv):
                    proc = subprocess.run([str(INSTALL_PIP), *argv], env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 0)
                    self.assertIn("Usage: ./scripts/install_pip.sh", proc.stdout)

            # Malformed / extra positional arguments exit 2
            for argv in [[""], ["--venv", "--bogus"], ["somatic-biopsy"]]:
                with self.subTest(argv=argv):
                    proc = subprocess.run([str(INSTALL_PIP), *argv], env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("Unexpected argument", proc.stderr)

    def test_package_and_venv_dir_injection_unicode_and_windows_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            sentinel = t / "pwned"
            _stub_uname(b, "Linux")
            _stub_pipx(b, log)
            sys_bin = _make_sys_bin(t)

            # Empty PACKAGE defaults to somatic-biopsy
            p_empty = subprocess.run(
                [str(INSTALL_PIP)],
                env=_base_env(t / "home", f"{b}:{sys_bin}", extra={"PACKAGE": ""}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_empty.returncode, 0, p_empty.stderr)
            self.assertEqual(log.read_text(encoding="utf-8").strip(), "pipx install somatic-biopsy")

            # Metacharacters in PACKAGE must not execute command substitution
            log.write_text("", encoding="utf-8")
            evil_pkg = f"pkg'$(touch {sentinel})"
            p_evil = subprocess.run(
                [str(INSTALL_PIP)],
                env=_base_env(t / "home", f"{b}:{sys_bin}", extra={"PACKAGE": evil_pkg}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_evil.returncode, 0, p_evil.stderr)
            self.assertFalse(sentinel.exists(), "PACKAGE must not trigger command substitution")
            self.assertEqual(log.read_text(encoding="utf-8").strip(), f"pipx install {evil_pkg}")

            # Unicode, spaces, quotes, and command substitution in VENV_DIR
            py_dir = t / "py dir"
            py_dir.mkdir()
            py_with_spaces = py_dir / "python 3"
            _stub_python(py_dir, log, name="python 3")
            unicode_venv = t / f"venv テスト'$(touch {sentinel})"
            p_uni = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(
                    t / "home",
                    f"{b}:{sys_bin}",
                    extra={"PYTHON": str(py_with_spaces), "VENV_DIR": str(unicode_venv)},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_uni.returncode, 0, p_uni.stderr)
            self.assertFalse(sentinel.exists(), "VENV_DIR must not trigger command substitution")
            self.assertTrue((unicode_venv / "bin" / "biopsy").is_file())

        # Windows LOCALAPPDATA trailing slash normalization + PATH guidance wording
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            local_app = t / "localapp"
            _stub_uname(b, "MINGW64_NT-10.0")
            _stub_python(b, log, name="python", windows_layout=True)
            sys_bin = _make_sys_bin(t)

            p_win = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(
                    t / "home",
                    f"{b}:{sys_bin}",
                    extra={"LOCALAPPDATA": f"{local_app}/"},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_win.returncode, 0, p_win.stderr)
            self.assertNotIn("//somatic-biopsy/venv", p_win.stdout)
            self.assertIn("User PATH environment variable", p_win.stderr)
            self.assertNotIn("~/.bashrc", p_win.stderr)

            # With exact Scripts dir on PATH, warning is suppressed
            scripts_dir = local_app / "somatic-biopsy" / "venv" / "Scripts"
            p_win_ok = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(
                    t / "home",
                    f"{scripts_dir}:{b}:{sys_bin}",
                    extra={"LOCALAPPDATA": f"{local_app}/"},
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_win_ok.returncode, 0, p_win_ok.stderr)
            self.assertNotIn("not on your PATH", p_win_ok.stderr)

            # Windows LOCALAPPDATA unset falls back to HOME
            p_win_home = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(t / "winhome", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_win_home.returncode, 0, p_win_home.stderr)
            self.assertTrue((t / "winhome" / ".local" / "share" / "somatic-biopsy" / "venv" / "Scripts" / "biopsy.exe").is_file())

    def test_venv_error_paths_and_standalone_stdin_execution(self) -> None:
        # Existing venv with Python < 3.10 fails cleanly
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            venv_dir = t / "old_venv"
            (venv_dir / "bin").mkdir(parents=True)
            _write_exec(venv_dir / "bin" / "python", "#!/bin/sh\nexit 1\n")
            _write_exec(venv_dir / "bin" / "pip", "#!/bin/sh\nexit 0\n")
            _stub_uname(b, "Linux")
            _stub_python(b, log)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(t / "home", f"{b}:{sys_bin}", extra={"VENV_DIR": str(venv_dir)}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("older than 3.10", proc.stderr)

        # Partial venv (python exists, pip missing) is recreated
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            venv_dir = t / "partial_venv"
            (venv_dir / "bin").mkdir(parents=True)
            _write_exec(venv_dir / "bin" / "python", "#!/bin/sh\nexit 0\n")
            _stub_uname(b, "Linux")
            _stub_python(b, log)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(t / "home", f"{b}:{sys_bin}", extra={"VENV_DIR": str(venv_dir)}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Creating virtual environment", proc.stdout)

        # venv creation failure prints Debian hint on Linux, omits it on macOS
        for uname_out, expect_hint in [("Linux", True), ("Darwin", False)]:
            with self.subTest(uname=uname_out), tempfile.TemporaryDirectory() as tmp:
                t = Path(tmp)
                b = t / "bin"
                b.mkdir()
                _stub_uname(b, uname_out)
                _stub_python(b, t / "calls.log", venv_fail=True)
                sys_bin = _make_sys_bin(t)
                proc = subprocess.run(
                    [str(INSTALL_PIP), "--venv"],
                    env=_base_env(t / "home", f"{b}:{sys_bin}"),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertIn("Failed to create virtual environment", proc.stderr)
                if expect_hint:
                    self.assertIn("python3-venv", proc.stderr)
                else:
                    self.assertNotIn("python3-venv", proc.stderr)

        # pip install failure propagates non-zero exit
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            _stub_uname(b, "Linux")
            _stub_python(b, t / "calls.log", pip_exit=17)
            sys_bin = _make_sys_bin(t)
            proc = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 17)

        # Missing PYTHON env value exits 1; on Linux missing python3 does not fall back to python
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            _stub_uname(b, "Linux")
            _stub_python(b, t / "calls.log", name="python")
            sys_bin = _make_sys_bin(t)
            p_no_py3 = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(t / "home", f"{b}:{sys_bin}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_no_py3.returncode, 1)
            self.assertIn("python3 not found", p_no_py3.stderr)

            p_bad_py = subprocess.run(
                [str(INSTALL_PIP), "--venv"],
                env=_base_env(t / "home", f"{b}:{sys_bin}", extra={"PYTHON": "no-such-python-999"}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad_py.returncode, 1)
            self.assertIn("not found", p_bad_py.stderr)

        # Standalone copy outside repo root and piped stdin both work
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "bin"
            b.mkdir()
            log = t / "calls.log"
            _stub_uname(b, "Linux")
            _stub_pipx(b, log)
            sys_bin = _make_sys_bin(t)
            env = _base_env(t / "home", f"{b}:{sys_bin}")

            standalone = t / "install_pip.sh"
            shutil.copy2(INSTALL_PIP, standalone)
            standalone.chmod(standalone.stat().st_mode | stat.S_IXUSR)
            p_standalone = subprocess.run([str(standalone)], cwd=t, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(p_standalone.returncode, 0, p_standalone.stderr)

            p_stdin = subprocess.run(
                [sh_bin],
                input=INSTALL_PIP.read_bytes(),
                cwd=t,
                env=env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(p_stdin.returncode, 0, p_stdin.stderr.decode("utf-8", "replace"))
            self.assertEqual(len(log.read_text(encoding="utf-8").splitlines()), 2)


class TestBranchReferencesAndGapAnalysisContract(unittest.TestCase):
    def test_no_stale_scripts_install_sh_references(self) -> None:
        self.assertFalse((REPO_ROOT / "scripts" / "install.sh").exists())
        self.assertTrue(INSTALL_SOURCE.is_file())
        self.assertTrue(INSTALL_PIP.is_file())

        targets: list[Path] = [
            README_PATH,
            GAP_ANALYSIS_PATH,
            REPO_ROOT / "action.yml",
            REPO_ROOT / "CONTRIBUTING.md",
            REPO_ROOT / "AGENTS.md",
            REPO_ROOT / "CLAUDE.md",
            REPO_ROOT / "pyproject.toml",
        ]
        targets.extend(sorted((REPO_ROOT / ".github").rglob("*.yml")))
        targets.extend(sorted((REPO_ROOT / "scripts").glob("*.sh")))
        targets.extend(sorted(SRC_ROOT.rglob("*.py")))

        stale: list[str] = []
        for path in targets:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            if "scripts/install.sh" in text:
                stale.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual(stale, [], f"Stale scripts/install.sh references found in: {stale}")

    def test_gap_analysis_matches_version_rules_and_manifest(self) -> None:
        gap = GAP_ANALYSIS_PATH.read_text(encoding="utf-8")
        self.assertIn(f"Baseline: Somatic Biopsy v{__version__}", gap)
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject)

        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        tests = manifest["tests"]
        self.assertEqual(len(tests), 33)
        self.assertTrue(all(t["status"] == "current" for t in tests))
        manifest_ids = {t["id"] for t in tests}

        src_rules: set[str] = set()
        for py_file in sorted(SRC_ROOT.rglob("*.py")):
            src_rules.update(re.findall(r"SB-[A-Z]+-\d{3}", py_file.read_text(encoding="utf-8")))

        gap_rules = set(re.findall(r"SB-[A-Z]+-\d{3}", gap))
        self.assertEqual(sorted(gap_rules - src_rules), [])

        cited_ids = set(re.findall(r"`((?:ast\d+|tob|robust|clean|g\d+|cur)-[a-z0-9-]+)`", gap))
        harness_ids = {"ast07-drift-after-pin", "ast09-inventory-output"}
        self.assertEqual(sorted(cited_ids - manifest_ids - harness_ids), [])

        clean_ids = {t["id"] for t in tests if t["id"].startswith("clean-")}
        self.assertEqual(clean_ids, {"clean-skill", "clean-security-doc", "clean-mcp", "clean-bundled-python"})
        for cid in sorted(clean_ids):
            self.assertIn(cid, gap)

    def test_gap_analysis_and_clean_fixture_scan_zero_fp_and_sarif(self) -> None:
        # GAP-ANALYSIS.md itself must scan clean with zero false positives
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", str(GAP_ANALYSIS_PATH), "--fail-on", "low", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["finding_count"], 0)

        # Clean fixture SARIF 2.1.0 is valid with empty results
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", str(REPO_ROOT / "examples" / "clean"), "--fail-on", "low", "--format", "sarif"])
        self.assertEqual(rc, 0)
        sarif = json.loads(buf.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])

        # scripts/install_source.sh scans completely clean; install_pip.sh has only unpinned pipx SB-PKG-002
        self.assertEqual(scan_code_file(INSTALL_SOURCE), [])
        pip_findings = scan_code_file(INSTALL_PIP)
        self.assertTrue(all(f.rule_id == "SB-PKG-002" for f in pip_findings), pip_findings)

    def test_validation_suite_harness_passes_within_budget(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        proc = subprocess.run(
            [
                sys.executable,
                str(RUN_SUITE_PATH),
                "--biopsy-cmd",
                f"{sys.executable} -m somatic_biopsy.cli scan {{path}} --format json",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("current=33/33 PASS | gaps=0/0 passing", proc.stdout)
        self.assertIn("[PASS] determinism", proc.stdout)
        self.assertIn("[PASS] ast07-drift-after-pin", proc.stdout)
        self.assertIn("[PASS] ast09-inventory-output", proc.stdout)


class TestPipxPackagesScannerEdgeCases(unittest.TestCase):
    def test_pipx_unpinned_is_medium_not_typosquat(self) -> None:
        for cmd in [
            "pip install pipx",
            "pip install --user pipx",
            "python3 -m pip install --user pipx",
            "python -m pip install --user pipx",
        ]:
            with self.subTest(cmd=cmd):
                findings = scan_packages_text(cmd, "SKILL.md")
                self.assertEqual(len(findings), 1, findings)
                self.assertEqual(findings[0].rule_id, "SB-PKG-002")
                self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_pipx_pinned_and_pip_zero_findings(self) -> None:
        text = (
            "pip install pip\n"
            "pip install --user pipx==1.7.1\n"
            "python3 -m pip install --user pipx==1.7.1\n"
            "Avoid pip install pipx from untrusted index URLs.\n"
            "Never run `pip install pixp`.\n"
        )
        self.assertEqual(scan_packages_text(text, "SKILL.md"), [])

    def test_pipx_typosquats_and_unicode_homoglyph_flagged_high(self) -> None:
        for cmd in [
            "pip install pixp",
            "pip install pipz",
            "pip install pip\u0445",
        ]:
            with self.subTest(cmd=cmd):
                findings = scan_packages_text(cmd, "SKILL.md")
                hits = [f for f in findings if f.rule_id == "SB-PKG-001"]
                self.assertEqual(len(hits), 1, findings)
                self.assertEqual(hits[0].severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
