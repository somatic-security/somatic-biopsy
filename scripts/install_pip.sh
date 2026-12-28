#!/bin/sh
set -eu

# Cross-platform PyPI installer for somatic-biopsy.
# Detects Linux, macOS, or Windows (Git Bash / MSYS2 / Cygwin), prefers pipx to
# avoid PEP 668 (externally-managed-environment) errors, and falls back to an
# isolated virtual environment with pip when pipx is unavailable.

usage() {
  cat <<'EOF'
Usage: ./scripts/install_pip.sh [options]

Installs somatic-biopsy from PyPI using pipx (recommended, PEP 668-safe) or an
isolated virtual environment with pip.

Options:
  --install-pipx   Attempt to install pipx using the platform package manager
                   when pipx is not already available (falls back to venv on failure).
  --venv           Skip pipx and install into an isolated virtual environment.
  -h, --help       Show this help message and exit.

Environment variables:
  PYTHON    Python 3.10+ interpreter to use for venv fallback (default: python3)
  PACKAGE   Package specification to install (default: somatic-biopsy)
  VENV_DIR  Virtual environment directory for venv fallback
            (default: ~/.local/share/somatic-biopsy/venv on Linux/macOS,
             or $LOCALAPPDATA/somatic-biopsy/venv on Windows)
EOF
}

detect_platform() {
  uname_s=$(uname -s 2>/dev/null || printf 'unknown')
  case "$uname_s" in
    Linux*)
      printf 'linux\n'
      ;;
    Darwin*)
      printf 'macos\n'
      ;;
    MINGW*|MSYS*|CYGWIN*)
      printf 'windows\n'
      ;;
    *)
      if [ "${OS:-}" = "Windows_NT" ]; then
        printf 'windows\n'
      else
        printf 'unknown\n'
      fi
      ;;
  esac
}

path_contains() {
  target_dir="$1"
  rest="${PATH:-}:"
  while [ -n "$rest" ]; do
    entry="${rest%%:*}"
    rest="${rest#*:}"
    if [ "$entry" = "$target_dir" ]; then
      return 0
    fi
  done
  return 1
}

warn_if_not_on_path() {
  bin_dir="$1"
  if ! path_contains "$bin_dir"; then
    printf '\nWarning: %s is not on your PATH.\n' "$bin_dir" >&2
    if [ "$PLATFORM" = "windows" ]; then
      printf 'Add %s to your User PATH environment variable and restart your shell.\n' "$bin_dir" >&2
    else
      printf 'Add it to your shell profile (e.g., ~/.bashrc or ~/.zshrc):\n' >&2
      printf '  export PATH="%s:$PATH"\n' "$bin_dir" >&2
    fi
  fi
}

print_pipx_hint() {
  case "$PLATFORM" in
    linux)
      printf 'To install pipx on Linux:\n' >&2
      printf '  Debian/Ubuntu: sudo apt install pipx && pipx ensurepath\n' >&2
      printf '  Fedora:        sudo dnf install pipx && pipx ensurepath\n' >&2
      printf '  Arch:          sudo pacman -S python-pipx && pipx ensurepath\n' >&2
      ;;
    macos)
      printf 'To install pipx on macOS:\n' >&2
      printf '  brew install pipx && pipx ensurepath\n' >&2
      ;;
    windows)
      printf 'To install pipx on Windows:\n' >&2
      printf '  py -m pip install --user pipx && py -m pipx ensurepath\n' >&2
      printf '  (or: scoop install pipx && pipx ensurepath)\n' >&2
      ;;
    *)
      printf 'See https://pipx.pypa.io/stable/installation/ to install pipx.\n' >&2
      ;;
  esac
}

resolve_python() {
  if [ -n "${PYTHON:-}" ]; then
    if ! command -v "$PYTHON" >/dev/null 2>&1; then
      printf 'Error: %s not found. Install Python 3.10 or newer and try again.\n' "$PYTHON" >&2
      exit 1
    fi
    printf '%s\n' "$PYTHON"
    return 0
  fi

  if command -v python3 >/dev/null 2>&1; then
    printf 'python3\n'
    return 0
  fi

  if [ "$PLATFORM" = "windows" ] && command -v python >/dev/null 2>&1; then
    printf 'python\n'
    return 0
  fi

  printf 'Error: python3 not found. Install Python 3.10 or newer and try again.\n' >&2
  exit 1
}

try_install_pipx() {
  case "$PLATFORM" in
    linux)
      if command -v apt-get >/dev/null 2>&1; then
        if [ "$(id -u 2>/dev/null || printf '1')" -eq 0 ]; then
          apt-get update && apt-get install -y pipx
        elif command -v sudo >/dev/null 2>&1; then
          sudo apt-get update && sudo apt-get install -y pipx
        else
          printf 'Note: sudo is unavailable; cannot run apt-get to install pipx.\n' >&2
          return 1
        fi
      elif command -v dnf >/dev/null 2>&1; then
        if [ "$(id -u 2>/dev/null || printf '1')" -eq 0 ]; then
          dnf install -y pipx
        elif command -v sudo >/dev/null 2>&1; then
          sudo dnf install -y pipx
        else
          printf 'Note: sudo is unavailable; cannot run dnf to install pipx.\n' >&2
          return 1
        fi
      elif command -v pacman >/dev/null 2>&1; then
        if [ "$(id -u 2>/dev/null || printf '1')" -eq 0 ]; then
          pacman -S --noconfirm python-pipx
        elif command -v sudo >/dev/null 2>&1; then
          sudo pacman -S --noconfirm python-pipx
        else
          printf 'Note: sudo is unavailable; cannot run pacman to install pipx.\n' >&2
          return 1
        fi
      else
        printf 'Note: No supported Linux package manager (apt-get, dnf, pacman) found for pipx.\n' >&2
        return 1
      fi
      ;;
    macos)
      if command -v brew >/dev/null 2>&1; then
        brew install pipx
      else
        printf 'Note: Homebrew (brew) not found; cannot install pipx automatically.\n' >&2
        return 1
      fi
      ;;
    windows)
      if command -v scoop >/dev/null 2>&1; then
        scoop install pipx
      else
        py_bin=$(resolve_python)
        "$py_bin" -m pip install --user pipx
      fi
      ;;
    *)
      printf 'Note: Automatic pipx installation is not supported on platform "%s".\n' "$PLATFORM" >&2
      return 1
      ;;
  esac
}

install_with_pipx() {
  printf '==> Installing %s with pipx (platform: %s)...\n' "$PACKAGE" "$PLATFORM"
  pipx install "$PACKAGE"
  printf '==> Installed %s via pipx.\n' "$PACKAGE"
  printf 'Run "pipx ensurepath" if biopsy is not found in a new shell.\n'
  printf 'Verify installation: biopsy --version\n'
}

install_with_venv() {
  PYTHON_BIN=$(resolve_python)

  if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
    py_ver=$("$PYTHON_BIN" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || printf 'unknown')
    printf 'Error: Python 3.10+ is required (found %s via %s).\n' "$py_ver" "$PYTHON_BIN" >&2
    exit 1
  fi

  if ! "$PYTHON_BIN" -c 'import ensurepip, venv' >/dev/null 2>&1; then
    printf 'Error: Python venv support (venv/ensurepip) is missing for %s.\n' "$PYTHON_BIN" >&2
    if [ "$PLATFORM" = "linux" ]; then
      printf 'On Debian/Ubuntu, install it with: sudo apt install python3-venv\n' >&2
    fi
    exit 1
  fi

  if [ -n "${VENV_DIR:-}" ]; then
    target_venv="$VENV_DIR"
  elif [ "$PLATFORM" = "windows" ] && [ -n "${LOCALAPPDATA:-}" ]; then
    target_venv="${LOCALAPPDATA%/}/somatic-biopsy/venv"
  elif [ -n "${HOME:-}" ]; then
    target_venv="${HOME%/}/.local/share/somatic-biopsy/venv"
  else
    printf 'Error: HOME is not set; set VENV_DIR explicitly to choose a virtual environment path.\n' >&2
    exit 1
  fi

  if [ "$PLATFORM" = "windows" ]; then
    venv_bin_dir="$target_venv/Scripts"
    venv_py="$venv_bin_dir/python.exe"
    venv_pip="$venv_bin_dir/pip.exe"
    venv_biopsy="$venv_bin_dir/biopsy.exe"
  else
    venv_bin_dir="$target_venv/bin"
    venv_py="$venv_bin_dir/python"
    venv_pip="$venv_bin_dir/pip"
    venv_biopsy="$venv_bin_dir/biopsy"
  fi

  if [ -x "$venv_py" ] && [ -x "$venv_pip" ]; then
    if ! "$venv_py" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
      printf 'Error: Existing %s uses Python older than 3.10.\n' "$target_venv" >&2
      printf 'Remove %s and re-run ./scripts/install_pip.sh.\n' "$target_venv" >&2
      exit 1
    fi
    printf '==> Reusing existing virtual environment: %s\n' "$target_venv"
  else
    printf '==> Creating virtual environment: %s\n' "$target_venv"
    if ! "$PYTHON_BIN" -m venv "$target_venv"; then
      printf 'Error: Failed to create virtual environment at %s.\n' "$target_venv" >&2
      if [ "$PLATFORM" = "linux" ]; then
        printf 'On Debian/Ubuntu, install python3-venv (e.g., sudo apt install python3-venv).\n' >&2
      fi
      exit 1
    fi
  fi

  printf '==> Installing %s into %s...\n' "$PACKAGE" "$target_venv"
  "$venv_pip" install "$PACKAGE"

  if [ ! -x "$venv_biopsy" ]; then
    printf 'Error: Expected installed executable not found: %s\n' "$venv_biopsy" >&2
    exit 1
  fi

  printf '==> Installed %s in %s.\n' "$PACKAGE" "$target_venv"
  printf 'Verify installation:\n'
  printf '  "%s" --version\n' "$venv_biopsy"
  warn_if_not_on_path "$venv_bin_dir"
}

FORCE_VENV=0
INSTALL_PIPX=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --venv)
      FORCE_VENV=1
      ;;
    --install-pipx)
      INSTALL_PIPX=1
      ;;
    *)
      printf 'Error: Unexpected argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

PACKAGE="${PACKAGE:-somatic-biopsy}"
PLATFORM=$(detect_platform)

printf '==> Detected platform: %s\n' "$PLATFORM"

if [ "$FORCE_VENV" -eq 1 ]; then
  install_with_venv
  exit 0
fi

if command -v pipx >/dev/null 2>&1; then
  install_with_pipx
  exit 0
fi

if [ "$INSTALL_PIPX" -eq 1 ]; then
  printf '==> pipx not found; attempting platform installation (%s)...\n' "$PLATFORM"
  if try_install_pipx && command -v pipx >/dev/null 2>&1; then
    install_with_pipx
    exit 0
  fi
  printf '==> Falling back to isolated virtual environment...\n' >&2
else
  printf '==> pipx not found; falling back to an isolated virtual environment (PEP 668-safe).\n' >&2
  print_pipx_hint
fi

install_with_venv
