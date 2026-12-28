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

strip_trailing_seps() {
  val="$1"
  while [ "${#val}" -gt 1 ]; do
    case "$val" in
      */|*\\)
        val="${val%?}"
        ;;
      *)
        break
        ;;
    esac
  done
  printf '%s\n' "$val"
}

normalize_path() {
  val=$(strip_trailing_seps "$1")
  if [ "$PLATFORM" = "windows" ] && command -v cygpath >/dev/null 2>&1; then
    val=$(cygpath -u "$val" 2>/dev/null || printf '%s\n' "$val")
    val=$(strip_trailing_seps "$val")
  fi
  printf '%s\n' "$val"
}

path_contains() {
  target_dir=$(normalize_path "$1")
  rest="${PATH:-}:"
  while [ -n "$rest" ]; do
    entry="${rest%%:*}"
    rest="${rest#*:}"
    if [ -z "$entry" ]; then
      continue
    fi
    entry=$(normalize_path "$entry")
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

python_executable() {
  candidate="$1"
  command -v "$candidate" >/dev/null 2>&1 || return 1
  if [ "$PLATFORM" = "windows" ]; then
    "$candidate" -c 'import sys' >/dev/null 2>&1 || return 1
  fi
  return 0
}

resolve_python() {
  PYTHON_BIN=""
  if [ -n "${PYTHON:-}" ]; then
    if ! python_executable "$PYTHON"; then
      printf 'Error: %s not found or not executable. Install Python 3.10 or newer and try again.\n' "$PYTHON" >&2
      return 1
    fi
    PYTHON_BIN="$PYTHON"
    return 0
  fi

  if python_executable python3; then
    PYTHON_BIN="python3"
    return 0
  fi

  if [ "$PLATFORM" = "windows" ]; then
    if python_executable python; then
      PYTHON_BIN="python"
      return 0
    fi
    if python_executable py; then
      PYTHON_BIN="py"
      return 0
    fi
  fi

  printf 'Error: python3 not found. Install Python 3.10 or newer and try again.\n' >&2
  return 1
}

detect_venv_layout() {
  venv_path="$1"
  if [ -x "$venv_path/Scripts/python.exe" ] || [ -x "$venv_path/Scripts/pip.exe" ]; then
    VENV_BIN_DIR="$venv_path/Scripts"
    VENV_PY="$VENV_BIN_DIR/python.exe"
    VENV_PIP="$VENV_BIN_DIR/pip.exe"
    VENV_BIOPSY="$VENV_BIN_DIR/biopsy.exe"
  elif [ -x "$venv_path/bin/python" ] || [ -x "$venv_path/bin/pip" ]; then
    VENV_BIN_DIR="$venv_path/bin"
    VENV_PY="$VENV_BIN_DIR/python"
    VENV_PIP="$VENV_BIN_DIR/pip"
    VENV_BIOPSY="$VENV_BIN_DIR/biopsy"
  elif [ -x "$venv_path/Scripts/python" ] || [ -x "$venv_path/Scripts/pip" ]; then
    VENV_BIN_DIR="$venv_path/Scripts"
    VENV_PY="$VENV_BIN_DIR/python"
    VENV_PIP="$VENV_BIN_DIR/pip"
    VENV_BIOPSY="$VENV_BIN_DIR/biopsy"
  else
    return 1
  fi
  return 0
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
        if ! resolve_python; then
          MISSING_PYTHON=1
          return 1
        fi
        "$PYTHON_BIN" -m pip install --user pipx || return 1
        PIPX_PYTHON="$PYTHON_BIN"
        "$PYTHON_BIN" -m pipx ensurepath || printf 'Note: Could not run "%s -m pipx ensurepath"; add the Python Scripts directory to PATH manually.\n' "$PYTHON_BIN" >&2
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
  if [ -n "$PIPX_PYTHON" ]; then
    "$PIPX_PYTHON" -m pipx install "$PACKAGE"
  else
    pipx install "$PACKAGE"
  fi
  printf '==> Installed %s via pipx.\n' "$PACKAGE"
  if [ -n "$PIPX_PYTHON" ]; then
    printf 'Run "%s -m pipx ensurepath" and restart your shell if biopsy is not found in a new shell.\n' "$PIPX_PYTHON"
  else
    printf 'Run "pipx ensurepath" if biopsy is not found in a new shell.\n'
  fi
  printf 'Verify installation: biopsy --version\n'
}

install_with_venv() {
  if ! resolve_python; then
    exit 1
  fi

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
    target_venv=$(normalize_path "$VENV_DIR")
  elif [ "$PLATFORM" = "windows" ] && [ -n "${LOCALAPPDATA:-}" ]; then
    local_appdata=$(normalize_path "$LOCALAPPDATA")
    target_venv="$local_appdata/somatic-biopsy/venv"
  elif [ -n "${HOME:-}" ]; then
    home_dir=$(strip_trailing_seps "$HOME")
    target_venv="$home_dir/.local/share/somatic-biopsy/venv"
  else
    printf 'Error: HOME is not set; set VENV_DIR explicitly to choose a virtual environment path.\n' >&2
    exit 1
  fi

  if detect_venv_layout "$target_venv" && [ -x "$VENV_PY" ] && [ -x "$VENV_PIP" ]; then
    if ! "$VENV_PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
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
    if ! detect_venv_layout "$target_venv" || [ ! -x "$VENV_PIP" ]; then
      printf 'Error: Could not locate python/pip in virtual environment: %s\n' "$target_venv" >&2
      exit 1
    fi
  fi

  printf '==> Installing %s into %s...\n' "$PACKAGE" "$target_venv"
  "$VENV_PIP" install "$PACKAGE"

  if [ ! -x "$VENV_BIOPSY" ]; then
    printf 'Error: Expected installed executable not found: %s\n' "$VENV_BIOPSY" >&2
    exit 1
  fi

  printf '==> Installed %s in %s.\n' "$PACKAGE" "$target_venv"
  printf 'Verify installation:\n'
  printf '  "%s" --version\n' "$VENV_BIOPSY"
  warn_if_not_on_path "$VENV_BIN_DIR"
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
PYTHON_BIN=""
PIPX_PYTHON=""
MISSING_PYTHON=0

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
  if try_install_pipx; then
    if command -v pipx >/dev/null 2>&1; then
      PIPX_PYTHON=""
      install_with_pipx
      exit 0
    fi
    if [ -n "$PIPX_PYTHON" ] && "$PIPX_PYTHON" -m pipx --version >/dev/null 2>&1; then
      install_with_pipx
      exit 0
    fi
  fi
  if [ "$MISSING_PYTHON" -eq 1 ]; then
    exit 1
  fi
  printf '==> Falling back to isolated virtual environment...\n' >&2
else
  printf '==> pipx not found; falling back to an isolated virtual environment (PEP 668-safe).\n' >&2
  print_pipx_hint
fi

install_with_venv
