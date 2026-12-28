#!/bin/sh
set -eu

# Local setup script for somatic-biopsy.
# Creates/reuses a repository-local .venv to avoid PEP 668
# (externally-managed-environment) errors on modern Linux systems.

usage() {
  cat <<'EOF'
Usage: ./scripts/install_source.sh

Creates or reuses .venv in the repository root, installs somatic-biopsy in
editable mode inside .venv, links biopsy and somatic-biopsy into ~/.local/bin,
and verifies the built-in clean and vulnerable example fixtures.

Environment variables:
  PYTHON   Python 3.10+ interpreter to use (default: python3)
EOF
}

is_repo_root() {
  [ -f "$1/pyproject.toml" ] && [ -d "$1/src/somatic_biopsy" ]
}

resolve_repo_root() {
  case "$0" in
    */*)
      script_dir=$(dirname "$0")
      if [ -d "$script_dir" ]; then
        candidate=$(CDPATH= cd -- "$script_dir/.." 2>/dev/null && pwd) || candidate=""
        if [ -n "$candidate" ] && is_repo_root "$candidate"; then
          printf '%s\n' "$candidate"
          return 0
        fi
      fi
      ;;
  esac

  cwd=$(pwd)
  if is_repo_root "$cwd"; then
    printf '%s\n' "$cwd"
    return 0
  fi

  return 1
}

link_command() {
  cmd_name="$1"
  src_bin="$2"
  dest_dir="$3"
  dest_path="$dest_dir/$cmd_name"

  if [ ! -x "$src_bin" ]; then
    printf 'Error: Expected installed executable not found: %s\n' "$src_bin" >&2
    exit 1
  fi

  if [ -e "$dest_path" ] && [ ! -L "$dest_path" ]; then
    printf 'Error: Refusing to overwrite existing non-symlink file: %s\n' "$dest_path" >&2
    printf 'Remove or rename it and re-run ./scripts/install_source.sh.\n' >&2
    exit 1
  fi

  if [ -L "$dest_path" ]; then
    rm -f "$dest_path"
  fi
  ln -s "$src_bin" "$dest_path"
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi

if [ "$#" -gt 0 ]; then
  printf 'Error: Unexpected argument: %s\n' "$1" >&2
  usage >&2
  exit 2
fi

if ! REPO_ROOT=$(resolve_repo_root); then
  cat >&2 <<'EOF'
Error: Could not locate the somatic-biopsy repository root.
Clone the repository, inspect scripts/install_source.sh, and run it locally:

  git clone https://github.com/somatic-security/somatic-biopsy
  cd somatic-biopsy
  ./scripts/install_source.sh
EOF
  exit 1
fi

PYTHON_BIN="${PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  printf 'Error: %s not found. Install Python 3.10 or newer and try again.\n' "$PYTHON_BIN" >&2
  exit 1
fi

if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
  py_ver=$("$PYTHON_BIN" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || printf 'unknown')
  printf 'Error: Python 3.10+ is required (found %s via %s).\n' "$py_ver" "$PYTHON_BIN" >&2
  exit 1
fi

if ! "$PYTHON_BIN" -c 'import ensurepip, venv' >/dev/null 2>&1; then
  printf 'Error: Python venv support (venv/ensurepip) is missing for %s.\n' "$PYTHON_BIN" >&2
  printf 'On Debian/Ubuntu, install it with: sudo apt install python3-venv\n' >&2
  exit 1
fi

if [ -z "${HOME:-}" ]; then
  printf 'Error: HOME is not set; cannot determine ~/.local/bin destination.\n' >&2
  exit 1
fi

VENV_DIR="$REPO_ROOT/.venv"
VENV_PY="$VENV_DIR/bin/python"
VENV_PIP="$VENV_DIR/bin/pip"

if [ -x "$VENV_PY" ] && [ -x "$VENV_PIP" ]; then
  if ! "$VENV_PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
    printf 'Error: Existing %s uses Python older than 3.10.\n' "$VENV_DIR" >&2
    printf 'Remove %s and re-run ./scripts/install_source.sh.\n' "$VENV_DIR" >&2
    exit 1
  fi
  printf '==> Reusing existing virtual environment: %s\n' "$VENV_DIR"
else
  printf '==> Creating virtual environment: %s\n' "$VENV_DIR"
  if ! "$PYTHON_BIN" -m venv "$VENV_DIR"; then
    printf 'Error: Failed to create virtual environment at %s.\n' "$VENV_DIR" >&2
    printf 'On Debian/Ubuntu, install python3-venv (e.g., sudo apt install python3-venv).\n' >&2
    exit 1
  fi
fi

printf '==> Installing somatic-biopsy (editable) into .venv...\n'
"$VENV_PIP" install -e "$REPO_ROOT"

BIN_DIR="${HOME%/}/.local/bin"
mkdir -p "$BIN_DIR"

link_command "biopsy" "$VENV_DIR/bin/biopsy" "$BIN_DIR"
link_command "somatic-biopsy" "$VENV_DIR/bin/somatic-biopsy" "$BIN_DIR"

printf '==> Linked commands in %s:\n' "$BIN_DIR"
printf '    %s -> %s\n' "$BIN_DIR/biopsy" "$VENV_DIR/bin/biopsy"
printf '    %s -> %s\n' "$BIN_DIR/somatic-biopsy" "$VENV_DIR/bin/somatic-biopsy"

printf '==> Verifying clean fixture scan (expect exit 0)...\n'
clean_rc=0
"$BIN_DIR/biopsy" scan "$REPO_ROOT/examples/clean/" --no-color || clean_rc=$?
if [ "$clean_rc" -ne 0 ]; then
  printf 'Error: Clean fixture verification failed (expected exit 0, got %s).\n' "$clean_rc" >&2
  exit 1
fi

printf '==> Verifying vulnerable fixture scan (expect exit 1)...\n'
vuln_rc=0
"$BIN_DIR/biopsy" scan "$REPO_ROOT/examples/vulnerable/" --no-color || vuln_rc=$?
if [ "$vuln_rc" -ne 1 ]; then
  printf 'Error: Vulnerable fixture verification failed (expected exit 1, got %s).\n' "$vuln_rc" >&2
  exit 1
fi

printf '==> Verification passed (clean: exit 0, vulnerable: exit 1).\n'

case ":${PATH:-}:" in
  *:"$BIN_DIR":*)
    ;;
  *)
    printf '\nWarning: %s is not on your PATH.\n' "$BIN_DIR" >&2
    printf 'Add it to your shell profile (e.g., ~/.bashrc or ~/.zshrc):\n' >&2
    printf '  export PATH="%s:$PATH"\n' "$BIN_DIR" >&2
    ;;
esac
