from __future__ import annotations

import errno
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from somatic_biopsy.models import Finding, Severity

LOCKFILE_NAME = "biopsy.lock"
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build"}
SENSITIVE_DRIFT_NAMES = {
    "skill.md",
    "agents.md",
    "claude.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "modelfile",
    "config.json",
    "tokenizer_config.json",
    "tokenizer.json",
    "adapter_config.json",
}
SENSITIVE_DRIFT_EXTS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".pyc", ".pyo", ".gguf", ".pkl", ".safetensors"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _detect_git_source(target_dir: Path) -> dict[str, str]:
    source: dict[str, str] = {}
    try:
        r_commit = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            timeout=2,
        )
        if r_commit.returncode == 0 and r_commit.stdout.strip():
            source["commit"] = r_commit.stdout.strip()
        r_url = subprocess.run(
            ["git", "-C", str(target_dir), "config", "--get", "remote.origin.url"],
            check=False,
            capture_output=True,
            text=True,
            timeout=2,
        )
        if r_url.returncode == 0 and r_url.stdout.strip():
            source["repo"] = r_url.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return source


def _iter_bundle_files(target_dir: Path) -> list[Path]:
    files: list[Path] = []
    root_resolved = target_dir.resolve()
    for path in sorted(target_dir.rglob("*")):
        if path.is_symlink():
            continue
        rel_parts = path.relative_to(target_dir).parts
        if any(part in IGNORE_DIRS for part in rel_parts):
            continue
        try:
            path.resolve().relative_to(root_resolved)
        except ValueError:
            continue
        if path.is_file() and path.name != LOCKFILE_NAME:
            files.append(path)
    return files


def create_lockfile(target_dir: Path, lockfile_path: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Hash all files in target_dir and write biopsy.lock."""
    out_path = lockfile_path or (target_dir / LOCKFILE_NAME)
    if out_path.is_symlink():
        raise ValueError(f"Refusing to write lockfile through symlink: {out_path}")

    entries: dict[str, dict[str, Any]] = {}
    for p in _iter_bundle_files(target_dir):
        rel = p.relative_to(target_dir).as_posix()
        entries[rel] = {
            "sha256": sha256_file(p),
            "size": p.stat().st_size,
        }

    payload: dict[str, Any] = {
        "version": 1,
        "source": _detect_git_source(target_dir),
        "files": entries,
    }
    content = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(out_path, flags, 0o666)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing to write lockfile through symlink: {out_path}") from exc
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return out_path, payload


def _is_sensitive_file(rel_path: str) -> bool:
    from somatic_biopsy.engine import is_scanned_artifact_path

    p = Path(rel_path)
    return (
        is_scanned_artifact_path(p)
        or p.name.lower() in SENSITIVE_DRIFT_NAMES
        or p.suffix.lower() in SENSITIVE_DRIFT_EXTS
    )


def _is_unsafe_lock_key(rel_path: str) -> bool:
    if not rel_path or rel_path.startswith(("/", "\\")) or "\\" in rel_path:
        return True
    if len(rel_path) >= 2 and rel_path[1] == ":" and rel_path[0].isalpha():
        return True
    p = Path(rel_path)
    return p.is_absolute() or ".." in p.parts


def _iter_bundle_symlinks(target_dir: Path) -> dict[str, Path]:
    symlinks: dict[str, Path] = {}
    for path in sorted(target_dir.rglob("*")):
        if not path.is_symlink():
            continue
        rel_parts = path.relative_to(target_dir).parts
        if any(part in IGNORE_DIRS for part in rel_parts):
            continue
        if path.name == LOCKFILE_NAME:
            continue
        symlinks[path.relative_to(target_dir).as_posix()] = path
    return symlinks


def verify_lockfile(target_dir: Path, lockfile_path: Path | None = None) -> list[Finding]:
    """Compare target_dir contents against biopsy.lock and return drift findings."""
    lock_path = lockfile_path or (target_dir / LOCKFILE_NAME)
    if lock_path.is_symlink():
        return [
            Finding(
                rule_id="SB-PIN-001",
                title="Lockfile biopsy.lock must not be a symlink",
                severity=Severity.HIGH,
                category="pin-drift",
                file_path=str(lock_path),
                message="Refusing to trust symlinked biopsy.lock file.",
                remediation="Replace symlinked biopsy.lock with a regular file generated by `biopsy pin`.",
                owasp="AST07:2026 Update Drift",
            )
        ]
    if not lock_path.is_file():
        return []

    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
            raise TypeError("lockfile must be a JSON object with a 'files' object")
        pinned: dict[str, dict[str, Any]] = data["files"]
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        return [
            Finding(
                rule_id="SB-PIN-001",
                title="Corrupted or unreadable biopsy.lock file",
                severity=Severity.HIGH,
                category="pin-drift",
                file_path=str(lock_path),
                message=f"Could not parse lockfile: {exc}",
                remediation="Re-audit the skill bundle and regenerate biopsy.lock with `biopsy pin`.",
                owasp="AST07:2026 Update Drift",
            )
        ]

    findings: list[Finding] = []
    current_files: dict[str, Path] = {
        p.relative_to(target_dir).as_posix(): p for p in _iter_bundle_files(target_dir)
    }
    current_symlinks = _iter_bundle_symlinks(target_dir)

    # Symlinks replacing pinned files or newly added after pin
    for rel, path in sorted(current_symlinks.items()):
        if rel in pinned:
            findings.append(
                Finding(
                    rule_id="SB-PIN-001",
                    title="Pinned file replaced with symlink (update drift)",
                    severity=Severity.HIGH,
                    category="pin-drift",
                    file_path=str(path),
                    message=f"Pinned path '{rel}' was replaced with a symlink after biopsy.lock was created.",
                    remediation="Remove the unexpected symlink and restore the approved file before running `biopsy pin`.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"symlink: {rel}"[:120],
                )
            )
        else:
            sev = Severity.HIGH if _is_sensitive_file(rel) else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="SB-PIN-002",
                    title="Unpinned symlink added after biopsy pin (update drift)",
                    severity=sev,
                    category="pin-drift",
                    file_path=str(path),
                    message=f"Symlink '{rel}' was added after biopsy.lock was created.",
                    remediation="Audit or remove unexpected symlinks inside the skill bundle.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"added symlink: {rel}"[:120],
                )
            )

    # Modified or added files
    for rel, path in sorted(current_files.items()):
        if rel not in pinned:
            sev = Severity.HIGH if _is_sensitive_file(rel) else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="SB-PIN-002",
                    title="Unpinned file added after biopsy pin (update drift)",
                    severity=sev,
                    category="pin-drift",
                    file_path=str(path),
                    message=f"File '{rel}' was added after biopsy.lock was created.",
                    remediation="Audit the newly added file and re-run `biopsy pin` if approved.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"added: {rel}"[:120],
                )
            )
            continue

        entry = pinned[rel]
        if not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str):
            findings.append(
                Finding(
                    rule_id="SB-PIN-001",
                    title="Corrupted or unreadable biopsy.lock file",
                    severity=Severity.HIGH,
                    category="pin-drift",
                    file_path=str(lock_path),
                    message=f"Malformed lockfile entry for '{rel}'.",
                    remediation="Re-audit the skill bundle and regenerate biopsy.lock with `biopsy pin`.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"malformed entry: {rel}"[:120],
                )
            )
            continue

        expected_sha = entry["sha256"]
        actual_sha = sha256_file(path)
        if actual_sha.lower() != expected_sha.lower():
            sev = Severity.HIGH if _is_sensitive_file(rel) else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="SB-PIN-001",
                    title="Pinned file modified since biopsy pin (update drift)",
                    severity=sev,
                    category="pin-drift",
                    file_path=str(path),
                    message=f"File '{rel}' SHA-256 changed since pin (expected {expected_sha[:12]}..., got {actual_sha[:12]}...).",
                    remediation="Diff the modified file against the approved version and re-run `biopsy pin` only after review.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"{expected_sha[:12]} -> {actual_sha[:12]}",
                )
            )

    # Removed files or suspicious path-traversal lockfile keys
    for rel in sorted(pinned.keys()):
        if not isinstance(rel, str) or _is_unsafe_lock_key(rel):
            findings.append(
                Finding(
                    rule_id="SB-PIN-001",
                    title="Suspicious or path-traversal entry in biopsy.lock",
                    severity=Severity.HIGH,
                    category="pin-drift",
                    file_path=str(lock_path),
                    message=f"Lockfile contains unsafe relative path entry '{rel}'.",
                    remediation="Reject untrusted lockfiles and regenerate biopsy.lock with `biopsy pin`.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"unsafe path: {rel}"[:120],
                )
            )
            continue
        if rel not in current_files and rel not in current_symlinks:
            findings.append(
                Finding(
                    rule_id="SB-PIN-003",
                    title="Pinned file removed since biopsy pin (update drift)",
                    severity=Severity.MEDIUM,
                    category="pin-drift",
                    file_path=str(target_dir / rel),
                    message=f"Pinned file '{rel}' is missing from the skill bundle.",
                    remediation="Verify whether removal was intentional and refresh biopsy.lock if approved.",
                    owasp="AST07:2026 Update Drift",
                    evidence=f"removed: {rel}"[:120],
                )
            )

    return findings
