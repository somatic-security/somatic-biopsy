from __future__ import annotations

import hashlib
import json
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
            capture_output=True,
            text=True,
            timeout=2,
        )
        if r_commit.returncode == 0 and r_commit.stdout.strip():
            source["commit"] = r_commit.stdout.strip()
        r_url = subprocess.run(
            ["git", "-C", str(target_dir), "config", "--get", "remote.origin.url"],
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
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out_path, payload


def _is_sensitive_file(rel_path: str) -> bool:
    p = Path(rel_path)
    return p.name.lower() in SENSITIVE_DRIFT_NAMES or p.suffix.lower() in SENSITIVE_DRIFT_EXTS


def verify_lockfile(target_dir: Path, lockfile_path: Path | None = None) -> list[Finding]:
    """Compare target_dir contents against biopsy.lock and return drift findings."""
    lock_path = lockfile_path or (target_dir / LOCKFILE_NAME)
    if not lock_path.is_file():
        return []

    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
            raise ValueError("lockfile must be a JSON object with a 'files' object")
        pinned: dict[str, dict[str, Any]] = data["files"]
    except (OSError, json.JSONDecodeError, ValueError) as exc:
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
        if actual_sha != expected_sha:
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

    # Removed files
    for rel in sorted(pinned.keys()):
        if rel not in current_files:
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
