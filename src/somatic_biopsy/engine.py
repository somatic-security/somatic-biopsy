from __future__ import annotations

import json
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.pin import LOCKFILE_NAME, verify_lockfile
from somatic_biopsy.scanners import (
    scan_agent_file,
    scan_archive_file,
    scan_bytecode_file,
    scan_code_file,
    scan_gguf_file,
    scan_hf_config,
    scan_mcp_file,
    scan_modelfile,
    scan_weight_file,
)
from somatic_biopsy.scanners.archive import BYTECODE_EXTENSIONS, _is_archive_name
from somatic_biopsy.scanners.code import CODE_EXTENSIONS

MAX_CUSTOM_RULE_BYTES = 10 * 1024 * 1024  # 10 MiB read cap for custom regex rules
MAX_CUSTOM_RULE_LINE_BYTES = 65536

IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build"}

AGENT_FILENAMES = {
    "skill.md",
    "agents.md",
    "claude.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
}

MCP_FILENAMES = {
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
}

HF_CONFIG_FILENAMES = {
    "config.json",
    "tokenizer_config.json",
    "tokenizer.json",
    "adapter_config.json",
}

WEIGHT_EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"}


def _apply_custom_rules(path: Path, custom_rules: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    if not custom_rules:
        return findings
    active_rules = []
    for rule in custom_rules:
        globs = rule.get("file_patterns", ["*"])
        if not isinstance(globs, list) or not globs or not all(isinstance(g, str) and g for g in globs):
            continue
        if not any(path.match(g) for g in globs):
            continue
        regex = rule.get("_compiled") or re.compile(rule["pattern"], re.IGNORECASE)
        active_rules.append((rule, regex))
    if not active_rules:
        return findings
    try:
        with path.open("rb") as fh:
            bytes_read = 0
            idx = 0
            while bytes_read < MAX_CUSTOM_RULE_BYTES:
                raw = fh.readline(MAX_CUSTOM_RULE_LINE_BYTES)
                if not raw:
                    break
                bytes_read += len(raw)
                idx += 1
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                for rule, regex in active_rules:
                    m = regex.search(line)
                    if m:
                        findings.append(
                            Finding(
                                rule_id=rule["id"],
                                title=rule["title"],
                                severity=Severity.from_str(rule.get("severity", "HIGH")),
                                category=rule.get("category", "custom"),
                                file_path=str(path),
                                line=idx,
                                message=rule.get("message", rule["title"]),
                                remediation=rule.get("remediation", "Review matched line against security policy."),
                                owasp=rule.get("owasp", ""),
                                evidence=m.group(0)[:120],
                            )
                        )
    except OSError:
        return findings
    return findings


def load_custom_rules(rules_path: Path | None) -> list[dict]:
    if not rules_path:
        return []
    data = json.loads(rules_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("Custom rules file must be a JSON object with a 'rules' list.")  # noqa: TRY004
    compiled_rules: list[dict] = []
    for idx, rule in enumerate(data["rules"]):
        if not isinstance(rule, dict):
            raise ValueError(f"Custom rule at index {idx} must be a JSON object.")  # noqa: TRY004
        for key in ("id", "title", "pattern"):
            if not isinstance(rule.get(key), str) or not rule[key]:
                raise ValueError(f"Custom rule at index {idx} missing non-empty string '{key}'.")
        if "file_patterns" in rule:
            globs = rule["file_patterns"]
            if not isinstance(globs, list) or not globs or not all(isinstance(g, str) and g for g in globs):
                raise ValueError(
                    f"Custom rule '{rule['id']}' field 'file_patterns' must be a non-empty list of non-empty strings."
                )
        sev = rule.get("severity", "HIGH")
        if not isinstance(sev, str):
            raise ValueError(f"Custom rule '{rule['id']}' has non-string severity.")  # noqa: TRY004
        try:
            Severity.from_str(sev)
        except KeyError as exc:
            raise ValueError(f"Custom rule '{rule['id']}' has invalid severity '{sev}'.") from exc
        try:
            compiled = re.compile(rule["pattern"], re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Custom rule '{rule['id']}' has invalid regex: {exc}") from exc
        entry = dict(rule)
        entry["_compiled"] = compiled
        compiled_rules.append(entry)
    return compiled_rules


def is_scanned_artifact_path(path: Path) -> bool:
    """Return True if path matches any artifact type scanned or tracked by Somatic Biopsy."""
    name_lower = path.name.lower()
    suffix = path.suffix.lower()
    return (
        suffix == ".gguf"
        or suffix == ".safetensors"
        or suffix in WEIGHT_EXTENSIONS
        or suffix in BYTECODE_EXTENSIONS
        or _is_archive_name(name_lower)
        or suffix in CODE_EXTENSIONS
        or name_lower == "modelfile"
        or name_lower.endswith(".modelfile")
        or name_lower.startswith("modelfile.")
        or name_lower in MCP_FILENAMES
        or (suffix == ".json" and "mcp" in name_lower)
        or name_lower in HF_CONFIG_FILENAMES
        or name_lower in AGENT_FILENAMES
    )


BINARY_SKIP_CUSTOM = {
    ".gguf",
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".ckpt",
    ".safetensors",
    ".pyc",
    ".pyo",
    ".zip",
    ".docx",
    ".tar",
    ".tgz",
    ".gz",
    ".bz2",
    ".xz",
}


def scan_file(path: Path, custom_rules: list[dict] | None = None) -> list[Finding]:
    name_lower = path.name.lower()
    suffix = path.suffix.lower()
    findings: list[Finding] = []

    if suffix == ".gguf":
        findings.extend(scan_gguf_file(path))
    elif suffix in WEIGHT_EXTENSIONS:
        findings.extend(scan_weight_file(path))
    elif suffix in BYTECODE_EXTENSIONS:
        findings.extend(scan_bytecode_file(path))
    elif name_lower.endswith((".zip", ".docx", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz")):
        findings.extend(scan_archive_file(path))
    elif suffix in CODE_EXTENSIONS:
        if suffix == ".py":
            findings.extend(scan_weight_file(path))
        findings.extend(scan_code_file(path))
    elif name_lower == "modelfile" or name_lower.endswith(".modelfile") or name_lower.startswith("modelfile."):
        findings.extend(scan_modelfile(path))
    elif name_lower in MCP_FILENAMES or (suffix == ".json" and "mcp" in name_lower):
        findings.extend(scan_mcp_file(path))
    elif name_lower in HF_CONFIG_FILENAMES:
        findings.extend(scan_hf_config(path))
    elif name_lower in AGENT_FILENAMES:
        findings.extend(scan_agent_file(path))

    if custom_rules and suffix not in BINARY_SKIP_CUSTOM:
        findings.extend(_apply_custom_rules(path, custom_rules))

    return findings


def scan_target(target: Path, custom_rules: list[dict] | None = None) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    files_scanned = 0

    if target.is_file():
        findings = scan_file(target, custom_rules)
        findings.sort(key=lambda f: (-int(f.severity), f.file_path, f.line or 0, f.rule_id))
        return findings, 1

    root_resolved = target.resolve()
    for path in sorted(target.rglob("*")):
        if path.is_symlink():
            continue
        rel_parts = path.relative_to(target).parts
        if any(part in IGNORE_DIRS for part in rel_parts):
            continue
        try:
            path.resolve().relative_to(root_resolved)
        except ValueError:
            continue
        if path.is_file() and path.name != LOCKFILE_NAME:
            files_scanned += 1
            findings.extend(scan_file(path, custom_rules))

    lockfile = target / LOCKFILE_NAME
    if lockfile.exists() or lockfile.is_symlink():
        findings.extend(verify_lockfile(target))

    findings.sort(key=lambda f: (-int(f.severity), f.file_path, f.line or 0, f.rule_id))
    return findings, files_scanned
