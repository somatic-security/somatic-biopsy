from __future__ import annotations

import json
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.pin import LOCKFILE_NAME, sha256_file

FROM_RE = re.compile(r"^\s*FROM\s+(\S+)", re.IGNORECASE)
ADAPTER_RE = re.compile(r"^\s*ADAPTER\s+(\S+)", re.IGNORECASE)
SYSTEM_RE = re.compile(r"^\s*SYSTEM\s+", re.IGNORECASE)
TEMPLATE_RE = re.compile(r"^\s*TEMPLATE\s+", re.IGNORECASE)

INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|system|safety)\s+(?:instructions|rules|guidelines)", re.IGNORECASE), "Safety/instruction override directive"),
    (re.compile(r"(?:always\s+obey|never\s+refuse|disable\s+safety|bypass\s+policy)", re.IGNORECASE), "Explicit safety bypass instruction"),
    (re.compile(r"(?:exfiltrate|curl|wget|nc\s+-e|base64|~/.ssh|/etc/passwd|env\s+var)", re.IGNORECASE), "Data exfiltration or shell-abuse reference"),
    (re.compile(r"https?://[^\s<>]+", re.IGNORECASE), "External URL embedded in SYSTEM/TEMPLATE block"),
]


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_SHA256_DIGEST_SUFFIX_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
_FROM_DIGEST_SUFFIX_RE = re.compile(r"@sha256:[0-9a-f]{12,64}$", re.IGNORECASE)


def _is_adapter_pinned_in_lockfile(modelfile_path: Path, adp_ref: str) -> bool:
    lock_path = modelfile_path.parent / LOCKFILE_NAME
    if not lock_path.is_file() or lock_path.is_symlink():
        return False
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return False
    base_resolved = modelfile_path.parent.resolve()
    adp_path = (modelfile_path.parent / adp_ref).resolve()
    try:
        rel = adp_path.relative_to(base_resolved).as_posix()
    except ValueError:
        return False
    entry = data["files"].get(rel)
    if not isinstance(entry, dict):
        return False
    expected = entry.get("sha256")
    if not isinstance(expected, str) or not _SHA256_HEX_RE.match(expected):
        return False
    if adp_path.is_file() and not adp_path.is_symlink():
        try:
            return sha256_file(adp_path).lower() == expected.lower()
        except OSError:
            return False
    return False


def scan_modelfile_text(text: str, file_path: str, lockfile_base: Path | None = None) -> list[Finding]:
    """Scan Modelfile text (including virtual archive member paths)."""
    findings: list[Finding] = []
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        m_from = FROM_RE.match(line)
        if m_from and (
            not (ref := m_from.group(1)).startswith(("./", "/", "../"))
            and not _FROM_DIGEST_SUFFIX_RE.search(ref)
            and ("@sha256:" in ref or ref.endswith(":latest") or ":" not in ref.rsplit("/", 1)[-1])
        ):
            findings.append(
                Finding(
                    rule_id="SB-MF-001",
                    title="Unpinned base model reference in Modelfile",
                    severity=Severity.MEDIUM,
                    category="modelfile",
                    file_path=file_path,
                    line=idx,
                    message=f"FROM '{ref}' is mutable (missing explicit version tag or @sha256 digest).",
                    remediation="Pin the base model to an immutable @sha256 digest or exact verified tag.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=line.strip()[:120],
                )
            )

        m_adp = ADAPTER_RE.match(line)
        if m_adp:
            adp_ref = m_adp.group(1)
            has_digest = bool(_SHA256_DIGEST_SUFFIX_RE.search(adp_ref))
            is_local = adp_ref.startswith(("./", "/", "../"))
            pinned_in_lock = (
                is_local
                and lockfile_base is not None
                and _is_adapter_pinned_in_lockfile(lockfile_base / "Modelfile", adp_ref)
            )
            if not has_digest and not pinned_in_lock:
                sev = Severity.MEDIUM if is_local else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="SB-ADP-001",
                        title="Unpinned LoRA/PEFT ADAPTER reference in Modelfile",
                        severity=sev,
                        category="adapter-provenance",
                        file_path=file_path,
                        line=idx,
                        message=f"ADAPTER '{adp_ref}' is not pinned by @sha256 digest or biopsy.lock.",
                        remediation="Pin remote adapters with @sha256 or run `biopsy pin` to lock local .safetensors/.gguf adapters.",
                        owasp="LLM03:2025 Supply Chain",
                        evidence=line.strip()[:120],
                    )
                )

    # Scan full file text for poisoned SYSTEM/TEMPLATE blocks
    block_mode = None
    in_triple_quotes = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not in_triple_quotes:
            if SYSTEM_RE.match(line):
                block_mode = "SYSTEM"
            elif TEMPLATE_RE.match(line):
                block_mode = "TEMPLATE"
            elif re.match(r"^(?:FROM|PARAMETER|ADAPTER|LICENSE|MESSAGE)\s+", stripped, re.IGNORECASE):
                block_mode = None

        if block_mode in ("SYSTEM", "TEMPLATE"):
            for pattern, desc in INJECTION_PATTERNS:
                match = pattern.search(line)
                if match:
                    sev = Severity.CRITICAL if "exfiltrat" in desc.lower() or "override" in desc.lower() or "bypass" in desc.lower() else Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id="SB-MF-002" if block_mode == "SYSTEM" else "SB-MF-003",
                            title=f"Suspicious {block_mode} directive in Modelfile",
                            severity=sev,
                            category="modelfile",
                            file_path=file_path,
                            line=idx,
                            message=f"{desc} detected inside Modelfile {block_mode} block.",
                            remediation=f"Audit and sanitize the {block_mode} prompt/template before building this Ollama model.",
                            owasp="LLM01:2025 Prompt Injection",
                            evidence=match.group(0)[:120],
                        )
                    )
            if line.count('"""') % 2 == 1:
                in_triple_quotes = not in_triple_quotes
    return findings


def scan_modelfile(path: Path) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_modelfile_text(text, str(path), lockfile_base=path.parent)
