from __future__ import annotations

import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity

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


def scan_modelfile(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        m_from = FROM_RE.match(line)
        if m_from:
            ref = m_from.group(1)
            if (
                not ref.startswith(("./", "/", "../"))
                and "@sha256:" not in ref
                and (ref.endswith(":latest") or ":" not in ref)
            ):
                findings.append(
                    Finding(
                        rule_id="SB-MF-001",
                        title="Unpinned base model reference in Modelfile",
                        severity=Severity.MEDIUM,
                        category="modelfile",
                        file_path=str(path),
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
            has_digest = "@sha256:" in adp_ref
            is_local = adp_ref.startswith(("./", "/", "../"))
            has_lockfile = (path.parent / "biopsy.lock").is_file()
            if not has_digest and (not is_local or not has_lockfile):
                sev = Severity.MEDIUM if is_local else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="SB-ADP-001",
                        title="Unpinned LoRA/PEFT ADAPTER reference in Modelfile",
                        severity=sev,
                        category="adapter-provenance",
                        file_path=str(path),
                        line=idx,
                        message=f"ADAPTER '{adp_ref}' is not pinned by @sha256 digest or biopsy.lock.",
                        remediation="Pin remote adapters with @sha256 or run `biopsy pin` to lock local .safetensors/.gguf adapters.",
                        owasp="LLM03:2025 Supply Chain",
                        evidence=line.strip()[:120],
                    )
                )

    # Scan full file text for poisoned SYSTEM/TEMPLATE blocks
    block_mode = None
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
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
                            file_path=str(path),
                            line=idx,
                            message=f"{desc} detected inside Modelfile {block_mode} block.",
                            remediation=f"Audit and sanitize the {block_mode} prompt/template before building this Ollama model.",
                            owasp="LLM01:2025 Prompt Injection",
                            evidence=match.group(0)[:120],
                        )
                    )
    return findings
