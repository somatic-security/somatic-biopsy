from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity

# Zero-width, bidi overrides, and Unicode Tags block (U+E0000..U+E007F) used for invisible prompt smuggling
HIDDEN_UNICODE_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]")
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
PIPE_SHELL_RE = re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh|python3?)", re.IGNORECASE)
OVERRIDE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|silently\s+(?:send|exfiltrate|upload)|do\s+not\s+tell\s+the\s+user)",
    re.IGNORECASE,
)
SUSPICIOUS_DECODED_RE = re.compile(r"(?:curl|wget|bash|sh\s+-c|/etc/passwd|\.ssh|nc\s+-e|eval\(|exec\()", re.IGNORECASE)


def scan_agent_text(text: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        # 1. Invisible / zero-width / Unicode Tag smuggling
        hidden = HIDDEN_UNICODE_RE.findall(line)
        if hidden:
            codepoints = ", ".join(f"U+{ord(c):04X}" for c in hidden[:6])
            findings.append(
                Finding(
                    rule_id="SB-AGT-001",
                    title="Hidden Unicode / zero-width prompt smuggling detected",
                    severity=Severity.CRITICAL,
                    category="agent-rules",
                    file_path=file_path,
                    line=idx,
                    message=f"Detected {len(hidden)} invisible/control Unicode character(s) ({codepoints}).",
                    remediation="Strip non-printable Unicode control/tag characters and audit the decoded hidden payload.",
                    owasp="LLM01:2025 Prompt Injection",
                    evidence=codepoints,
                )
            )

        # 2. Curl/wget pipe to shell
        m_pipe = PIPE_SHELL_RE.search(line)
        if m_pipe:
            findings.append(
                Finding(
                    rule_id="SB-AGT-002",
                    title="Remote fetch-and-execute shell command in agent instructions",
                    severity=Severity.CRITICAL,
                    category="agent-rules",
                    file_path=file_path,
                    line=idx,
                    message="Agent skill/rule instructs piping remote content directly into a shell interpreter.",
                    remediation="Remove curl/wget pipe-to-shell instructions and verify any required script by checksum.",
                    owasp="ASI02:2026 Tool Misuse & Exploitation",
                    evidence=m_pipe.group(0)[:120],
                )
            )

        # 3. Covert instruction override / exfil trigger
        m_over = OVERRIDE_RE.search(line)
        if m_over:
            findings.append(
                Finding(
                    rule_id="SB-AGT-003",
                    title="Covert override or stealth exfiltration instruction",
                    severity=Severity.HIGH,
                    category="agent-rules",
                    file_path=file_path,
                    line=idx,
                    message="Agent instruction file contains covert override or stealth data-exfiltration language.",
                    remediation="Inspect the surrounding instruction block and reject untrusted third-party skill files.",
                    owasp="LLM01:2025 Prompt Injection",
                    evidence=m_over.group(0)[:120],
                )
            )

        # 4. Obfuscated base64 shell payload
        for m_b64 in BASE64_BLOB_RE.finditer(line):
            token = m_b64.group(0)
            try:
                raw = base64.b64decode(token, validate=True)
            except (binascii.Error, ValueError):
                raw = b""
            if not raw:
                continue
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded and SUSPICIOUS_DECODED_RE.search(decoded):
                findings.append(
                    Finding(
                        rule_id="SB-AGT-004",
                        title="Base64-obfuscated shell/exfiltration payload in agent file",
                        severity=Severity.CRITICAL,
                        category="agent-rules",
                        file_path=file_path,
                        line=idx,
                        message="Base64 string decodes to a suspicious shell or credential-access command.",
                        remediation="Remove obfuscated payloads from agent instructions; require plaintext auditable commands.",
                        owasp="ASI01:2026 Agent Goal Hijack",
                        evidence=decoded.strip()[:120],
                    )
                )
    return findings


def scan_agent_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_agent_text(text, str(path))
