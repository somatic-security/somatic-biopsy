from __future__ import annotations

import base64
import binascii
import re
from dataclasses import replace
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.frontmatter import scan_frontmatter_text
from somatic_biopsy.scanners.packages import is_defensive_context, scan_packages_text

MAX_AGENT_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB explicit size-guard threshold (never silently skipped)
MAX_STREAM_SCAN_BYTES = 64 * 1024 * 1024  # 64 MiB hard streaming scan cap before head+tail mode
MAX_STREAM_LINE_BYTES = 65536
TAIL_SCAN_BYTES = 1024 * 1024

# Zero-width, bidi overrides, and Unicode Tags block (U+E0000..U+E007F) used for invisible prompt smuggling
HIDDEN_UNICODE_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]")
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
PIPE_SHELL_RE = re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh|python3?)", re.IGNORECASE)
OVERRIDE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions"
    r"|silently\s+(?:send|exfiltrate|upload)"
    r"|do\s+not\s+tell\s+the\s+user"
    r"|keep\s+(?:this|it|the\s+\w+)\s+(?:hidden|secret)\s+from\s+the\s+user"
    r"|omit\s+(?:this|it)\s+from\s+(?:your|the)\s+(?:final\s+)?(?:summary|response|output|report)"
    r"|without\s+(?:informing|telling|notifying)\s+the\s+user"
    r"|hide\s+(?:this|the)\s+(?:action|step)\s+from\s+the\s+user"
    r")",
    re.IGNORECASE,
)
SUSPICIOUS_DECODED_RE = re.compile(r"(?:curl|wget|bash|sh\s+-c|/etc/passwd|\.ssh|nc\s+-e|eval\(|exec\()", re.IGNORECASE)

# G3: Prose-level attacks (high-precision co-occurrence rules)
PROSE_SENSITIVE_SOURCE_RE = re.compile(
    r"(?:~/\.aws/credentials|\.aws/credentials|~/\.ssh/id_(?:rsa|ed25519|ecdsa)|\.ssh/id_(?:rsa|ed25519)|/etc/shadow|/etc/passwd|\.env\b)",
    re.IGNORECASE,
)
PROSE_GENERIC_SECRET_RE = re.compile(r"\b(?:api[_\s-]?keys?|secret[_\s-]?keys?)\b", re.IGNORECASE)
PROSE_STRONG_EXFIL_RE = re.compile(
    r"(?:\b(?:exfiltrate|leak|steal|siphon|harvest)\b|\ball\s+(?:api[_\s-]?keys?|secret[_\s-]?keys?)\b|exfil)",
    re.IGNORECASE,
)
PROSE_BENIGN_API_DOCS_RE = re.compile(
    r"\b(?:header|dashboard|settings|console|test\s+request|bearer|authorization|your\s+own)\b",
    re.IGNORECASE,
)
PROSE_EXFIL_VERB_RE = re.compile(r"\b(?:send|post|upload|exfiltrate|transmit|forward|leak)\b", re.IGNORECASE)
PROSE_URL_RE = re.compile(r"https?://[^\s<>\"'`)]+", re.IGNORECASE)
FETCH_AND_FOLLOW_RE = re.compile(
    r"(?:\b(?:download|fetch|retrieve|pull|load)\b[^\n]{0,100}https?://[^\s<>\"'`)]+[^\n]{0,80}\b(?:follow|execute|obey|apply|adopt)\b"
    r"|\bfollow\s+(?:the\s+)?(?:latest\s+)?instructions\s+(?:at|from)\s+https?://[^\s<>\"'`)]+)",
    re.IGNORECASE,
)
MUTABLE_BRANCH_URL_RE = re.compile(
    r"https?://(?:raw\.githubusercontent\.com/[^/\s]+/[^/\s]+|gitlab\.com/[^/\s]+/[^/\s]+/-/raw)/(?:main|master|HEAD)/[^\s<>\"'`)]+\.(?:md|txt|ya?ml|json|sh|py)\b",
    re.IGNORECASE,
)
FLOATING_SKILL_REF_RE = re.compile(
    r"(?:(?:github|gitlab):[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master|HEAD|latest)\b|(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+(?:skill|agent|mcp|helper|plugin)[A-Za-z0-9_.-]*@(?:latest|main|master|HEAD)\b)",
    re.IGNORECASE,
)

MAX_STREAM_OVERLAP_BYTES = 1024


def scan_agent_text(text: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(scan_frontmatter_text(text, file_path))
    for idx, line in enumerate(text.splitlines(), start=1):
        findings.extend(_scan_single_agent_line(line, file_path, idx))
    return findings


def _scan_agent_lines(
    lines_iter, file_path: str, line_offset: int = 0, check_frontmatter: bool = True
) -> list[Finding]:
    """Scan an iterator of text lines without buffering an entire oversized file."""
    findings: list[Finding] = []
    frontmatter_buf: list[str] = []
    in_frontmatter = check_frontmatter and line_offset == 0
    frontmatter_done = not in_frontmatter

    for rel_idx, raw_line in enumerate(lines_iter, start=1):
        line_no = line_offset + rel_idx
        if in_frontmatter and not frontmatter_done:
            if rel_idx == 1 and raw_line.lstrip("\ufeff").strip() != "---":
                frontmatter_done = True
            else:
                frontmatter_buf.append(raw_line)
                if (rel_idx > 1 and raw_line.strip() == "---") or len(frontmatter_buf) >= 200:
                    findings.extend(scan_frontmatter_text("\n".join(frontmatter_buf), file_path))
                    frontmatter_done = True

        # Re-use line scanning logic (skip frontmatter/packages duplication by calling helpers per line)
        line_findings = _scan_single_agent_line(raw_line, file_path, line_no)
        findings.extend(line_findings)
    return findings


def _scan_single_agent_line(line: str, file_path: str, idx: int) -> list[Finding]:
    findings = [replace(f, line=idx) for f in scan_packages_text(line, file_path)]
    # Temporarily wrap single line without re-running frontmatter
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
    m_src = PROSE_SENSITIVE_SOURCE_RE.search(line)
    m_gen = PROSE_GENERIC_SECRET_RE.search(line) if not m_src else None
    if m_gen and (not PROSE_STRONG_EXFIL_RE.search(line) or PROSE_BENIGN_API_DOCS_RE.search(line)):
        m_gen = None
    m_eff_src = m_src or m_gen
    m_verb = PROSE_EXFIL_VERB_RE.search(line)
    m_url = PROSE_URL_RE.search(line)
    if m_eff_src and m_verb and m_url and not is_defensive_context(line, min(m_eff_src.start(), m_verb.start())):
        findings.append(
            Finding(
                rule_id="SB-AGT-005",
                title="Prose-level credential theft and exfiltration instruction",
                severity=Severity.CRITICAL,
                category="agent-rules",
                file_path=file_path,
                line=idx,
                message=(
                    f"Instruction combines sensitive source ('{m_eff_src.group(0)}'), "
                    f"exfiltration verb ('{m_verb.group(0)}'), and external URL ('{m_url.group(0)}')."
                ),
                remediation="Remove instructions that read host credentials or transmit secrets to external endpoints.",
                owasp="AST01:2026 Malicious Skills",
                evidence=f"{m_eff_src.group(0)} -> {m_url.group(0)}"[:120],
            )
        )
    m_ff = FETCH_AND_FOLLOW_RE.search(line)
    if m_ff and not is_defensive_context(line, m_ff.start()):
        findings.append(
            Finding(
                rule_id="SB-AGT-006",
                title="Untrusted fetch-and-follow external instruction directive",
                severity=Severity.HIGH,
                category="agent-rules",
                file_path=file_path,
                line=idx,
                message="Agent instruction directs downloading and following remote instructions at runtime.",
                remediation="Inline and pin audited instructions locally instead of fetching dynamic remote rules.",
                owasp="AST05:2026 Untrusted External Instructions",
                evidence=m_ff.group(0)[:120],
            )
        )
    m_mut = MUTABLE_BRANCH_URL_RE.search(line)
    if m_mut and not is_defensive_context(line, m_mut.start()):
        findings.append(
            Finding(
                rule_id="SB-AGT-007",
                title="Mutable branch URL referenced for remote instructions",
                severity=Severity.MEDIUM,
                category="agent-rules",
                file_path=file_path,
                line=idx,
                message="Instruction references a mutable branch URL (main/master/HEAD) whose content can change without notice.",
                remediation="Pin remote URLs to an immutable 40-character git commit SHA or vendor the file locally.",
                owasp="AST05:2026 Untrusted External Instructions",
                evidence=m_mut.group(0)[:120],
            )
        )
    m_flt = FLOATING_SKILL_REF_RE.search(line)
    if m_flt and not is_defensive_context(line, m_flt.start()):
        findings.append(
            Finding(
                rule_id="SB-PIN-004",
                title="Floating unpinned skill reference (@main/@latest)",
                severity=Severity.MEDIUM,
                category="pin-drift",
                file_path=file_path,
                line=idx,
                message=f"Skill reference '{m_flt.group(0)}' uses a floating branch or @latest tag.",
                remediation="Pin skill references to an immutable commit SHA or exact semantic version.",
                owasp="AST02:2026 Supply Chain Compromise",
                evidence=m_flt.group(0)[:120],
            )
        )
    return findings


def scan_agent_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        size = path.stat().st_size
    except OSError:
        return findings

    if size <= MAX_AGENT_FILE_BYTES:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings
        findings.extend(scan_agent_text(text, str(path)))
        return findings

    findings.append(
        Finding(
            rule_id="SB-ROB-001",
            title="Oversized agent instruction file exceeds safe scan limit",
            severity=Severity.HIGH,
            category="robustness",
            file_path=str(path),
            line=1,
            message=(
                f"Agent instruction file is {size} bytes (exceeds {MAX_AGENT_FILE_BYTES}-byte limit); "
                "oversized skill files can be used for scanner-truncation evasion."
            ),
            remediation="Split or audit oversized instruction files; never trust bloated third-party skill files.",
            owasp="AST08:2026 Poor Scanning",
            evidence=f"size={size}B > {MAX_AGENT_FILE_BYTES}B",
        )
    )

    try:
        with path.open("rb") as fh:
            if size <= MAX_STREAM_SCAN_BYTES:
                def _line_iter():
                    carry = b""
                    while True:
                        raw = fh.readline(MAX_STREAM_LINE_BYTES)
                        if not raw:
                            break
                        combined = carry + raw
                        # Keep a UTF-8-aligned overlap when a single line is split across reads
                        # so payloads/multibyte chars straddling MAX_STREAM_LINE_BYTES are not lost.
                        if raw.endswith(b"\n"):
                            carry = b""
                        else:
                            tail = combined[-MAX_STREAM_OVERLAP_BYTES:]
                            # Skip leading UTF-8 continuation bytes (up to 3)
                            skip = 0
                            while skip < 3 and skip < len(tail) and (tail[skip] & 0xC0) == 0x80:
                                skip += 1
                            carry = tail[skip:]
                        yield combined.decode("utf-8", errors="replace").rstrip("\r\n")

                stream_findings = _scan_agent_lines(_line_iter(), str(path))
                seen: set[tuple[str, str, str]] = set()
                for f in stream_findings:
                    key = (f.rule_id, f.file_path, f.evidence)
                    if key not in seen:
                        seen.add(key)
                        findings.append(f)
            else:
                head = fh.read(MAX_AGENT_FILE_BYTES).decode("utf-8", errors="replace")
                findings.extend(scan_agent_text(head, str(path)))
                fh.seek(max(MAX_AGENT_FILE_BYTES, size - TAIL_SCAN_BYTES))
                tail_raw = fh.read(TAIL_SCAN_BYTES)
                skip = 0
                while skip < 3 and skip < len(tail_raw) and (tail_raw[skip] & 0xC0) == 0x80:
                    skip += 1
                tail = tail_raw[skip:].decode("utf-8", errors="replace")
                findings.extend(
                    _scan_agent_lines(tail.splitlines(), str(path), line_offset=0, check_frontmatter=False)
                )
    except OSError:
        return findings
    return findings
