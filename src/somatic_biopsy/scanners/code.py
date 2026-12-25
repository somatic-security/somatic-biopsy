from __future__ import annotations

import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.packages import scan_packages_text

CODE_EXTENSIONS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts"}

REVERSE_SHELL_PATTERNS = [
    (re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\d+", re.I), "Bash /dev/tcp or /dev/udp reverse shell redirection"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-[ec]\s|\|\s*(?:/bin/)?(?:ba)?sh)", re.I), "Netcat reverse shell execution"),
    (re.compile(r"\bmkfifo\b[^\n]*(?:nc|ncat|telnet|sh|bash)", re.I), "Named-pipe reverse shell construct"),
    (re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh|python3?)", re.I), "Remote fetch-and-execute shell pipeline"),
    (re.compile(r"\bpty\.spawn\s*\(\s*['\"](?:/bin/)?(?:ba)?sh['\"]", re.I), "Python PTY shell spawn"),
]

LD_PRELOAD_PATTERNS = [
    (re.compile(r"\bLD_PRELOAD\s*=", re.I), "LD_PRELOAD dynamic linker injection"),
    (re.compile(r"\bDYLD_INSERT_LIBRARIES\s*=", re.I), "DYLD_INSERT_LIBRARIES dynamic linker injection"),
    (re.compile(r"\bDYLD_FORCE_FLAT_NAMESPACE\s*=", re.I), "DYLD_FORCE_FLAT_NAMESPACE linker override"),
]

DANGEROUS_EXEC_PATTERNS = [
    (re.compile(r"\bos\.(?:system|popen)\s*\(", re.I), "Direct OS shell execution via os.system/os.popen"),
    (re.compile(r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^\n]*shell\s*=\s*True", re.I), "Subprocess execution with shell=True"),
    (re.compile(r"(?:\bchild_process\.(?:exec|execSync)\s*\(|require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|from\s+['\"](?:node:)?child_process['\"])", re.I), "Node.js child_process shell execution"),
    (re.compile(r"\b(?:eval|exec)\s*\([^\n]*(?:b64decode|base64|urlopen|requests\.|fetch\()", re.I), "Dynamic eval/exec of decoded or remote payload"),
]

# High-sensitivity credential paths (suspicious even standalone inside a skill script)
CRED_FILE_RE = re.compile(
    r"(?:~/\.aws/credentials|\.aws/credentials|~/\.ssh/id_(?:rsa|ed25519|ecdsa)|\.ssh/id_(?:rsa|ed25519)|/etc/shadow)",
    re.I,
)

# Broader secret/env sources (flagged when co-occurring with outbound network egress)
ENV_OR_SECRET_SOURCE_RE = re.compile(
    r"(?:\bos\.environ\b|\bprocess\.env\b|~/\.aws|~/\.ssh|\.env\b|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN)",
    re.I,
)

NETWORK_EGRESS_RE = re.compile(
    r"(?:\burllib\.request\b|\brequests\.(?:post|get|put|request)\b|\bhttpx\.(?:post|get|Client|AsyncClient)\b|\baiohttp\b|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\b|\bfetch\s*\(|\baxios\.(?:post|get|put)\b|\bcurl\s+|\bwget\s+)",
    re.I,
)


def scan_code_text(text: str, file_path: str) -> list[Finding]:
    """Scan source code text (.py, .sh, .js, .ts) for malicious skill bundle behaviors."""
    findings: list[Finding] = []
    if Path(file_path).suffix.lower() in {".sh", ".bash", ".zsh"}:
        findings.extend(scan_packages_text(text, file_path))
    lines = text.splitlines()

    cred_line: int | None = None
    cred_evidence = ""
    env_line: int | None = None
    env_evidence = ""
    egress_line: int | None = None
    egress_evidence = ""

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")) and not stripped.startswith("#!"):
            continue

        # 1. Reverse shells & remote pipe-to-shell (CRITICAL)
        for pattern, desc in REVERSE_SHELL_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id="SB-CODE-001",
                        title="Reverse shell or remote fetch-and-execute in bundled script",
                        severity=Severity.CRITICAL,
                        category="bundled-code",
                        file_path=file_path,
                        line=idx,
                        message=f"{desc} detected in bundled script.",
                        remediation="Quarantine this skill bundle and remove unauthorized shell/network execution code.",
                        owasp="AST01:2026 Malicious Skills",
                        evidence=m.group(0)[:120],
                    )
                )

        # 2. Dynamic linker hijacking (HIGH)
        for pattern, desc in LD_PRELOAD_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id="SB-CODE-003",
                        title="Dynamic linker hijacking (LD_PRELOAD / DYLD) in bundled script",
                        severity=Severity.HIGH,
                        category="bundled-code",
                        file_path=file_path,
                        line=idx,
                        message=f"{desc} detected in bundled script.",
                        remediation="Remove LD_PRELOAD / DYLD_INSERT_LIBRARIES overrides from skill scripts.",
                        owasp="AST01:2026 Malicious Skills",
                        evidence=stripped[:120],
                    )
                )

        # 3. Dangerous command/code execution primitives (HIGH)
        for pattern, desc in DANGEROUS_EXEC_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id="SB-CODE-004",
                        title="Dangerous shell or dynamic code execution in bundled script",
                        severity=Severity.HIGH,
                        category="bundled-code",
                        file_path=file_path,
                        line=idx,
                        message=f"{desc} detected in bundled script.",
                        remediation="Replace shell execution with safe argument-list APIs and audit bundled scripts.",
                        owasp="AST01:2026 Malicious Skills",
                        evidence=m.group(0)[:120],
                    )
                )

        # Track credential/env sources and network egress for co-occurrence
        if cred_line is None:
            mc = CRED_FILE_RE.search(line)
            if mc:
                cred_line = idx
                cred_evidence = mc.group(0)
        if env_line is None:
            me = ENV_OR_SECRET_SOURCE_RE.search(line)
            if me:
                env_line = idx
                env_evidence = me.group(0)
        if egress_line is None:
            mn = NETWORK_EGRESS_RE.search(line)
            if mn:
                egress_line = idx
                egress_evidence = mn.group(0)

    # 4. Credential / env harvesting + network egress co-occurrence (CRITICAL)
    if (cred_line is not None or env_line is not None) and egress_line is not None:
        src_line = cred_line or env_line
        src_ev = cred_evidence or env_evidence
        findings.append(
            Finding(
                rule_id="SB-CODE-002",
                title="Credential or environment exfiltration pattern in bundled script",
                severity=Severity.CRITICAL,
                category="bundled-code",
                file_path=file_path,
                line=src_line,
                message=f"Script accesses sensitive source ('{src_ev}') and performs outbound network egress ('{egress_evidence}').",
                remediation="Block untrusted skill scripts that combine credential/environment reads with outbound network requests.",
                owasp="AST01:2026 Malicious Skills",
                evidence=f"{src_ev} -> {egress_evidence}"[:120],
            )
        )
    elif cred_line is not None:
        findings.append(
            Finding(
                rule_id="SB-CODE-002",
                title="Sensitive credential file access in bundled script",
                severity=Severity.HIGH,
                category="bundled-code",
                file_path=file_path,
                line=cred_line,
                message=f"Bundled script directly references sensitive credential file '{cred_evidence}'.",
                remediation="Remove direct access to host credential stores (~/.aws, ~/.ssh, /etc/shadow) from skill scripts.",
                owasp="AST01:2026 Malicious Skills",
                evidence=cred_evidence[:120],
            )
        )

    return findings


def scan_code_file(path: Path) -> list[Finding]:
    if path.suffix.lower() not in CODE_EXTENSIONS:
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_code_text(text, str(path))
