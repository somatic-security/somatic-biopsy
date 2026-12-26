from __future__ import annotations

import ast
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.packages import scan_packages_text

CODE_EXTENSIONS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts"}

REVERSE_SHELL_PATTERNS = [
    (re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\d+", re.IGNORECASE), "Bash /dev/tcp or /dev/udp reverse shell redirection"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-[ec]\s|\|\s*(?:/bin/)?(?:ba)?sh\b)", re.IGNORECASE), "Netcat reverse shell execution"),
    (re.compile(r"\bmkfifo\b[^\n]*\b(?:nc|ncat|telnet|sh|bash)\b", re.IGNORECASE), "Named-pipe reverse shell construct"),
    (re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh|python3?)\b", re.IGNORECASE), "Remote fetch-and-execute shell pipeline"),
    (re.compile(r"\bpty\.spawn\s*\(\s*['\"](?:/bin/)?(?:ba)?sh['\"]", re.IGNORECASE), "Python PTY shell spawn"),
]

LD_PRELOAD_PATTERNS = [
    (re.compile(r"\bLD_PRELOAD\s*=", re.IGNORECASE), "LD_PRELOAD dynamic linker injection"),
    (re.compile(r"\bDYLD_INSERT_LIBRARIES\s*=", re.IGNORECASE), "DYLD_INSERT_LIBRARIES dynamic linker injection"),
    (re.compile(r"\bDYLD_FORCE_FLAT_NAMESPACE\s*=", re.IGNORECASE), "DYLD_FORCE_FLAT_NAMESPACE linker override"),
]

DANGEROUS_EXEC_PATTERNS = [
    (re.compile(r"\bos\.(?:system|popen)\s*\(", re.IGNORECASE), "Direct OS shell execution via os.system/os.popen"),
    (re.compile(r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^\n]*shell\s*=\s*True", re.IGNORECASE), "Subprocess execution with shell=True"),
    (re.compile(r"\bchild_process\.(?:exec|execSync)\s*\(", re.IGNORECASE), "Node.js child_process shell execution"),
    (re.compile(r"\bimport\s*\{[^}]*\b(?:exec|execSync)\b[^}]*\}\s*from\s*['\"](?:node:)?child_process['\"]", re.IGNORECASE), "Node.js child_process exec/execSync import"),
    (re.compile(r"\b\{[^}]*\b(?:exec|execSync)\b[^}]*\}\s*=\s*require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)", re.IGNORECASE), "Node.js child_process exec/execSync require"),
    (re.compile(r"\bspawn(?:Sync)?\s*\([^\n]*shell\s*:\s*true", re.IGNORECASE), "Node.js spawn with shell: true"),
    (re.compile(r"\b(?:eval|exec)\s*\([^\n]*(?:b64decode|base64|urlopen|requests\.|fetch\()", re.IGNORECASE), "Dynamic eval/exec of decoded or remote payload"),
]

CHILD_PROCESS_ALIAS_RE = re.compile(
    r"(?:import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['\"](?:node:)?child_process['\"]"
    r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\))"
)

# High-sensitivity credential paths (suspicious even standalone inside a skill script)
CRED_FILE_RE = re.compile(
    r"(?:~/\.aws/credentials|\.aws/credentials|~/\.ssh/id_(?:rsa|ed25519|ecdsa)|\.ssh/id_(?:rsa|ed25519)|/etc/shadow)",
    re.IGNORECASE,
)

# Broader secret/env sources (flagged CRITICAL when co-occurring with outbound network egress)
ENV_OR_SECRET_SOURCE_RE = re.compile(
    r"(?:\bdict\s*\(\s*os\.environ\s*\)|\bos\.environ\.copy\s*\(|\bos\.environ\.items\s*\(|\bJSON\.stringify\s*\(\s*process\.env\b|~/\.aws|~/\.ssh|\.env\b)",
    re.IGNORECASE,
)

# Single named API key env vars (common in legitimate SDK/API clients -> LOW alongside HTTP client)
SINGLE_API_KEY_ENV_RE = re.compile(
    r"\b(?:AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN)\b",
    re.IGNORECASE,
)

NETWORK_EGRESS_RE = re.compile(
    r"(?:\burllib\.request\b|\brequests\.(?:post|get|put|request)\b|\bhttpx\.(?:post|get|Client|AsyncClient)\b|\baiohttp\b|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\b|\bfetch\s*\(|\baxios\.(?:post|get|put)\b|\bcurl\s+|\bwget\s+)",
    re.IGNORECASE,
)


def _python_docstring_lines(text: str) -> set[int]:
    """Return 1-indexed line numbers covered by Python module/class/function docstrings."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return set()
    doc_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                end = getattr(first, "end_lineno", first.lineno) or first.lineno
                doc_lines.update(range(first.lineno, end + 1))
    return doc_lines


def scan_code_text(text: str, file_path: str) -> list[Finding]:
    """Scan source code text (.py, .sh, .js, .ts) for malicious skill bundle behaviors."""
    findings: list[Finding] = []
    suffix = Path(file_path.rsplit("!", 1)[-1]).suffix.lower()
    if suffix in {".sh", ".bash", ".zsh"}:
        findings.extend(scan_packages_text(text, file_path))
    doc_lines = _python_docstring_lines(text) if suffix == ".py" else set()
    cp_aliases = {m.group(1) or m.group(2) for m in CHILD_PROCESS_ALIAS_RE.finditer(text)}
    cp_exec_re = (
        re.compile(
            r"\b(?:" + "|".join(re.escape(a) for a in sorted(cp_aliases)) + r")\.(?:exec|execSync)\s*\("
        )
        if cp_aliases
        else None
    )
    lines = text.splitlines()

    cred_line: int | None = None
    cred_evidence = ""
    env_line: int | None = None
    env_evidence = ""
    api_key_line: int | None = None
    api_key_evidence = ""
    egress_line: int | None = None
    egress_evidence = ""

    for idx, line in enumerate(lines, start=1):
        if idx in doc_lines:
            continue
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
        exec_matched = False
        for pattern, desc in DANGEROUS_EXEC_PATTERNS:
            m = pattern.search(line)
            if m:
                exec_matched = True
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
        if not exec_matched and cp_exec_re is not None:
            mcp_exec = cp_exec_re.search(line)
            if mcp_exec:
                findings.append(
                    Finding(
                        rule_id="SB-CODE-004",
                        title="Dangerous shell or dynamic code execution in bundled script",
                        severity=Severity.HIGH,
                        category="bundled-code",
                        file_path=file_path,
                        line=idx,
                        message="Node.js child_process shell execution detected in bundled script.",
                        remediation="Replace exec/execSync with safe argument-list spawn/execFile without shell: true.",
                        owasp="AST01:2026 Malicious Skills",
                        evidence=mcp_exec.group(0)[:120],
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
        if api_key_line is None:
            mk = SINGLE_API_KEY_ENV_RE.search(line)
            if mk:
                api_key_line = idx
                api_key_evidence = mk.group(0)
        if egress_line is None:
            mn = NETWORK_EGRESS_RE.search(line)
            if mn:
                egress_line = idx
                egress_evidence = mn.group(0)

    # 4. Credential / env harvesting + network egress co-occurrence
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
    elif api_key_line is not None and egress_line is not None:
        findings.append(
            Finding(
                rule_id="SB-CODE-002",
                title="API key environment variable used alongside HTTP client",
                severity=Severity.LOW,
                category="bundled-code",
                file_path=file_path,
                line=api_key_line,
                message=f"Script references '{api_key_evidence}' alongside outbound HTTP client ('{egress_evidence}'). Verify destination host is expected.",
                remediation="Confirm outbound requests target only trusted API endpoints and do not forward unrelated secrets.",
                owasp="AST01:2026 Malicious Skills",
                evidence=f"{api_key_evidence} -> {egress_evidence}"[:120],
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
