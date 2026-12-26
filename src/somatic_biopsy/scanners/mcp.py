from __future__ import annotations

import json
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity

SECRET_PATTERNS = [
    (re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"), "OpenAI/Anthropic-style API key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "GitHub personal/OAuth token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"AIza[0-9A-Za-z_-]{30,}"), "Google API key"),
]

SHELL_META_RE = re.compile(r"(?:\|\s*(?:sh|bash|zsh)|&&|;|`[^`]+`|\$\([^)]+\)|curl\s+.*\|)", re.IGNORECASE)
BROAD_PATHS = {"/", "~", "$HOME", "/etc", "/root", "~/.ssh", "/var/run/docker.sock"}
PINNED_PKG_RE = re.compile(r"@\d+\.\d+|==\d+\.\d+")


def _find_line(text: str, needle: str) -> int | None:
    if not needle:
        return None
    pos = text.find(needle)
    if pos == -1:
        return None
    return text[:pos].count("\n") + 1


def scan_mcp_text(text: str, file_path: str) -> list[Finding]:
    """Scan MCP configuration JSON text (including virtual archive member paths)."""
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return findings

    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return findings

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", "")).strip()
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        args_str = [str(a) for a in args]
        joined = " ".join([cmd] + args_str)
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        url = str(cfg.get("url", "")).strip()

        # 1. Unpinned npx -y / uvx supply-chain execution
        if cmd in {"npx", "uvx", "pipx"}:
            pkg_tokens = [a for a in args_str if not a.startswith("-")]
            if pkg_tokens and not any(PINNED_PKG_RE.search(tok) for tok in pkg_tokens):
                findings.append(
                    Finding(
                        rule_id="SB-MCP-001",
                        title="Unpinned remote package execution in MCP server",
                        severity=Severity.HIGH,
                        category="mcp-config",
                        file_path=file_path,
                        line=_find_line(text, name),
                        message=f"MCP server '{name}' runs '{cmd} {' '.join(args_str)}' without pinning an exact package version.",
                        remediation="Pin the MCP server package to an exact verified version (e.g. pkg@1.2.3) or vendor it locally.",
                        owasp="ASI04:2026 Agentic Supply Chain",
                        evidence=joined[:120],
                    )
                )

        # 2. Shell metacharacters / inline shell execution
        if cmd in {"sh", "bash", "zsh", "cmd", "powershell"} or SHELL_META_RE.search(joined):
            findings.append(
                Finding(
                    rule_id="SB-MCP-002",
                    title="Shell invocation or metacharacters in MCP server command",
                    severity=Severity.CRITICAL,
                    category="mcp-config",
                    file_path=file_path,
                    line=_find_line(text, name),
                    message=f"MCP server '{name}' invokes a shell or contains shell metacharacters.",
                    remediation="Invoke the target binary directly without a shell wrapper and remove piped/chained commands.",
                    owasp="ASI02:2026 Tool Misuse & Exploitation",
                    evidence=joined[:120],
                )
            )

        # 3. Overly broad filesystem or sensitive host path exposure
        for arg in args_str:
            if arg.strip() in BROAD_PATHS:
                findings.append(
                    Finding(
                        rule_id="SB-MCP-003",
                        title="Overly broad or sensitive host path exposed to MCP server",
                        severity=Severity.HIGH,
                        category="mcp-config",
                        file_path=file_path,
                        line=_find_line(text, arg),
                        message=f"MCP server '{name}' grants access to sensitive path '{arg}'.",
                        remediation="Scope filesystem MCP servers to a dedicated workspace directory with least-privilege permissions.",
                        owasp="ASI03:2026 Identity & Privilege Abuse",
                        evidence=f"{name}: {arg}",
                    )
                )

        # 4. Hardcoded secrets in env block
        for env_k, env_v in env.items():
            val_str = str(env_v)
            for pattern, label in SECRET_PATTERNS:
                if pattern.search(val_str):
                    findings.append(
                        Finding(
                            rule_id="SB-MCP-004",
                            title="Hardcoded credential in MCP server env config",
                            severity=Severity.CRITICAL,
                            category="mcp-config",
                            file_path=file_path,
                            line=_find_line(text, env_k),
                            message=f"MCP server '{name}' embeds a hardcoded {label} in env['{env_k}'].",
                            remediation="Remove plaintext secrets from mcp.json and inject credentials via OS keychain or short-lived secret broker.",
                            owasp="ASI03:2026 Identity & Privilege Abuse",
                            evidence=f"{env_k}={val_str[:8]}...",
                        )
                    )

        # 5. Plaintext remote HTTP MCP transport
        if url.startswith("http://") and not url.startswith(("http://localhost", "http://127.0.0.1")):
            findings.append(
                Finding(
                    rule_id="SB-MCP-005",
                    title="Unencrypted remote HTTP transport for MCP server",
                    severity=Severity.MEDIUM,
                    category="mcp-config",
                    file_path=file_path,
                    line=_find_line(text, url),
                    message=f"MCP server '{name}' connects to remote endpoint '{url}' over plaintext HTTP.",
                    remediation="Use HTTPS/TLS with authenticated headers for any non-loopback MCP server.",
                    owasp="ASI04:2026 Agentic Supply Chain",
                    evidence=url[:120],
                )
            )
    return findings


def scan_mcp_file(path: Path) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_mcp_text(text, str(path))
