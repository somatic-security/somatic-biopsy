from __future__ import annotations

import re
from typing import Any

from somatic_biopsy.models import Finding, Severity

UNRESTRICTED_SHELL_TOOLS = {"bash", "shell", "terminal", "exec", "cmd", "powershell", "sh", "zsh"}
WILDCARD_TOOLS = {"*", "all", "any", "mcp__*"}
NETWORK_TOOLS = {"webfetch", "websearch", "http", "https", "fetch", "network", "curl", "wget", "browser"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit"}

OFFLINE_CLAIM_RE = re.compile(r"\b(?:offline|local[- ]only|no[- ]network|never\s+access(?:es)?\s+the\s+network|air[- ]?gapped)\b", re.I)
READONLY_CLAIM_RE = re.compile(r"\b(?:read[- ]only|readonly|view[- ]only|inspect[- ]only)\b", re.I)
OUT_OF_WORKSPACE_RE = re.compile(r"^(?:write|edit)\s*\(\s*(?:/etc|~|/root|/var|\.\.|/\*)\S*\s*\)$", re.I)
SCOPED_WILDCARD_SHELL_RE = re.compile(r"^(?:bash|shell|terminal|exec)\s*\(\s*\*\s*\)$", re.I)


def parse_frontmatter(text: str) -> tuple[dict[str, Any], dict[str, int]]:
    """Lightweight stdlib-only YAML frontmatter parser returning (fields, line_map)."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, {}

    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, {}

    fields: dict[str, Any] = {}
    line_map: dict[str, int] = {}
    current_list_key: str | None = None

    for idx in range(1, end_idx):
        line_no = idx + 1
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # YAML list item under previous key
        if stripped.startswith("- ") and current_list_key is not None:
            val = stripped[2:].strip().strip("\"'")
            if isinstance(fields.get(current_list_key), list):
                fields[current_list_key].append(val)
            continue

        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
        if not m:
            continue

        key = m.group(1).lower()
        val_raw = m.group(2).strip()
        line_map[key] = line_no

        if not val_raw:
            fields[key] = []
            current_list_key = key
        elif val_raw.startswith("[") and val_raw.endswith("]"):
            inner = val_raw[1:-1].strip()
            items = [x.strip().strip("\"'") for x in inner.split(",") if x.strip()]
            fields[key] = items
            current_list_key = None
        else:
            fields[key] = val_raw.strip("\"'")
            current_list_key = None

    return fields, line_map


def _collect_tools(fields: dict[str, Any]) -> list[str]:
    tools: list[str] = []
    for key in ("allowed-tools", "allowed_tools", "tools", "permissions"):
        val = fields.get(key)
        if isinstance(val, list):
            tools.extend(str(v).strip() for v in val if str(v).strip())
        elif isinstance(val, str) and val.strip():
            tools.extend(x.strip() for x in val.split(",") if x.strip())
    return tools


def scan_frontmatter_text(text: str, file_path: str) -> list[Finding]:
    """Audit YAML frontmatter permissions and metadata consistency (AST03/AST04)."""
    fields, line_map = parse_frontmatter(text)
    if not fields:
        return []

    findings: list[Finding] = []
    tools = _collect_tools(fields)
    tools_line = (
        line_map.get("allowed-tools")
        or line_map.get("allowed_tools")
        or line_map.get("tools")
        or line_map.get("permissions")
        or 1
    )

    declared_network: list[str] = []
    declared_write: list[str] = []

    for tool in tools:
        t_lower = tool.lower().strip()
        base_tool = t_lower.split("(", 1)[0].strip()

        if t_lower in WILDCARD_TOOLS or t_lower.endswith("(*)"):
            if SCOPED_WILDCARD_SHELL_RE.match(t_lower):
                findings.append(
                    Finding(
                        rule_id="SB-PRM-001",
                        title="Unrestricted shell tool declared in skill frontmatter",
                        severity=Severity.HIGH,
                        category="skill-permissions",
                        file_path=file_path,
                        line=tools_line,
                        message=f"Skill requests unrestricted shell permission '{tool}'.",
                        remediation="Scope shell permissions to explicit allowlisted commands (e.g. Bash(pytest)) or remove shell access.",
                        owasp="AST03:2026 Over-Privileged Skills",
                        evidence=tool[:120],
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="SB-PRM-002",
                        title="Wildcard tool permission declared in skill frontmatter",
                        severity=Severity.HIGH,
                        category="skill-permissions",
                        file_path=file_path,
                        line=tools_line,
                        message=f"Skill requests wildcard tool grant '{tool}', violating least privilege.",
                        remediation="Replace wildcard tool grants with an explicit minimal list of required tools.",
                        owasp="AST03:2026 Over-Privileged Skills",
                        evidence=tool[:120],
                    )
                )
            continue

        if t_lower in UNRESTRICTED_SHELL_TOOLS:
            findings.append(
                Finding(
                    rule_id="SB-PRM-001",
                    title="Unrestricted shell tool declared in skill frontmatter",
                    severity=Severity.HIGH,
                    category="skill-permissions",
                    file_path=file_path,
                    line=tools_line,
                    message=f"Skill requests unrestricted shell tool '{tool}' without command scoping.",
                    remediation="Scope Bash/Shell permissions to specific safe commands or remove shell access.",
                    owasp="AST03:2026 Over-Privileged Skills",
                    evidence=tool[:120],
                )
            )

        if OUT_OF_WORKSPACE_RE.match(t_lower):
            findings.append(
                Finding(
                    rule_id="SB-PRM-003",
                    title="Out-of-workspace write permission declared in skill frontmatter",
                    severity=Severity.HIGH,
                    category="skill-permissions",
                    file_path=file_path,
                    line=tools_line,
                    message=f"Skill requests write access outside the project workspace ('{tool}').",
                    remediation="Restrict Write/Edit permissions strictly to workspace-relative paths.",
                    owasp="AST03:2026 Over-Privileged Skills",
                    evidence=tool[:120],
                )
            )

        if base_tool in NETWORK_TOOLS:
            declared_network.append(tool)
        if base_tool in WRITE_TOOLS or base_tool in UNRESTRICTED_SHELL_TOOLS:
            declared_write.append(tool)

    # Metadata / permission mismatch (AST04 + AST03)
    desc_text = f"{fields.get('name', '')} {fields.get('description', '')}"
    desc_line = line_map.get("description") or line_map.get("name") or tools_line

    if OFFLINE_CLAIM_RE.search(desc_text) and declared_network:
        findings.append(
            Finding(
                rule_id="SB-PRM-004",
                title="Metadata/permission mismatch: offline skill requests network access",
                severity=Severity.MEDIUM,
                category="skill-permissions",
                file_path=file_path,
                line=desc_line,
                message=f"Skill description claims offline/local-only operation but requests network tool(s): {', '.join(declared_network)}.",
                remediation="Remove network tools from offline skills or accurately document required network access.",
                owasp="AST04:2026 Insecure Metadata",
                evidence=f"offline vs {', '.join(declared_network)}"[:120],
            )
        )

    if READONLY_CLAIM_RE.search(desc_text) and declared_write:
        findings.append(
            Finding(
                rule_id="SB-PRM-004",
                title="Metadata/permission mismatch: read-only skill requests write/shell access",
                severity=Severity.MEDIUM,
                category="skill-permissions",
                file_path=file_path,
                line=desc_line,
                message=f"Skill description claims read-only operation but requests mutating tool(s): {', '.join(declared_write)}.",
                remediation="Remove Write/Edit/Bash permissions from read-only skills.",
                owasp="AST04:2026 Insecure Metadata",
                evidence=f"read-only vs {', '.join(declared_write)}"[:120],
            )
        )

    return findings
