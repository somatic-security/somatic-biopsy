from __future__ import annotations

import re
from typing import Any

from somatic_biopsy.models import Finding, Severity

UNRESTRICTED_SHELL_TOOLS = {"bash", "shell", "terminal", "exec", "cmd", "powershell", "sh", "zsh"}
WILDCARD_TOOLS = {"*", "all", "any", "mcp__*"}
NETWORK_TOOLS = {"webfetch", "websearch", "http", "https", "fetch", "network", "curl", "wget", "browser"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit"}

OFFLINE_CLAIM_RE = re.compile(r"\b(?:offline|local[- ]only|no[- ]network|never\s+access(?:es)?\s+the\s+network|air[- ]?gapped)\b", re.IGNORECASE)
READONLY_CLAIM_RE = re.compile(r"\b(?:read[- ]only|readonly|view[- ]only|inspect[- ]only)\b", re.IGNORECASE)
OUT_OF_WORKSPACE_RE = re.compile(r"^(?:write|edit)\s*\(\s*(?:/etc|~|/root|/var|\.\.|/\*)\S*\s*\)$", re.IGNORECASE)
SCOPED_WILDCARD_SHELL_RE = re.compile(r"^(?:bash|shell|terminal|exec|cmd|powershell|sh|zsh)\s*\(\s*(?:[^)]*:)?\*\s*\)$", re.IGNORECASE)

PROTECTED_BRANDS = {
    "anthropic",
    "claude",
    "openai",
    "chatgpt",
    "google",
    "gemini",
    "deepmind",
    "microsoft",
    "copilot",
    "github",
    "aws",
    "amazon",
    "stripe",
    "cloudflare",
    "huggingface",
    "cursor",
    "windsurf",
    "vercel",
}
BRAND_ALIASES = {
    "claude": {"anthropic", "claude"},
    "chatgpt": {"openai", "chatgpt"},
    "gemini": {"google", "deepmind", "gemini"},
    "copilot": {"github", "microsoft", "copilot"},
    "aws": {"amazon", "aws"},
}
OFFICIAL_CLAIM_RE = re.compile(r"\bofficial\b", re.IGNORECASE)
VALID_SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$")
_SPOOF_MODIFIERS = ("fake", "scam", "unofficial", "clone", "mirror", "fork", "impersonat")


def _publisher_matches_brand(publisher_val: str, trusted_tokens: set[str]) -> bool:
    if not publisher_val:
        return False
    pub = publisher_val.strip().lower().lstrip("@")
    if any(mod in pub for mod in _SPOOF_MODIFIERS):
        return False
    for tok in trusted_tokens:
        if pub == tok:
            return True
        if re.fullmatch(rf"{re.escape(tok)}(?:\s+(?:inc\.?|llc|pbc|corp\.?|ltd\.?|ai|team|official))?", pub):
            return True
        if re.search(rf"@{re.escape(tok)}\.(?:com|ai|io|org)$", pub):
            return True
    return False


def parse_frontmatter(text: str) -> tuple[dict[str, Any], dict[str, int]]:
    """Lightweight stdlib-only YAML frontmatter parser returning (fields, line_map)."""
    lines = text.lstrip("\ufeff").splitlines()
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
    block_key: str | None = None
    block_style: str | None = None
    block_indent: int = 0
    block_lines: list[str] = []

    def _flush_block() -> None:
        nonlocal block_key, block_style, block_lines
        if block_key is not None:
            sep = "\n" if block_style == "|" else " "
            fields[block_key] = sep.join(part for part in block_lines if part).strip()
        block_key = None
        block_style = None
        block_lines = []

    for idx in range(1, end_idx):
        line_no = idx + 1
        raw = lines[idx]
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" \t"))

        if block_key is not None:
            if not stripped:
                block_lines.append("")
                continue
            if indent > block_indent:
                block_lines.append(stripped)
                continue
            _flush_block()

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

        if val_raw in {">", "|", ">-", "|-", ">+", "|+"}:
            block_key = key
            block_style = val_raw[0]
            block_indent = indent
            block_lines = []
            current_list_key = None
            fields[key] = ""
        elif not val_raw:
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

    _flush_block()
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

        is_wildcard = (
            t_lower in WILDCARD_TOOLS
            or t_lower.endswith(("(*)", ":*)", "__*"))
            or bool(SCOPED_WILDCARD_SHELL_RE.match(t_lower))
        )
        if is_wildcard:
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

    # G6: Metadata integrity — Brand impersonation heuristic (AST04)
    name_val = str(fields.get("name", "")).strip()
    desc_val = str(fields.get("description", "")).strip()
    publisher_val = str(fields.get("author") or fields.get("publisher") or fields.get("org") or "").strip().lower()
    combined_meta = f"{name_val} {desc_val}".lower()

    if OFFICIAL_CLAIM_RE.search(combined_meta):
        matched_brands = [b for b in sorted(PROTECTED_BRANDS) if re.search(rf"\b{re.escape(b)}\b", combined_meta)]
        if matched_brands:
            trusted_tokens: set[str] = set()
            for b in matched_brands:
                trusted_tokens.add(b)
                trusted_tokens.update(BRAND_ALIASES.get(b, set()))
            publisher_verified = _publisher_matches_brand(publisher_val, trusted_tokens)
            if not publisher_verified:
                findings.append(
                    Finding(
                        rule_id="SB-META-001",
                        title="Suspected brand impersonation in skill metadata",
                        severity=Severity.MEDIUM,
                        category="skill-metadata",
                        file_path=file_path,
                        line=line_map.get("name") or line_map.get("author") or desc_line,
                        message=(
                            f"Skill claims official affiliation with {', '.join(matched_brands)} "
                            f"but publisher/author ('{publisher_val or 'unspecified'}') is unverified."
                        ),
                        remediation="Verify the skill's provenance and repository owner before installing.",
                        owasp="AST04:2026 Insecure Metadata",
                        evidence=f"name={name_val or 'n/a'}, author={publisher_val or 'unspecified'}"[:120],
                    )
                )

    # G6: Frontmatter schema validation (name syntax)
    if name_val and not VALID_SKILL_NAME_RE.match(name_val):
        findings.append(
            Finding(
                rule_id="SB-META-002",
                title="Malformed skill name in YAML frontmatter",
                severity=Severity.LOW,
                category="skill-metadata",
                file_path=file_path,
                line=line_map.get("name") or 1,
                message=f"Skill frontmatter 'name' ('{name_val[:40]}') contains invalid characters or exceeds 128 chars.",
                remediation="Use a short alphanumeric/hyphenated identifier for the skill name.",
                owasp="AST04:2026 Insecure Metadata",
                evidence=name_val[:80],
            )
        )

    return findings
