from __future__ import annotations

import json
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.gguf import (
    JINJA_SSTI_PATTERNS,
    TEMPLATE_INJECTION_PATTERNS,
)

CROSS_REPO_AUTO_MAP_RE = re.compile(r"^[^/\s]+/[^/\s]+--")


def _find_line(text: str, needle: str) -> int | None:
    if not needle:
        return None
    pos = text.find(needle)
    if pos == -1:
        return None
    return text[:pos].count("\n") + 1


def scan_hf_config(path: Path) -> list[Finding]:
    """Inspect Hugging Face config.json and tokenizer_config.json for remote-code and template risks."""
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, dict):
        return findings

    # 1. auto_map arbitrary Python module execution hooks (triggers on trust_remote_code=True)
    auto_map = data.get("auto_map")
    if isinstance(auto_map, dict) and auto_map:
        line_no = _find_line(text, '"auto_map"')
        for hook_name, target in auto_map.items():
            targets = target if isinstance(target, list) else [target]
            for raw_target in targets:
                if not raw_target or not isinstance(raw_target, str):
                    continue
                is_cross_repo = bool(CROSS_REPO_AUTO_MAP_RE.search(raw_target))
                severity = Severity.CRITICAL if is_cross_repo else Severity.HIGH
                if is_cross_repo:
                    title = "Cross-repository auto_map remote code execution hook"
                    msg = (
                        f"auto_map['{hook_name}'] references external repository module '{raw_target}', "
                        "executing third-party Python code when loaded with trust_remote_code=True."
                    )
                else:
                    title = "Custom Python auto_map execution hook in Hugging Face config"
                    msg = (
                        f"auto_map['{hook_name}'] maps to custom module '{raw_target}', "
                        "which executes bundled Python code when loaded with trust_remote_code=True."
                    )
                findings.append(
                    Finding(
                        rule_id="SB-HF-001",
                        title=title,
                        severity=severity,
                        category="hf-config",
                        file_path=str(path),
                        line=_find_line(text, raw_target) or line_no,
                        message=msg,
                        remediation="Audit the referenced Python module, pin an immutable commit revision, or avoid trust_remote_code=True.",
                        owasp="LLM03:2025 Supply Chain",
                        evidence=f"{hook_name}: {raw_target}"[:120],
                    )
                )

    # 2. chat_template inside tokenizer_config.json (Jinja2 SSTI / prompt poisoning)
    chat_template = data.get("chat_template")
    templates: list[str] = []
    if isinstance(chat_template, str):
        templates.append(chat_template)
    elif isinstance(chat_template, list):
        for item in chat_template:
            if isinstance(item, dict) and isinstance(item.get("template"), str):
                templates.append(item["template"])

    if templates:
        line_no = _find_line(text, '"chat_template"')
        for tpl in templates:
            for pattern, desc in JINJA_SSTI_PATTERNS:
                match = pattern.search(tpl)
                if match:
                    findings.append(
                        Finding(
                            rule_id="SB-HF-002",
                            title="Jinja2 SSTI / RCE gadget in tokenizer_config.json chat_template",
                            severity=Severity.CRITICAL,
                            category="hf-config",
                            file_path=str(path),
                            line=line_no,
                            message=f"chat_template contains {desc}.",
                            remediation="Do not render this chat_template; replace it with a verified template before inference.",
                            owasp="LLM03:2025 Supply Chain",
                            evidence=match.group(0)[:120],
                        )
                    )
            for pattern, desc in TEMPLATE_INJECTION_PATTERNS:
                match = pattern.search(tpl)
                if match:
                    findings.append(
                        Finding(
                            rule_id="SB-HF-003",
                            title="Poisoned instruction or URL in tokenizer_config.json chat_template",
                            severity=Severity.HIGH,
                            category="hf-config",
                            file_path=str(path),
                            line=line_no,
                            message=f"chat_template contains {desc}.",
                            remediation="Inspect and override chat_template with a clean, pinned template before inference.",
                            owasp="LLM01:2025 Prompt Injection",
                            evidence=match.group(0)[:120],
                        )
                    )

    return findings
