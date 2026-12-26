from __future__ import annotations

import json
import re
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.agent_rules import HIDDEN_UNICODE_RE
from somatic_biopsy.scanners.gguf import (
    JINJA_SSTI_PATTERNS,
    TEMPLATE_INJECTION_PATTERNS,
)

CROSS_REPO_AUTO_MAP_RE = re.compile(r"^[^/\s]+/[^/\s]+--")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
MAX_SPECIAL_TOKEN_LEN = 128
ROLE_CONTROL_RE = re.compile(r"(?:<\|(?:im_start|system|endoftext|start_header_id)\|>|\[INST\]|<<SYS>>)", re.IGNORECASE)


def _find_line(text: str, needle: str) -> int | None:
    if not needle:
        return None
    pos = text.find(needle)
    if pos == -1:
        return None
    return text[:pos].count("\n") + 1


def scan_hf_config_text(text: str, file_path: str) -> list[Finding]:
    """Inspect Hugging Face config JSON text (including virtual archive member paths)."""
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return findings

    if not isinstance(data, dict):
        return findings

    basename = Path(file_path.rsplit("!", 1)[-1]).name.lower()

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
                        file_path=file_path,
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
                            file_path=file_path,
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
                            file_path=file_path,
                            line=line_no,
                            message=f"chat_template contains {desc}.",
                            remediation="Inspect and override chat_template with a clean, pinned template before inference.",
                            owasp="LLM01:2025 Prompt Injection",
                            evidence=match.group(0)[:120],
                        )
                    )

    # 3. G10: PEFT / LoRA adapter_config.json provenance check
    if basename == "adapter_config.json" or "peft_type" in data:
        raw_base = data.get("base_model_name_or_path")
        base_model = raw_base.strip() if isinstance(raw_base, str) else ""
        raw_rev = data.get("revision")
        revision = raw_rev.strip() if isinstance(raw_rev, str) else ""
        if (
            base_model
            and not base_model.startswith(("./", "/", "../"))
            and not COMMIT_SHA_RE.match(revision)
        ):
            findings.append(
                Finding(
                    rule_id="SB-ADP-001",
                    title="Unpinned LoRA/PEFT adapter provenance in adapter_config.json",
                    severity=Severity.HIGH,
                    category="adapter-provenance",
                    file_path=file_path,
                    line=_find_line(text, "base_model_name_or_path") or 1,
                    message=(
                        f"Adapter references remote base model '{base_model}' without an immutable 40-char commit SHA revision."
                    ),
                    remediation="Pin adapter revision to an immutable commit SHA and lock adapter weights with `biopsy pin`.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=f"base_model={base_model}, revision={revision or 'none'}"[:120],
                )
            )

    # 4. G11: Tokenizer tampering beyond chat_template (added_tokens, normalizer, post_processor)
    added_entries: list[tuple[int | None, str]] = []
    if isinstance(data.get("added_tokens"), list):
        for item in data["added_tokens"]:
            if isinstance(item, dict) and isinstance(item.get("content"), str):
                tok_id = item.get("id") if (isinstance(item.get("id"), int) and not isinstance(item.get("id"), bool)) else None
                added_entries.append((tok_id, item["content"]))
    if isinstance(data.get("added_tokens_decoder"), dict):
        for k, item in data["added_tokens_decoder"].items():
            if isinstance(item, dict) and isinstance(item.get("content"), str):
                tok_id = int(k) if (isinstance(k, str) and k.isascii() and k.isdigit()) else None
                added_entries.append((tok_id, item["content"]))

    seen_ids: dict[int, str] = {}
    for tok_id, content in added_entries:
        if tok_id is not None:
            if tok_id in seen_ids and seen_ids[tok_id] != content:
                findings.append(
                    Finding(
                        rule_id="SB-TOK-003",
                        title="Conflicting duplicate token ID in tokenizer config",
                        severity=Severity.MEDIUM,
                        category="tokenizer-tampering",
                        file_path=file_path,
                        line=_find_line(text, content) or 1,
                        message=f"Token ID {tok_id} maps to conflicting tokens ('{seen_ids[tok_id][:40]}' vs '{content[:40]}').",
                        remediation="Verify tokenizer.json integrity against the upstream model release.",
                        owasp="LLM03:2025 Supply Chain",
                        evidence=f"id={tok_id}: {content[:60]}",
                    )
                )
            else:
                seen_ids[tok_id] = content

        if HIDDEN_UNICODE_RE.search(content):
            findings.append(
                Finding(
                    rule_id="SB-TOK-001",
                    title="Hidden Unicode / zero-width characters smuggled in tokenizer token",
                    severity=Severity.HIGH,
                    category="tokenizer-tampering",
                    file_path=file_path,
                    line=_find_line(text, "added_tokens") or 1,
                    message="Tokenizer added_tokens entry contains invisible/control Unicode characters.",
                    remediation="Audit and replace tokenizer.json with a verified upstream artifact.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=repr(content)[:120],
                )
            )

        injected = any(pat.search(content) for pat, _ in TEMPLATE_INJECTION_PATTERNS)
        if injected or len(content) > MAX_SPECIAL_TOKEN_LEN:
            reason = "prompt-override/URL payload" if injected else f"abnormally long token ({len(content)} chars)"
            findings.append(
                Finding(
                    rule_id="SB-TOK-002",
                    title="Suspicious injected payload in tokenizer special/added token",
                    severity=Severity.HIGH,
                    category="tokenizer-tampering",
                    file_path=file_path,
                    line=_find_line(text, content[:32]) or _find_line(text, "added_tokens") or 1,
                    message=f"Tokenizer added token contains {reason}.",
                    remediation="Inspect tokenizer.json added_tokens and pin a clean upstream tokenizer.",
                    owasp="LLM01:2025 Prompt Injection",
                    evidence=content[:120],
                )
            )

    def _walk_normalizer(node: object, depth: int = 0) -> None:
        if depth > 64:
            return
        if isinstance(node, dict):
            if node.get("type") == "Replace":
                repl = str(node.get("content", ""))
                if ROLE_CONTROL_RE.search(repl) or any(pat.search(repl) for pat, _ in TEMPLATE_INJECTION_PATTERNS):
                    findings.append(
                        Finding(
                            rule_id="SB-TOK-003",
                            title="Suspicious normalizer replacement rule in tokenizer.json",
                            severity=Severity.MEDIUM,
                            category="tokenizer-tampering",
                            file_path=file_path,
                            line=_find_line(text, "normalizer") or 1,
                            message=f"Tokenizer normalizer silently rewrites input into control/injected sequence ('{repl[:60]}').",
                            remediation="Audit tokenizer.json normalizer rules and restore a verified tokenizer.",
                            owasp="LLM03:2025 Supply Chain",
                            evidence=repl[:120],
                        )
                    )
            for v in node.values():
                _walk_normalizer(v, depth + 1)
        elif isinstance(node, list):
            for item in node:
                _walk_normalizer(item, depth + 1)

    if "normalizer" in data:
        _walk_normalizer(data["normalizer"])

    return findings


def scan_hf_config(path: Path) -> list[Finding]:
    """Inspect Hugging Face config.json and tokenizer_config.json for remote-code and template risks."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_hf_config_text(text, str(path))
