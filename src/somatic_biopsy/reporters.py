from __future__ import annotations

import json
import sys
import unicodedata
from collections import Counter
from typing import Any

from somatic_biopsy import __version__
from somatic_biopsy.models import Finding, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[32m"


def _sanitize_terminal_text(text: str) -> str:
    """Escape ASCII/C1 control and Unicode format/BiDi chars before terminal rendering."""
    out: list[str] = []
    changed = False
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) == "Cf":
            changed = True
            if ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            elif code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out) if changed else text


def format_terminal(findings: list[Finding], files_scanned: int, use_color: bool | None = None) -> str:
    if use_color is None:
        use_color = sys.stdout.isatty()

    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if use_color else text

    lines: list[str] = []
    lines.append(c(_BOLD, f"Somatic Biopsy v{__version__} — Pre-Execution AI Artifact Scanner"))
    lines.append(c(_DIM, f"Scanned {files_scanned} file(s)"))
    lines.append("")

    if not findings:
        lines.append(c(_GREEN, "PASS: 0 security findings detected."))
        return "\n".join(lines)

    for f in findings:
        badge = c(_COLORS[f.severity], f"[{f.severity.label:<8}]")
        raw_loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
        loc = _sanitize_terminal_text(raw_loc)
        lines.append(f"{badge} {c(_BOLD, _sanitize_terminal_text(f.rule_id))} {_sanitize_terminal_text(f.title)}")
        lines.append(f"           Location : {loc}")
        lines.append(f"           Detail   : {_sanitize_terminal_text(f.message)}")
        if f.evidence:
            lines.append(f"           Evidence : {_sanitize_terminal_text(f.evidence)}")
        if f.owasp:
            lines.append(f"           Mapping  : {_sanitize_terminal_text(f.owasp)}")
        lines.append(f"           Fix      : {_sanitize_terminal_text(f.remediation)}")
        lines.append("")

    counts = Counter(f.severity for f in findings)
    summary = " | ".join(
        f"{sev.label}: {counts[sev]}"
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if counts[sev]
    )
    lines.append(c(_BOLD, f"Summary: {len(findings)} finding(s) ({summary})"))
    return "\n".join(lines)


def format_json(findings: list[Finding], files_scanned: int) -> str:
    payload = {
        "tool": "somatic-biopsy",
        "version": __version__,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def _sarif_level(sev: Severity) -> str:
    if sev >= Severity.HIGH:
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def format_sarif(findings: list[Finding]) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"owasp": f.owasp, "category": f.category},
            }
        region = {"startLine": f.line} if f.line else {"startLine": 1}
        message_text = f.message
        if f.evidence and f.evidence not in message_text:
            message_text = f"{message_text} Evidence: {f.evidence}"
        result_entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f"{message_text} Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": region,
                    }
                }
            ],
        }
        if f.evidence:
            result_entry["properties"] = {"evidence": f.evidence}
        results.append(result_entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Somatic Biopsy",
                        "version": __version__,
                        "informationUri": "https://github.com/somatic-security/somatic-biopsy",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
