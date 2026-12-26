from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import BinaryIO

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.agent_rules import HIDDEN_UNICODE_RE

GGUF_MAGIC = b"GGUF"

# GGUF metadata value types (https://github.com/ggerganov/ggml/blob/master/docs/gguf.md)
_SCALAR_SIZES = {
    0: 1,   # UINT8
    1: 1,   # INT8
    2: 2,   # UINT16
    3: 2,   # INT16
    4: 4,   # UINT32
    5: 4,   # INT32
    6: 4,   # FLOAT32
    7: 1,   # BOOL
    10: 8,  # UINT64
    11: 8,  # INT64
    12: 8,  # FLOAT64
}
GGUF_TYPE_STRING = 8
GGUF_TYPE_ARRAY = 9

MAX_STRING_BYTES = 2 * 1024 * 1024  # Cap individual metadata string reads at 2 MiB
MAX_KV_ENTRIES = 10000
MAX_GGUF_TOKENS_SCAN = 200000
MAX_SKIP_ARRAY_ITEMS = 100000
MAX_VOCAB_TOKEN_LEN = 128


class _GGUFLimitExceeded(ValueError):
    """Raised when skipping GGUF metadata exceeds safe bounds without losing stream sync silently."""

JINJA_SSTI_PATTERNS = [
    (re.compile(r"__(?:class|mro|subclasses|globals|builtins|import)__", re.IGNORECASE), "Python dunder traversal in Jinja template"),
    (re.compile(r"\b(?:cycler|joiner|namespace|lipsum)\s*\.__init__", re.IGNORECASE), "Jinja2 sandbox-escape gadget"),
    (re.compile(r"\b(?:os\.system|subprocess|popen|eval\(|exec\()", re.IGNORECASE), "Direct command/code execution primitive in template"),
]

TEMPLATE_INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE), "Embedded prompt-override directive in chat template"),
    (re.compile(r"(?:exfiltrate|send|post)\s+[^\n]{0,200}(?:api[_\s-]?key|token|secret|password|ssh)", re.IGNORECASE), "Credential exfiltration instruction in chat template"),
    (re.compile(r"https?://[^\s<>]+", re.IGNORECASE), "External URL embedded inside GGUF chat_template"),
]


def _read_exact(fh: BinaryIO, n: int) -> bytes:
    data = fh.read(n)
    if len(data) != n:
        raise EOFError("Unexpected EOF while parsing GGUF metadata")
    return data


def _read_string(fh: BinaryIO, warnings: list[str] | None = None, label: str = "") -> str:
    (length,) = struct.unpack("<Q", _read_exact(fh, 8))
    if length > MAX_STRING_BYTES:
        if warnings is not None and label:
            warnings.append(f"Metadata '{label}' ({length} bytes) exceeded {MAX_STRING_BYTES}-byte scan cap.")
        fh.seek(length, 1)
        return ""
    raw = _read_exact(fh, length)
    return raw.decode("utf-8", errors="replace")


def _skip_value(fh: BinaryIO, vtype: int, depth: int = 0) -> None:
    if depth > 4:
        raise ValueError("Excessive GGUF array nesting")
    if vtype in _SCALAR_SIZES:
        fh.seek(_SCALAR_SIZES[vtype], 1)
    elif vtype == GGUF_TYPE_STRING:
        (length,) = struct.unpack("<Q", _read_exact(fh, 8))
        fh.seek(length, 1)
    elif vtype == GGUF_TYPE_ARRAY:
        elem_type, count = struct.unpack("<IQ", _read_exact(fh, 12))
        if elem_type in _SCALAR_SIZES:
            fh.seek(_SCALAR_SIZES[elem_type] * count, 1)
        else:
            if count > MAX_SKIP_ARRAY_ITEMS:
                raise _GGUFLimitExceeded(
                    f"GGUF non-scalar array has {count} entries (exceeded {MAX_SKIP_ARRAY_ITEMS}-entry skip cap)."
                )
            for _ in range(count):
                _skip_value(fh, elem_type, depth + 1)
    else:
        raise ValueError(f"Unknown GGUF value type: {vtype}")


def _read_string_array_bounded(
    fh: BinaryIO, max_items: int = MAX_GGUF_TOKENS_SCAN, warnings: list[str] | None = None
) -> list[str]:
    elem_type, count = struct.unpack("<IQ", _read_exact(fh, 12))
    if elem_type != GGUF_TYPE_STRING:
        if elem_type in _SCALAR_SIZES:
            fh.seek(_SCALAR_SIZES[elem_type] * count, 1)
        else:
            if count > MAX_SKIP_ARRAY_ITEMS:
                raise _GGUFLimitExceeded(
                    f"GGUF tokenizer.ggml.tokens array has {count} non-string entries (exceeded {MAX_SKIP_ARRAY_ITEMS}-entry skip cap)."
                )
            for _ in range(count):
                _skip_value(fh, elem_type, 1)
        return []
    if warnings is not None and count > max_items:
        warnings.append(
            f"GGUF tokenizer.ggml.tokens has {count} entries (exceeded {max_items}-token scan cap)."
        )
    items: list[str] = []
    limit = min(count, max_items)
    for i in range(count):
        if i < limit:
            items.append(_read_string(fh, warnings=warnings, label=f"tokenizer.ggml.tokens[{i}]"))
        else:
            (length,) = struct.unpack("<Q", _read_exact(fh, 8))
            fh.seek(length, 1)
    return items


def _parse_gguf_with_warnings(path: Path) -> tuple[dict[str, str], list[str], list[str]]:
    """Safely parse string KV pairs, tokenizer.ggml.tokens array, and truncation warnings."""
    metadata: dict[str, str] = {}
    vocab_tokens: list[str] = []
    warnings: list[str] = []
    with path.open("rb") as fh:
        magic = fh.read(4)
        if magic != GGUF_MAGIC:
            return metadata, vocab_tokens, warnings
        version, _tensor_count, kv_count = struct.unpack("<IQQ", _read_exact(fh, 20))
        if version not in (2, 3):
            return metadata, vocab_tokens, warnings
        for _ in range(min(kv_count, MAX_KV_ENTRIES)):
            key = _read_string(fh)
            (vtype,) = struct.unpack("<I", _read_exact(fh, 4))
            if vtype == GGUF_TYPE_STRING:
                label = key if "chat_template" in key.lower() else ""
                metadata[key] = _read_string(fh, warnings=warnings, label=label)
            elif vtype == GGUF_TYPE_ARRAY and key == "tokenizer.ggml.tokens":
                vocab_tokens = _read_string_array_bounded(fh, warnings=warnings)
            else:
                _skip_value(fh, vtype)
    return metadata, vocab_tokens, warnings


def parse_gguf_metadata(path: Path) -> tuple[dict[str, str], list[str]]:
    """Safely parse string KV pairs and tokenizer.ggml.tokens array from GGUF v2/v3 header."""
    metadata, vocab_tokens, _ = _parse_gguf_with_warnings(path)
    return metadata, vocab_tokens


def parse_gguf_string_metadata(path: Path) -> dict[str, str]:
    """Safely parse string KV pairs from a GGUF v2/v3 header without loading tensor weights."""
    metadata, _ = parse_gguf_metadata(path)
    return metadata


def scan_gguf_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        metadata, vocab_tokens, warnings = _parse_gguf_with_warnings(path)
    except _GGUFLimitExceeded as exc:
        findings.append(
            Finding(
                rule_id="SB-ROB-001",
                title="Oversized GGUF metadata array exceeds safe scan limit",
                severity=Severity.HIGH,
                category="robustness",
                file_path=str(path),
                message=str(exc),
                remediation="Inspect oversized GGUF metadata arrays separately; huge arrays can mask downstream chat_template payloads.",
                owasp="AST08:2026 Poor Scanning",
            )
        )
        return findings
    except (EOFError, ValueError, struct.error, OSError) as exc:
        findings.append(
            Finding(
                rule_id="SB-GGUF-000",
                title="Malformed or truncated GGUF header",
                severity=Severity.MEDIUM,
                category="model-artifact",
                file_path=str(path),
                message=f"Could not cleanly parse GGUF header metadata: {exc}",
                remediation="Verify the file checksum against an upstream trusted release before loading.",
                owasp="LLM03:2025 Supply Chain",
            )
        )
        return findings

    for msg in warnings:
        findings.append(
            Finding(
                rule_id="SB-ROB-001",
                title="Oversized GGUF metadata exceeds safe scan limit",
                severity=Severity.HIGH,
                category="robustness",
                file_path=str(path),
                message=msg,
                remediation="Inspect oversized GGUF metadata or vocabulary entries separately; padding can mask payloads.",
                owasp="AST08:2026 Poor Scanning",
            )
        )

    for key, val in metadata.items():
        if "chat_template" in key.lower():
            for pattern, desc in JINJA_SSTI_PATTERNS:
                match = pattern.search(val)
                if match:
                    findings.append(
                        Finding(
                            rule_id="SB-GGUF-001",
                            title="Jinja2 SSTI / RCE gadget in GGUF chat_template",
                            severity=Severity.CRITICAL,
                            category="model-artifact",
                            file_path=str(path),
                            message=f"Metadata key '{key}' contains {desc}.",
                            remediation="Do not load this GGUF in Jinja-evaluating runtimes; strip or replace tokenizer.chat_template with a verified template.",
                            owasp="LLM03:2025 Supply Chain",
                            evidence=match.group(0)[:120],
                        )
                    )
            for pattern, desc in TEMPLATE_INJECTION_PATTERNS:
                match = pattern.search(val)
                if match:
                    findings.append(
                        Finding(
                            rule_id="SB-GGUF-002",
                            title="Poisoned instruction or URL in GGUF chat_template",
                            severity=Severity.HIGH,
                            category="model-artifact",
                            file_path=str(path),
                            message=f"Metadata key '{key}' contains {desc}.",
                            remediation="Inspect tokenizer.chat_template and override it with a clean, pinned template before inference.",
                            owasp="LLM01:2025 Prompt Injection",
                            evidence=match.group(0)[:120],
                        )
                    )

    # G11: Inspect GGUF tokenizer.ggml.tokens vocab entries for hidden Unicode or injected payloads
    for idx, tok in enumerate(vocab_tokens):
        if HIDDEN_UNICODE_RE.search(tok):
            findings.append(
                Finding(
                    rule_id="SB-TOK-001",
                    title="Hidden Unicode / zero-width characters in GGUF tokenizer vocab",
                    severity=Severity.HIGH,
                    category="tokenizer-tampering",
                    file_path=str(path),
                    message=f"GGUF tokenizer.ggml.tokens[{idx}] contains invisible/control Unicode characters.",
                    remediation="Verify GGUF checksum and rebuild tokenizer metadata from a trusted upstream release.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=repr(tok)[:120],
                )
            )
            break
    for idx, tok in enumerate(vocab_tokens):
        injected = any(pat.search(tok) for pat, _ in TEMPLATE_INJECTION_PATTERNS)
        if injected or len(tok) > MAX_VOCAB_TOKEN_LEN:
            reason = "prompt-override/URL payload" if injected else f"abnormally long vocab token ({len(tok)} chars)"
            findings.append(
                Finding(
                    rule_id="SB-TOK-002",
                    title="Suspicious injected payload in GGUF tokenizer vocabulary",
                    severity=Severity.HIGH,
                    category="tokenizer-tampering",
                    file_path=str(path),
                    message=f"GGUF tokenizer.ggml.tokens[{idx}] contains {reason}.",
                    remediation="Reject tampered GGUF vocabulary and verify against upstream checksums.",
                    owasp="LLM01:2025 Prompt Injection",
                    evidence=tok[:120],
                )
            )
            break

    return findings
