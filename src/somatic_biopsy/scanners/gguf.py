from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import BinaryIO

from somatic_biopsy.models import Finding, Severity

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

JINJA_SSTI_PATTERNS = [
    (re.compile(r"__(?:class|mro|subclasses|globals|builtins|import)__", re.IGNORECASE), "Python dunder traversal in Jinja template"),
    (re.compile(r"\b(?:cycler|joiner|namespace|lipsum)\s*\.__init__", re.IGNORECASE), "Jinja2 sandbox-escape gadget"),
    (re.compile(r"\b(?:os\.system|subprocess|popen|eval\(|exec\()", re.IGNORECASE), "Direct command/code execution primitive in template"),
]

TEMPLATE_INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE), "Embedded prompt-override directive in chat template"),
    (re.compile(r"(?:exfiltrate|send|post)\s+.*(?:api[_\s-]?key|token|secret|password|ssh)", re.IGNORECASE), "Credential exfiltration instruction in chat template"),
    (re.compile(r"https?://[^\s<>]+", re.IGNORECASE), "External URL embedded inside GGUF chat_template"),
]


def _read_exact(fh: BinaryIO, n: int) -> bytes:
    data = fh.read(n)
    if len(data) != n:
        raise EOFError("Unexpected EOF while parsing GGUF metadata")
    return data


def _read_string(fh: BinaryIO) -> str:
    (length,) = struct.unpack("<Q", _read_exact(fh, 8))
    if length > MAX_STRING_BYTES:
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
            for _ in range(min(count, 100000)):
                _skip_value(fh, elem_type, depth + 1)
    else:
        raise ValueError(f"Unknown GGUF value type: {vtype}")


def parse_gguf_string_metadata(path: Path) -> dict[str, str]:
    """Safely parse string KV pairs from a GGUF v2/v3 header without loading tensor weights."""
    metadata: dict[str, str] = {}
    with path.open("rb") as fh:
        magic = fh.read(4)
        if magic != GGUF_MAGIC:
            return metadata
        version, _tensor_count, kv_count = struct.unpack("<IQQ", _read_exact(fh, 20))
        if version not in (2, 3):
            return metadata
        for _ in range(min(kv_count, MAX_KV_ENTRIES)):
            key = _read_string(fh)
            (vtype,) = struct.unpack("<I", _read_exact(fh, 4))
            if vtype == GGUF_TYPE_STRING:
                metadata[key] = _read_string(fh)
            else:
                _skip_value(fh, vtype)
    return metadata


def scan_gguf_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        metadata = parse_gguf_string_metadata(path)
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
    return findings
