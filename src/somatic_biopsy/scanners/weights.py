from __future__ import annotations

import re
import zipfile
import zlib
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.pickle_vm import analyze_pickle_stream, sanitize_text

PICKLE_EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"}
MAX_RAW_PICKLE_BYTES = 16 * 1024 * 1024
MAX_ZIP_PICKLE_BYTES = 16 * 1024 * 1024

TORCH_LOAD_RE = re.compile(r"torch\.load\s*\(([^)]*)\)", re.DOTALL)
TRUST_REMOTE_CODE_RE = re.compile(r"\btrust_remote_code\s*=\s*True\b")
PEFT_ADAPTER_LOAD_RE = re.compile(r"(?:PeftModel\.from_pretrained|\.load_adapter)\s*\(([^)]*)\)", re.DOTALL)
PINNED_SHA_REV_RE = re.compile(r"revision\s*=\s*['\"][0-9a-f]{40}['\"]", re.IGNORECASE)


def _is_pickle_stream(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 5


def scan_weight_python_text(text: str, file_path: str) -> list[Finding]:
    """Scan Python source text for unsafe torch.load(), trust_remote_code, and unpinned PEFT adapter loads."""
    findings: list[Finding] = []
    for match in TORCH_LOAD_RE.finditer(text):
        args = match.group(1)
        if "weights_only=True" not in args.replace(" ", ""):
            line_no = text[: match.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id="SB-WGT-003",
                    title="Unsafe torch.load() without weights_only=True",
                    severity=Severity.HIGH,
                    category="model-artifact",
                    file_path=file_path,
                    line=line_no,
                    message="torch.load() executes arbitrary Python pickle opcodes unless weights_only=True is set.",
                    remediation="Pass weights_only=True to torch.load() or migrate model checkpoints to .safetensors.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=match.group(0).splitlines()[0][:120],
                )
            )
    for match in TRUST_REMOTE_CODE_RE.finditer(text):
        line_no = text[: match.start()].count("\n") + 1
        line_text = text.splitlines()[line_no - 1].strip()
        findings.append(
            Finding(
                rule_id="SB-HF-004",
                title="Remote Python execution enabled via trust_remote_code=True",
                severity=Severity.HIGH,
                category="hf-config",
                file_path=file_path,
                line=line_no,
                message="trust_remote_code=True downloads and executes arbitrary Python modules from model repositories.",
                remediation="Remove trust_remote_code=True or pin an audited immutable commit SHA via revision='<sha>'.",
                owasp="LLM03:2025 Supply Chain",
                evidence=line_text[:120],
            )
        )
    for match in PEFT_ADAPTER_LOAD_RE.finditer(text):
        args = match.group(1)
        if not PINNED_SHA_REV_RE.search(args):
            line_no = text[: match.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id="SB-ADP-002",
                    title="Unpinned LoRA/PEFT adapter load without immutable commit revision",
                    severity=Severity.MEDIUM,
                    category="adapter-provenance",
                    file_path=file_path,
                    line=line_no,
                    message="Adapter is loaded without pinning revision='<40-char-sha>' (vulnerable to silent adapter swap).",
                    remediation="Pin an immutable 40-character commit SHA via revision='<sha>' and verify adapter hashes with `biopsy pin`.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=match.group(0).splitlines()[0][:120],
                )
            )
    return findings


def scan_weight_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    suffix = path.suffix.lower()

    if suffix == ".py":
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings
        return scan_weight_python_text(text, str(path))

    if suffix not in PICKLE_EXTENSIONS:
        return findings

    try:
        # Bounded read for static opcode inspection without deserializing
        with path.open("rb") as fh:
            raw = fh.read(MAX_RAW_PICKLE_BYTES)
    except OSError:
        return findings

    blobs_to_check: list[tuple[str, bytes, bool]] = []
    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    name = info.filename
                    lower_name = name.lower()
                    if lower_name.endswith(".pkl") or "pickle" in lower_name:
                        with zf.open(info, "r") as zm:
                            blobs_to_check.append((name, zm.read(MAX_ZIP_PICKLE_BYTES), True))
        except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error):
            pass
    elif _is_pickle_stream(raw) or suffix in {".pkl", ".pickle"}:
        blobs_to_check.append((path.name, raw, False))

    for member_name, blob, is_zip_member in blobs_to_check:
        safe_member = sanitize_text(member_name)
        location = f"{sanitize_text(str(path))}!{safe_member}" if is_zip_member else sanitize_text(str(path))
        detail_prefix = f"{safe_member}: " if is_zip_member else ""
        result = analyze_pickle_stream(blob)
        has_dangerous = bool(result.invocations or result.uninvoked_globals)

        for inv in result.invocations:
            safe_fqname = sanitize_text(inv.fqname)
            findings.append(
                Finding(
                    rule_id="SB-WGT-001",
                    title="Arbitrary code execution primitive inside Pickle weight file",
                    severity=Severity.CRITICAL,
                    category="model-artifact",
                    file_path=location,
                    message=f"{detail_prefix}Pickle payload ({safe_member}) invokes dangerous callable: {safe_fqname}.",
                    remediation="Quarantine this artifact immediately. Never load untrusted pickle checkpoints; convert trusted models to .safetensors.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=inv.evidence,
                )
            )

        for ref in result.uninvoked_globals:
            safe_fqname = sanitize_text(ref.fqname)
            evidence = (
                f"{safe_fqname} (referenced; stream truncated before invocation)"
                if result.truncated
                else safe_fqname
            )
            findings.append(
                Finding(
                    rule_id="SB-WGT-001",
                    title="Arbitrary code execution primitive inside Pickle weight file",
                    severity=Severity.CRITICAL,
                    category="model-artifact",
                    file_path=location,
                    message=f"{detail_prefix}Pickle payload ({safe_member}) references dangerous callable: {safe_fqname}.",
                    remediation="Quarantine this artifact immediately. Never load untrusted pickle checkpoints; convert trusted models to .safetensors.",
                    owasp="LLM03:2025 Supply Chain",
                    evidence=evidence,
                )
            )

        if not has_dangerous:
            if result.truncated:
                safe_error = sanitize_text(result.parse_error or "unexpected EOF")
                findings.append(
                    Finding(
                        rule_id="SB-WGT-002",
                        title="Malformed or truncated Pickle stream — potential scanner evasion",
                        severity=Severity.HIGH,
                        category="model-artifact",
                        file_path=location,
                        message=(
                            f"{detail_prefix}Pickle stream ({safe_member}) is malformed or truncated "
                            f"({safe_error})."
                        ),
                        remediation="Quarantine this artifact and inspect manually. Truncated Pickle streams can hide payloads from static scanners.",
                        owasp="LLM03:2025 Supply Chain",
                        evidence=safe_error,
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="SB-WGT-002",
                        title="Unverified Pickle-based model serialization format",
                        severity=Severity.MEDIUM,
                        category="model-artifact",
                        file_path=location,
                        message=f"{detail_prefix}Model artifact uses Python Pickle ({safe_member}), which permits arbitrary code execution on load.",
                        remediation="Prefer .safetensors or signed .gguf formats for model distribution.",
                        owasp="LLM03:2025 Supply Chain",
                    )
                )
    return findings
