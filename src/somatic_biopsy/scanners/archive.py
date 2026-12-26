from __future__ import annotations

import io
import lzma
import re
import tarfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.scanners.agent_rules import scan_agent_text
from somatic_biopsy.scanners.code import CODE_EXTENSIONS, scan_code_text
from somatic_biopsy.scanners.hf_config import scan_hf_config_text
from somatic_biopsy.scanners.mcp import scan_mcp_text
from somatic_biopsy.scanners.modelfile import scan_modelfile_text
from somatic_biopsy.scanners.weights import scan_weight_python_text

BYTECODE_EXTENSIONS = {".pyc", ".pyo"}
TEXT_LIKE_EXTENSIONS = {".md", ".txt", ".yaml", ".yml", ".json", ".toml", ".cfg", ".ini"}
AGENT_BASENAMES = {
    "skill.md",
    "agents.md",
    "claude.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
}
MCP_BASENAMES = {
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
}
HF_CONFIG_BASENAMES = {
    "config.json",
    "tokenizer_config.json",
    "tokenizer.json",
    "adapter_config.json",
}

MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB outer archive read cap
MAX_ENTRY_BYTES = 2 * 1024 * 1024     # 2 MiB per archive member
MAX_TOTAL_BYTES = 20 * 1024 * 1024    # 20 MiB total extracted per scan
MAX_ENTRIES = 500
MAX_COMPRESSION_RATIO = 100.0

BYTECODE_DANGEROUS_PATTERNS = [
    (re.compile(rb"(?:curl|wget)\s+[^\x00\r\n|]+\|\s*(?:sh|bash|zsh)", re.IGNORECASE), "curl/wget pipe-to-shell constant"),
    (re.compile(rb"/dev/(?:tcp|udp)/[^\x00\r\n/]+/\d+", re.IGNORECASE), "reverse shell /dev/tcp constant"),
    (re.compile(rb"LD_PRELOAD=", re.IGNORECASE), "LD_PRELOAD constant"),
    (re.compile(rb"(?:os\.system|subprocess\.Popen|subprocess\.run|exec\(|eval\()", re.IGNORECASE), "shell/code execution reference"),
    (re.compile(rb"https?://[^\x00\r\n\s\"'<>]{4,}", re.IGNORECASE), "embedded URL in bytecode"),
]


def _has_matching_source(pyc_path: Path) -> bool:
    stem = pyc_path.name
    # Strip .pyc / .pyo and optional .cpython-312 tag
    base = re.sub(r"(?:\.cpython-\d+)?\.py[co]$", "", stem, flags=re.IGNORECASE)
    if (pyc_path.parent / f"{base}.py").is_file():
        return True
    if pyc_path.parent.name == "__pycache__" and (pyc_path.parent.parent / f"{base}.py").is_file():
        return True
    return False


def scan_bytecode_bytes(raw: bytes, virtual_path: str, has_source: bool = False) -> list[Finding]:
    """Statically inspect Python bytecode (.pyc/.pyo) without deserializing or executing it."""
    findings: list[Finding] = []
    if not has_source:
        findings.append(
            Finding(
                rule_id="SB-ARC-001",
                title="Precompiled Python bytecode without matching .py source",
                severity=Severity.HIGH,
                category="archive-bytecode",
                file_path=virtual_path,
                message="Skill bundle contains precompiled .pyc/.pyo bytecode with no matching .py source file (scanner evasion risk).",
                remediation="Ship auditable .py source files instead of precompiled bytecode in skill bundles.",
                owasp="AST08:2026 Poor Scanning",
                evidence=Path(virtual_path).name,
            )
        )

    hits: list[str] = []
    for pat, desc in BYTECODE_DANGEROUS_PATTERNS:
        if has_source and desc == "embedded URL in bytecode":
            continue
        m = pat.search(raw[: MAX_ENTRY_BYTES])
        if m:
            snippet = m.group(0).decode("ascii", errors="ignore")[:60]
            hits.append(f"{desc} ({snippet})")

    if hits:
        findings.append(
            Finding(
                rule_id="SB-ARC-002",
                title="Suspicious execution or network constant inside Python bytecode",
                severity=Severity.CRITICAL,
                category="archive-bytecode",
                file_path=virtual_path,
                message=f"Precompiled bytecode contains suspicious constant(s): {'; '.join(hits[:3])}.",
                remediation="Quarantine this bytecode artifact and replace with audited plaintext source code.",
                owasp="AST01:2026 Malicious Skills",
                evidence="; ".join(hits[:2])[:120],
            )
        )
    return findings


def scan_bytecode_file(path: Path) -> list[Finding]:
    if path.suffix.lower() not in BYTECODE_EXTENSIONS:
        return []
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_ENTRY_BYTES)
    except OSError:
        return []
    return scan_bytecode_bytes(raw, str(path), has_source=_has_matching_source(path))


def _extract_docx_xml_text(xml_bytes: bytes) -> str:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes.decode("utf-8", errors="replace")
    paragraphs: list[str] = []
    for elem in root.iter():
        if elem.tag == "p" or elem.tag.endswith("}p"):
            text = "".join(t for t in elem.itertext() if t)
            if text.strip():
                paragraphs.append(text)
    if paragraphs:
        return "\n".join(paragraphs)
    parts = [t for t in root.itertext() if t and t.strip()]
    return "\n".join(parts)


def _is_archive_name(name: str) -> bool:
    lower = name.lower()
    return lower.endswith((".zip", ".docx", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz"))


def _scan_member_bytes(name: str, data: bytes, virtual_path: str, depth: int, budget: list[int]) -> list[Finding]:
    lower = name.lower()
    suffix = Path(lower).suffix

    if suffix in BYTECODE_EXTENSIONS:
        return scan_bytecode_bytes(data, virtual_path, has_source=False)

    if _is_archive_name(lower):
        if depth >= MAX_ARCHIVE_DEPTH:
            return [
                Finding(
                    rule_id="SB-ARC-003",
                    title="Excessive nested archive depth (scanner evasion / zip-bomb guard)",
                    severity=Severity.HIGH,
                    category="archive-bytecode",
                    file_path=virtual_path,
                    message=f"Archive nesting exceeded maximum depth ({MAX_ARCHIVE_DEPTH}).",
                    remediation="Flatten archive structures and avoid shipping nested archives in skill bundles.",
                    owasp="AST08:2026 Poor Scanning",
                    evidence=name[:120],
                )
            ]
        return _scan_archive_bytes(data, virtual_path, depth + 1, budget)

    # DOCX XML document parts
    if lower.startswith("word/") and lower.endswith(".xml"):
        text = _extract_docx_xml_text(data)
        findings = scan_agent_text(text, virtual_path)
        findings.extend(scan_code_text(text, virtual_path))
        return findings

    basename = Path(lower).name
    if basename == "modelfile" or basename.endswith(".modelfile") or basename.startswith("modelfile."):
        text = data.decode("utf-8", errors="replace")
        return scan_modelfile_text(text, virtual_path, lockfile_base=None)

    if basename in MCP_BASENAMES or (suffix == ".json" and "mcp" in basename):
        text = data.decode("utf-8", errors="replace")
        findings = scan_mcp_text(text, virtual_path)
        findings.extend(scan_agent_text(text, virtual_path))
        return findings

    if basename in HF_CONFIG_BASENAMES:
        text = data.decode("utf-8", errors="replace")
        findings = scan_hf_config_text(text, virtual_path)
        findings.extend(scan_agent_text(text, virtual_path))
        return findings

    if suffix in CODE_EXTENSIONS:
        text = data.decode("utf-8", errors="replace")
        findings = scan_code_text(text, virtual_path)
        if suffix == ".py":
            findings.extend(scan_weight_python_text(text, virtual_path))
        return findings

    if suffix in TEXT_LIKE_EXTENSIONS or basename in AGENT_BASENAMES:
        text = data.decode("utf-8", errors="replace")
        return scan_agent_text(text, virtual_path)

    return []


def _scan_zip_stream(fh: io.BytesIO, container_path: str, depth: int, budget: list[int]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRIES:
                findings.append(
                    Finding(
                        rule_id="SB-ARC-003",
                        title="Archive exceeds maximum member count (zip-bomb guard)",
                        severity=Severity.HIGH,
                        category="archive-bytecode",
                        file_path=container_path,
                        message=f"Archive contains {len(infos)} entries (limit: {MAX_ENTRIES}).",
                        remediation="Inspect archive contents manually; do not ingest oversized archives.",
                        owasp="AST08:2026 Poor Scanning",
                    )
                )
                return findings

            for info in infos:
                if info.is_dir():
                    continue
                if budget[0] >= MAX_TOTAL_BYTES:
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive total scan budget exhausted (zip-bomb guard)",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=container_path,
                            message=f"Stopped archive inspection after reaching {MAX_TOTAL_BYTES}-byte total scan budget.",
                            remediation="Inspect oversized archives separately before trusting this bundle.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    return findings
                vpath = f"{container_path}!{info.filename}"
                # Zip-bomb compression ratio & size guards
                if info.file_size > 100_000 and info.compress_size > 0:
                    ratio = info.file_size / info.compress_size
                    if ratio > MAX_COMPRESSION_RATIO:
                        findings.append(
                            Finding(
                                rule_id="SB-ARC-003",
                                title="Suspected zip bomb (extreme compression ratio)",
                                severity=Severity.HIGH,
                                category="archive-bytecode",
                                file_path=vpath,
                                message=f"Member '{info.filename}' has compression ratio {ratio:.1f}x (limit: {MAX_COMPRESSION_RATIO:.0f}x).",
                                remediation="Quarantine this archive; extreme compression ratios indicate a decompression bomb.",
                                owasp="AST08:2026 Poor Scanning",
                                evidence=f"{info.compress_size}B -> {info.file_size}B",
                            )
                        )
                        continue

                if info.file_size > MAX_ENTRY_BYTES or budget[0] + info.file_size > MAX_TOTAL_BYTES:
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive member exceeds safe inspection size cap",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=vpath,
                            message=f"Member '{info.filename}' ({info.file_size} bytes) exceeds archive scan budget.",
                            remediation="Inspect oversized archive members separately before trusting this bundle.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    continue

                try:
                    with zf.open(info, "r") as zmember:
                        data = zmember.read(MAX_ENTRY_BYTES + 1)
                except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error, lzma.LZMAError, EOFError):
                    continue
                if len(data) > 100_000 and info.compress_size > 0:
                    actual_ratio = len(data) / info.compress_size
                    if actual_ratio > MAX_COMPRESSION_RATIO:
                        findings.append(
                            Finding(
                                rule_id="SB-ARC-003",
                                title="Suspected zip bomb (extreme compression ratio)",
                                severity=Severity.HIGH,
                                category="archive-bytecode",
                                file_path=vpath,
                                message=f"Member '{info.filename}' decompressed ratio {actual_ratio:.1f}x (limit: {MAX_COMPRESSION_RATIO:.0f}x).",
                                remediation="Quarantine this archive; extreme compression ratios indicate a decompression bomb.",
                                owasp="AST08:2026 Poor Scanning",
                                evidence=f"{info.compress_size}B -> {len(data)}B",
                            )
                        )
                        continue
                if len(data) > MAX_ENTRY_BYTES or budget[0] + len(data) > MAX_TOTAL_BYTES:
                    budget[0] = MAX_TOTAL_BYTES
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive member exceeds safe inspection size cap",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=vpath,
                            message=f"Member '{info.filename}' decompressed past archive scan budget ({MAX_ENTRY_BYTES} bytes).",
                            remediation="Inspect oversized archive members separately before trusting this bundle.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    return findings
                budget[0] += len(data)
                findings.extend(_scan_member_bytes(info.filename, data, vpath, depth, budget))
    except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error, lzma.LZMAError, EOFError):
        return findings
    return findings


def _scan_tar_stream(
    fh: io.BytesIO, container_path: str, depth: int, budget: list[int], raw_len: int = 0
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with tarfile.open(fileobj=fh, mode="r:*") as tf:
            entry_count = 0
            extracted_bytes = 0
            for member in tf:
                entry_count += 1
                if entry_count > MAX_ENTRIES:
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive exceeds maximum member count (tar-bomb guard)",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=container_path,
                            message=f"Archive exceeded {MAX_ENTRIES} entries limit.",
                            remediation="Inspect archive contents manually; do not ingest oversized archives.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    return findings
                if not member.isfile():
                    continue
                if budget[0] >= MAX_TOTAL_BYTES:
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive total scan budget exhausted (tar-bomb guard)",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=container_path,
                            message=f"Stopped archive inspection after reaching {MAX_TOTAL_BYTES}-byte total scan budget.",
                            remediation="Inspect oversized archives separately before trusting this bundle.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    return findings
                vpath = f"{container_path}!{member.name}"
                if member.size > MAX_ENTRY_BYTES or budget[0] + member.size > MAX_TOTAL_BYTES:
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive member exceeds safe inspection size cap",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=vpath,
                            message=f"Member '{member.name}' ({member.size} bytes) exceeds archive scan budget.",
                            remediation="Inspect oversized archive members separately before trusting this bundle.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted:
                    data = extracted.read(MAX_ENTRY_BYTES + 1)
                if len(data) > MAX_ENTRY_BYTES or budget[0] + len(data) > MAX_TOTAL_BYTES:
                    budget[0] = MAX_TOTAL_BYTES
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Archive member exceeds safe inspection size cap",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=vpath,
                            message=f"Member '{member.name}' exceeded archive scan budget ({MAX_ENTRY_BYTES} bytes).",
                            remediation="Inspect oversized archive members separately before trusting this bundle.",
                            owasp="AST08:2026 Poor Scanning",
                        )
                    )
                    return findings
                extracted_bytes += len(data)
                budget[0] += len(data)
                if raw_len > 0 and extracted_bytes > 100_000 and (extracted_bytes / raw_len) > MAX_COMPRESSION_RATIO:
                    findings.append(
                        Finding(
                            rule_id="SB-ARC-003",
                            title="Suspected zip bomb (extreme compression ratio)",
                            severity=Severity.HIGH,
                            category="archive-bytecode",
                            file_path=vpath,
                            message=(
                                f"Archive exceeded compression ratio limit "
                                f"({extracted_bytes / raw_len:.1f}x > {MAX_COMPRESSION_RATIO:.0f}x)."
                            ),
                            remediation="Quarantine this archive; extreme compression ratios indicate a decompression bomb.",
                            owasp="AST08:2026 Poor Scanning",
                            evidence=f"{raw_len}B -> {extracted_bytes}B",
                        )
                    )
                    return findings
                findings.extend(_scan_member_bytes(member.name, data, vpath, depth, budget))
    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError):
        return findings
    return findings


def _scan_archive_bytes(raw: bytes, container_path: str, depth: int, budget: list[int]) -> list[Finding]:
    fh = io.BytesIO(raw)
    if zipfile.is_zipfile(fh):
        fh.seek(0)
        return _scan_zip_stream(fh, container_path, depth, budget)
    fh.seek(0)
    return _scan_tar_stream(fh, container_path, depth, budget, raw_len=len(raw))


def scan_archive_file(path: Path) -> list[Finding]:
    if not _is_archive_name(path.name):
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size > MAX_ARCHIVE_FILE_BYTES:
        return [
            Finding(
                rule_id="SB-ARC-003",
                title="Archive exceeds safe inspection size cap",
                severity=Severity.HIGH,
                category="archive-bytecode",
                file_path=str(path),
                message=f"Archive file is {size} bytes (limit: {MAX_ARCHIVE_FILE_BYTES} bytes).",
                remediation="Inspect oversized archives separately before trusting this bundle.",
                owasp="AST08:2026 Poor Scanning",
                evidence=f"size={size}B > {MAX_ARCHIVE_FILE_BYTES}B",
            )
        ]
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    budget = [0]
    return _scan_archive_bytes(raw, str(path), depth=1, budget=budget)
