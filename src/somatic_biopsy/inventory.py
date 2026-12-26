from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from somatic_biopsy import __version__
from somatic_biopsy.engine import (
    AGENT_FILENAMES,
    HF_CONFIG_FILENAMES,
    IGNORE_DIRS,
    MCP_FILENAMES,
    WEIGHT_EXTENSIONS,
)
from somatic_biopsy.pin import LOCKFILE_NAME, sha256_file
from somatic_biopsy.scanners.archive import BYTECODE_EXTENSIONS, _is_archive_name
from somatic_biopsy.scanners.code import CODE_EXTENSIONS
from somatic_biopsy.scanners.frontmatter import parse_frontmatter


def _classify_artifact(path: Path) -> str | None:
    name_lower = path.name.lower()
    suffix = path.suffix.lower()

    if name_lower in AGENT_FILENAMES:
        return "skill"
    if name_lower in MCP_FILENAMES or (suffix == ".json" and "mcp" in name_lower):
        return "mcp_config"
    if name_lower == "modelfile" or name_lower.endswith(".modelfile") or name_lower.startswith("modelfile."):
        return "modelfile"
    if name_lower in HF_CONFIG_FILENAMES:
        return "hf_config"
    if suffix in WEIGHT_EXTENSIONS or suffix in {".gguf", ".safetensors"}:
        return "model_weights"
    if suffix in BYTECODE_EXTENSIONS or _is_archive_name(name_lower):
        return "archive_or_bytecode"
    if suffix in CODE_EXTENSIONS:
        return "bundled_code"
    return None


def _extract_metadata(path: Path, artifact_type: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if artifact_type == "skill":
        try:
            with path.open("rb") as fh:
                head = fh.read(1024 * 1024).decode("utf-8", errors="replace")
            fields, _ = parse_frontmatter(head)
            for key in ("name", "description", "author", "allowed-tools", "tools", "permissions"):
                if key in fields:
                    meta[key] = fields[key]
        except OSError:
            pass
    elif artifact_type == "mcp_config":
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                servers = data.get("mcpServers") or data.get("servers")
                if isinstance(servers, dict):
                    meta["servers"] = sorted(servers.keys())
        except (OSError, json.JSONDecodeError):
            pass
    return meta


def build_inventory(target: Path) -> dict[str, Any]:
    """Discover AI artifacts (skills, MCP configs, Modelfiles, HF configs, weights, code) with SHA-256 hashes."""
    artifacts: list[dict[str, Any]] = []

    if target.is_file():
        candidates = [target]
        base = target.parent
    else:
        base = target
        root_resolved = target.resolve()
        candidates = []
        for p in sorted(target.rglob("*"), key=lambda path: path.relative_to(target).as_posix()):
            if p.is_symlink() or p.name == LOCKFILE_NAME:
                continue
            if any(part in IGNORE_DIRS for part in p.relative_to(target).parts):
                continue
            try:
                p.resolve().relative_to(root_resolved)
            except ValueError:
                continue
            if p.is_file():
                candidates.append(p)

    for p in candidates:
        atype = _classify_artifact(p)
        if not atype:
            continue
        rel = p.relative_to(base).as_posix()
        try:
            file_hash = sha256_file(p)
            file_size = p.stat().st_size
        except OSError:
            continue
        entry: dict[str, Any] = {
            "type": atype,
            "path": rel,
            "sha256": file_hash,
            "size": file_size,
        }
        meta = _extract_metadata(p, atype)
        if meta:
            entry["metadata"] = meta
        artifacts.append(entry)

    counts = Counter(a["type"] for a in artifacts)
    return {
        "tool": "somatic-biopsy",
        "version": __version__,
        "target": str(target),
        "summary": {
            "total": len(artifacts),
            "by_type": dict(sorted(counts.items())),
        },
        "artifacts": artifacts,
    }


def format_inventory_json(inventory: dict[str, Any]) -> str:
    return json.dumps(inventory, indent=2)


def format_inventory_sarif(inventory: dict[str, Any]) -> str:
    sarif_artifacts = [
        {
            "location": {"uri": a["path"]},
            "length": a["size"],
            "hashes": {"sha-256": a["sha256"]},
            "properties": {"type": a["type"], **({"metadata": a["metadata"]} if "metadata" in a else {})},
        }
        for a in inventory.get("artifacts", [])
    ]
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
                        "rules": [],
                    }
                },
                "artifacts": sarif_artifacts,
                "results": [],
            }
        ],
    }
    return json.dumps(sarif, indent=2)
