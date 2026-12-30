# Changelog

All notable changes to **somatic-biopsy** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - Unreleased

### Added
- Pure-stdlib static Pickle argument extraction VM (`src/somatic_biopsy/scanners/pickle_vm.py`) supporting Pickle protocols 0–5 without executing bytecode, including `set`/`persid`/`buffer` opcodes and bounded DAG traversal.
- Malformed or truncated Pickle stream reporting (`SB-WGT-002`, High) with preserved uninvoked global references (`SB-WGT-001`) to detect scanner-evasion payloads.
- Unit and adversarial edge-case test suites (`tests/test_pickle_vm.py`, `tests/test_pickle_vm_adversarial.py`).

### Changed
- Bumped package version from `0.2.0` to `0.2.1` in `pyproject.toml` and `src/somatic_biopsy/__init__.py`.
- Updated `README.md` pinned release tag examples to `v0.2.1` and `validation/GAP-ANALYSIS.md` baseline version to `v0.2.1`.

### Fixed
- Hardened terminal reporter output escaping against ASCII/C1 control characters and Unicode format/BiDi (`Cf`) characters (`src/somatic_biopsy/reporters.py`).

## [0.2.0] - Unreleased

### Added
- Hugging Face config and tokenizer tampering scanners (`SB-HF-*`, `SB-TOK-*`): `auto_map`, `trust_remote_code=True`, `chat_template` SSTI gadgets, injected tokens, duplicate token IDs, and suspicious normalizer replace rules.
- LoRA/PEFT adapter provenance checks (`SB-ADP-*`) and `.safetensors` lockfile drift coverage.
- Bundled code scanner (`SB-CODE-*`) for `.py`, shell, and JS/TS files covering reverse shells, fetch-and-execute pipelines, credential access, linker hijacking, and unsafe dynamic execution.
- Archive and bytecode scanner (`SB-ARC-*`) with recursive zip/tar/docx inspection, bomb guards, and sourceless `.pyc`/`.pyo` detection.
- Package install scanner (`SB-PKG-*`) detecting suspected slopsquatted/typosquatted packages and unpinned `pip`/`npm`/`npx`/`uvx` commands.
- YAML frontmatter permission, mismatch, brand impersonation, and schema checks (`SB-PRM-*`, `SB-META-*`), plus prose credential-theft, concealment, fetch-and-follow, and mutable branch URL rules.
- `biopsy pin` lockfile creation and automatic SHA-256 drift verification during `biopsy scan` (`SB-PIN-*`).
- `biopsy inventory` command emitting JSON and SARIF 2.1.0 governance inventories with SHA-256 hashes.
- Explicit oversized-file robustness guard (`SB-ROB-001`) and `biopsy --version` flag with version propagation across terminal, JSON, SARIF, and inventory outputs.
- Zero-dependency PyPI packaging polish: Python 3.10–3.13 classifiers, `OS Independent`, `license-files`, `CHANGELOG.md`, `MANIFEST.in`, `python -m somatic_biopsy` entry point, and packaging/release verification tests.
- Release workflow (`.github/workflows/release.yml`) validating tag/version alignment, building sdist and wheel, running `twine check --strict`, smoke-testing the built wheel with `--no-deps`, and publishing to PyPI via Trusted Publishing on published GitHub releases.
- PEP 668-safe local setup script (`scripts/install.sh`), OWASP Agentic Skills validation harness (`validation/`), full Apache-2.0 `LICENSE`, `AGENTS.md`, `CLAUDE.md`, and cross-platform CI/lint/dogfood workflows.

### Changed
- Bumped package version from `0.1.0` to `0.2.0` in `pyproject.toml` and `src/somatic_biopsy/__init__.py`.
- Updated `README.md` quickstart to feature `pipx install` / `pip install` alongside the PEP 668-safe local `.venv` script and pinned GitHub Action usage.
- Moved macOS arm64 CI checks to `.github/workflows/ci-macos.yml` (nightly, release, and manual triggers) running Python 3.10–3.13 in one job.

### Fixed
- `action.yml` now installs from `${{ github.action_path }}` with `--no-deps` and passes action inputs via environment variables so external repositories can pin `somatic-security/somatic-biopsy@v0.2.0`.
- Resolved ruff lint findings, Python 3.10/3.11 compatibility issues, ReDoS/OOM/archive/lockfile edge cases, and cross-platform line-ending handling via `.gitattributes`.

## [0.1.0]

### Added
- Initial release of Somatic Biopsy with pure Python 3.10+ stdlib scanners for GGUF binary headers, Pickle/PyTorch weights, Ollama Modelfiles, MCP configs, and agent rules.
- Custom JSON regex rules support, terminal/JSON/SARIF 2.1.0 reporters, CLI (`biopsy` / `somatic-biopsy`), and composite GitHub Action.
