# AGENTS.md — somatic-biopsy

Pre-execution static security scanner for local AI models (GGUF/Pickle), Ollama Modelfiles, MCP configs, and agent instruction files.

## Hard Constraints

- **Pure Python 3.10+ stdlib only:** Keep `dependencies = []` in `pyproject.toml`. Do not add third-party runtime packages.
- **Static analysis only:** Never execute untrusted model weights, pickle payloads, scripts, or external commands when scanning.
- **Safe test fixtures:** Keep fixtures under `examples/vulnerable/` minimal and non-destructive. Never commit real credentials or live malware.
- **Public repo hygiene:** Keep all code, docs, tests, and commit messages public-safe and free of internal project names.

## Project Layout

- `src/somatic_biopsy/` — Scanner engine, CLI (`biopsy` / `somatic-biopsy`), and format scanners (`scanners/`).
- `rules/` — Custom JSON detection rule examples.
- `examples/` — Safe benign and vulnerable scan fixtures.
- `tests/` — Standard library `unittest` suite.

## Coding Guidelines

- Use Python 3.10+ type hints and standard library modules (`pathlib`, `dataclasses`, `json`, `re`, `struct`, etc.).
- Keep scanner checks deterministic, fast, and cross-platform (Linux, macOS, Windows).
- When adding a detection rule, include a matching non-destructive fixture and map findings to the relevant OWASP LLM / Agentic risk when applicable.

## Testing & Verification

Run the full test suite from the repository root:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Verify the CLI scans clean fixtures with zero findings before opening a PR:

```bash
PYTHONPATH=src python3 -m somatic_biopsy.cli scan examples/clean/ --no-color
```
