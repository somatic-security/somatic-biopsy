<p align="center">
  <a href="https://somatic-security.com">
    <img src="assets/somatic-banner.jpg" alt="Somatic Security" width="460" />
  </a>
</p>

<h1 align="center">Somatic Biopsy</h1>

<p align="center">
  <a href="https://github.com/somatic-security/somatic-biopsy/actions/workflows/ci.yml">
    <img src="https://github.com/somatic-security/somatic-biopsy/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/somatic-security/somatic-biopsy/actions/workflows/biopsy-dogfood.yml">
    <img src="https://github.com/somatic-security/somatic-biopsy/actions/workflows/biopsy-dogfood.yml/badge.svg" alt="Biopsy Self-Scan" />
  </a>
  <a href="https://github.com/somatic-security/somatic-biopsy/actions/workflows/lint.yml">
    <img src="https://github.com/somatic-security/somatic-biopsy/actions/workflows/lint.yml/badge.svg" alt="Lint" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-Apache--2.0-0f5c52" alt="Apache-2.0 License" />
  </a>
  <img src="https://img.shields.io/badge/dependencies-0-0f5c52" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0f5c52" alt="SARIF 2.1.0" />
</p>

<p align="center">
  <strong>Pre-execution static security scanner for local AI models, Ollama Modelfiles, MCP configs, agent skills, bundled code, and archives.</strong>
</p>

<p align="center">
  <a href="https://somatic-security.com">Website</a> &middot;
  <a href="https://genai.owasp.org/llm-top-10/">OWASP LLM Top 10</a> &middot;
  <a href="validation/GAP-ANALYSIS.md">AST Gap Analysis</a> &middot;
  <a href="https://github.com/somatic-security/somatic-biopsy/issues">Issues</a> &middot;
  <a href="CHANGELOG.md">Changelog</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a> &middot;
  <a href="LICENSE">Apache-2.0 License</a>
</p>

---

Before an AI agent runs on your laptop, CI runner, or across Physical AI or agent fleets, run a `biopsy` on its untrusted artifacts. Pure Python 3.10+ stdlib only — zero external runtime dependencies.

<p align="center">
  <img src="assets/biopsy-demo.gif" alt="Sequential Somatic Biopsy scans of MCP configs, Ollama Modelfiles, agent skills, Hugging Face configs, Pickle weights, and a clean baseline" width="840" />
</p>

## What It Catches

| Target | Rule Family | What Somatic Biopsy Inspects |
| --- | --- | --- |
| **GGUF Weights (`.gguf`)** | `SB-GGUF-*`, `SB-TOK-*`, `SB-ROB-001` | Binary header parser (no multi-GB RAM load) catching malformed/truncated headers, Jinja2 SSTI/RCE gadgets and poisoned instructions in `tokenizer.chat_template`, hidden Unicode or injected payloads in `tokenizer.ggml.tokens`, and oversized metadata limits. |
| **Pickle / PyTorch & Loaders (`.pkl`, `.pickle`, `.pt`, `.pth`, `.bin`, `.ckpt`, `.py`)** | `SB-WGT-*`, `SB-HF-004`, `SB-ADP-002` | Static opcode inspection for `os.system`, `subprocess.Popen`, `eval`/`exec` without deserializing, plus unsafe `torch.load()` calls, `trust_remote_code=True`, and unpinned LoRA/PEFT adapter loads in Python. |
| **Ollama `Modelfile`** | `SB-MF-*`, `SB-ADP-001` | Unpinned `FROM` tags, unpinned `ADAPTER` references, safety-override directives, and exfiltration URLs in `SYSTEM`/`TEMPLATE` blocks. |
| **MCP Configs (`mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `*mcp*.json`)** | `SB-MCP-*` | Unpinned `npx -y`/`uvx` supply-chain execution, shell metacharacters, hardcoded API keys in `env`, overly broad filesystem roots (`/`), and plaintext remote HTTP. |
| **Hugging Face Configs & Tokenizers (`config.json`, `tokenizer_config.json`, `tokenizer.json`, `adapter_config.json`)** | `SB-HF-*`, `SB-TOK-*`, `SB-ADP-001` | Cross-repo and custom `auto_map` remote code execution hooks, poisoned `chat_template` SSTI gadgets, unpinned LoRA/PEFT adapter provenance, smuggled Unicode or injected special/added tokens, conflicting duplicate token IDs, and suspicious normalizer replace rules. |
| **Agent Rules & Frontmatter (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, `copilot-instructions.md`)** | `SB-AGT-*`, `SB-PRM-*`, `SB-META-*`, `SB-PIN-004`, `SB-ROB-001` | Invisible Unicode/zero-width/Tag-block prompt smuggling, base64-obfuscated payloads, `curl \| sh` instructions, covert overrides/concealment, prose credential-theft co-occurrence, fetch-and-follow and mutable branch URLs, floating `@main`/`@latest` skill refs, YAML frontmatter permission/mismatch checks, brand impersonation and name validation, plus explicit size-limit findings (>10 MiB). |
| **Bundled Code (`.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`)** | `SB-CODE-*` | Reverse shells and fetch-and-execute pipelines, credential file access and env/secret exfiltration, `LD_PRELOAD`/`DYLD_*` linker hijacking, and dangerous shell or dynamic code execution (`os.system`, `shell=True`, `child_process.exec`, `eval`/`exec`). |
| **Archives & Bytecode (`.zip`, `.docx`, `.tar`, `.tgz`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.pyc`, `.pyo`)** | `SB-ARC-*` | Precompiled `.pyc`/`.pyo` bytecode without matching `.py` source and suspicious execution/network constants; recursive inspection of nested archives (depth cap 3, size/member/ratio bomb guards). |
| **Package Installs (agent files & shell scripts)** | `SB-PKG-*` | Suspected slopsquatted/typosquatted packages (edit-distance and known hallucinated names) and unpinned `pip`/`npm`/`npx`/`uvx` install commands. |
| **Pinning & Update Drift (`biopsy.lock`)** | `SB-PIN-*` | Per-file SHA-256 verification on `biopsy scan <dir>`: detects modified files, newly added/removed files, symlink replacements/additions, corrupted lockfiles, and unsafe path-traversal entries. Sensitive drift includes skills, configs, code, bytecode, `.gguf`, `.pkl`, and `.safetensors`. |

### Explicitly Out of Scope

To keep coverage claims accurate, Somatic Biopsy does **not** perform:
- Isolation or sandboxing (OWASP AST06)
- Registry-side provenance or signature verification (OWASP AST02 server half)
- Runtime behavior monitoring
- Dataset or RAG corpus poisoning detection

See [validation/GAP-ANALYSIS.md](validation/GAP-ANALYSIS.md) for the full OWASP Agentic Skills Top 10 mapping.

## 30-Second Quickstart

**Prerequisites:** Python 3.10+ (with `venv`), zero external runtime dependencies, and **[`pipx`](https://pipx.pypa.io/) (recommended)** so you avoid [PEP 668](https://peps.python.org/pep-0668/) (`externally-managed-environment`) errors from regular `pip install`.

### Install by Platform

#### Linux

Install `pipx` with your distribution package manager, then install `somatic-biopsy`:

```bash
# Debian / Ubuntu
sudo apt install pipx

# Fedora
sudo dnf install pipx

# Arch Linux
sudo pacman -S python-pipx

# Ensure ~/.local/bin is on your PATH, then install
pipx ensurepath
pipx install somatic-biopsy
```

#### macOS

Install `pipx` with Homebrew, then install `somatic-biopsy`:

```bash
brew install pipx
pipx ensurepath
pipx install somatic-biopsy
```

#### Windows

Install `pipx` with `py` or Scoop, then install `somatic-biopsy`:

```powershell
# Using Python Launcher (PowerShell)
py -m pip install --user pipx
py -m pipx ensurepath

# Or using Scoop
scoop install pipx
pipx ensurepath

# Install somatic-biopsy
pipx install somatic-biopsy
```

If you prefer a dedicated virtual environment in PowerShell instead of `pipx`:

```powershell
py -m venv .venv
.venv\Scripts\pip install somatic-biopsy
.venv\Scripts\biopsy scan examples\clean\ --no-color
```

### Active Virtual Environment or Pinned Git Tag

```bash
# Install into an active virtual environment with pip
pip install somatic-biopsy

# Or install directly from a pinned GitHub release tag
pipx install "git+https://github.com/somatic-security/somatic-biopsy.git@v0.2.0"
```

After installing, you can invoke `biopsy`, `somatic-biopsy`, or `python3 -m somatic_biopsy`.

### Helper Scripts

#### Install from PyPI (`scripts/install_pip.sh`)

[`scripts/install_pip.sh`](scripts/install_pip.sh) detects your platform (Linux, macOS, or Windows via Git Bash / MSYS2 / Cygwin), installs `somatic-biopsy` with `pipx` when available, or falls back to an isolated virtual environment with `pip` (PEP 668-safe). Pass `--install-pipx` to have it attempt a platform-appropriate `pipx` installation first, or `--venv` to force the virtual environment path:

```bash
git clone https://github.com/somatic-security/somatic-biopsy
cd somatic-biopsy
./scripts/install_pip.sh
```

#### Install from a Local Checkout (`scripts/install_source.sh`)

If you want to inspect the source, develop locally, or run against the built-in fixtures, use [`scripts/install_source.sh`](scripts/install_source.sh):

```bash
git clone https://github.com/somatic-security/somatic-biopsy
cd somatic-biopsy
./scripts/install_source.sh
```

[`scripts/install_source.sh`](scripts/install_source.sh) verifies Python 3.10+ and `venv` support, creates or reuses `.venv`, installs the package in editable mode inside `.venv`, links `biopsy` and `somatic-biopsy` into `~/.local/bin`, warns if `~/.local/bin` is not on your `PATH`, and verifies the built-in fixtures.

Prefer cloning and running the local script rather than piping remote scripts directly into a shell (`curl | sh`): you get an inspectable file tied to the exact checkout, and `scripts/install_source.sh` refuses to run outside a repository root.

Verify your installation manually (expected exit codes shown):

```bash
# Print installed version
biopsy --version

# Clean configs pass (exit 0)
biopsy scan examples/clean/ --no-color

# Built-in poisoned demo fixtures are flagged (exit 1)
biopsy scan examples/vulnerable/ --no-color

# Emit SARIF 2.1.0 for GitHub Code Scanning
biopsy scan . --format sarif --output biopsy.sarif
```

<details>
<summary>Manual virtual environment setup (alternative)</summary>

```bash
git clone https://github.com/somatic-security/somatic-biopsy
cd somatic-biopsy
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/biopsy scan examples/clean/ --no-color       # expect exit 0
.venv/bin/biopsy scan examples/vulnerable/ --no-color  # expect exit 1
```

</details>

You can also run directly from a checkout without installing:

```bash
PYTHONPATH=src python3 -m somatic_biopsy.cli scan examples/clean/ --no-color
```

## CLI Commands

### `biopsy scan <target>`

Scan a file or directory for AI supply-chain, prompt-injection, and update-drift risks. If `<target>/biopsy.lock` exists, drift verification runs automatically.

```bash
biopsy scan <target> [--format terminal|json|sarif] [--output FILE] [--rules FILE] [--fail-on low|medium|high|critical|none] [--no-color]
```

| Flag | Description |
| --- | --- |
| `--format` | Output format: `terminal` (default), `json`, or `sarif` (SARIF 2.1.0). |
| `--output`, `-o` | Write the report to a file instead of stdout. |
| `--rules` | Load custom JSON regex rules (see [`rules/example_custom_rules.json`](rules/example_custom_rules.json)). |
| `--fail-on` | Minimum severity that causes exit code `1` (default: `high`; use `none` to always exit `0`). |
| `--no-color` | Disable ANSI color codes in terminal output. |

### `biopsy pin <dir>`

Create a `biopsy.lock` file containing per-file SHA-256 hashes (and git repo/commit metadata when available) so subsequent `biopsy scan <dir>` runs detect update drift.

```bash
biopsy pin path/to/skill-bundle
biopsy pin path/to/skill-bundle --output custom.lock
```

### `biopsy inventory <target>`

Emit a JSON or SARIF 2.1.0 inventory of discovered skills, MCP configs, Modelfiles, Hugging Face configs, model weights (including `.safetensors`), archives/bytecode, and bundled code with SHA-256 hashes, file sizes, and extracted skill/MCP metadata.

```bash
biopsy inventory examples/clean/ --format json
biopsy inventory examples/clean/ --format sarif --output inventory.sarif
```

Use `biopsy --version` to print the installed version.

### GitHub Action

[`action.yml`](action.yml) provides a composite GitHub Action with inputs `target` (default `.`), `fail-on` (default `high`), and `sarif-file` (default `biopsy-results.sarif`). Pin it by release tag in your workflow:

```yaml
- uses: somatic-security/somatic-biopsy@v0.2.0
  with:
    target: "."
    fail-on: "high"
    sarif-file: "biopsy-results.sarif"
```

## Why Somatic Biopsy?

Existing scanners check one slice. Somatic Biopsy is a single zero-dependency, offline pre-flight gate across the entire local AI execution stack without loading weights into RAM:

- **Beyond weight-only scanners:** Inspects GGUF headers/`chat_template`/vocab tokens, Pickle opcodes, and LoRA/PEFT adapters *plus* Ollama Modelfiles, MCP configs, agent skill files, bundled code, archives, and package installs.
- **Beyond config & MCP linters:** Parses binary GGUF headers, Pickle opcodes, Python bytecode, and nested archives directly alongside JSON/YAML/Markdown rules in one deterministic SARIF 2.1.0 report.
- **Deterministic & offline:** Pure Python stdlib, no LLM in the loop, zero external dependencies, zero uploads, and zero telemetry on developer laptops, CI runners, and air-gapped robotics/edge nodes.

## Testing & Validation

All tests use Python's standard-library `unittest` — no extra test dependencies required.

### Unit Test Suite

Runs 219 tests across 26 test modules covering every scanner, custom rules, pinning/drift verification, inventory generation, packaging/release metadata, SARIF/JSON/terminal reporters, CLI behavior, robustness guards, and adversarial edge cases:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### OWASP Agentic Skills Validation Suite

`validation/run_suite.py` evaluates 33 inert fixtures from [`validation/manifest.json`](validation/manifest.json) (auto-generating binary/unicode/archive fixtures into `validation/fixtures/` via `validation/make_fixtures.py` on first run) plus harness checks for determinism, drift-after-pin (`SB-PIN-001` + `SB-AGT-002`), and governance inventory output:

```bash
python3 validation/run_suite.py
```

Useful options:

```bash
# Run against an installed `biopsy` binary
python3 validation/run_suite.py --biopsy-cmd "biopsy scan {path} --format json"

# Fail on any open gap test as well as regressions
python3 validation/run_suite.py --strict-gaps
```

### Lint & CI

CI runs unit tests and CLI smoke tests (clean pass, vulnerable fail, SARIF 2.1.0 output validation) across Python 3.10–3.13 on Linux, macOS, and Windows. Static linting runs with `ruff`:

```bash
ruff check src tests
```

## Contributing & Contact

Found a new GGUF, MCP, or agent-skill attack pattern? See [CONTRIBUTING.md](CONTRIBUTING.md) to add a detection rule and test fixture in minutes.

- **Website:** [https://somatic-security.com](https://somatic-security.com)
- **OWASP Reference:** [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- **General Inquiries:** `contact@somatic-security.com`
- **Security Disclosures:** `security@somatic-security.com`
