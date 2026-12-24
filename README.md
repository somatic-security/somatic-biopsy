<p align="center">
  <a href="https://somatic-security.com">
    <img src="assets/somatic-banner.jpg" alt="Somatic Security" width="460" />
  </a>
</p>

<h1 align="center">Somatic Biopsy</h1>

<p align="center">
  <strong>Pre-execution static security scanner for local AI models, Ollama Modelfiles, MCP configs, and agent skill files.</strong>
</p>

<p align="center">
  <a href="https://somatic-security.com">Website</a> &middot;
  <a href="https://genai.owasp.org/llm-top-10/">OWASP LLM Top 10</a> &middot;
  <a href="https://github.com/somatic-security/somatic-biopsy/issues">Issues</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a> &middot;
  <a href="LICENSE">Apache-2.0 License</a>
</p>

---

Before an AI agent runs on your laptop, CI runner, or edge node, run a `biopsy` on its untrusted artifacts. Zero external runtime dependencies.

<p align="center">
  <img src="assets/biopsy-hf-demo.gif" alt="Live Somatic Biopsy scan of a Hugging Face GGUF model" width="840" />
</p>

## What It Catches (v0.1)

| Target | Rule Family | What Somatic Biopsy Inspects |
| --- | --- | --- |
| **GGUF Weights (`.gguf`)** | `SB-GGUF-*` | Binary header parser (no multi-GB RAM load) catching Jinja2 SSTI/RCE gadgets and poisoned prompts inside `tokenizer.chat_template`. |
| **Pickle / PyTorch (`.pkl`, `.pt`, `.bin`)** | `SB-WGT-*` | Static opcode inspection for `os.system`, `subprocess.Popen`, `eval`/`exec` without deserializing, plus unsafe `torch.load()` calls in Python. |
| **Ollama `Modelfile`** | `SB-MF-*` | Unpinned `FROM` tags, safety-override directives, and exfiltration URLs in `SYSTEM`/`TEMPLATE` blocks. |
| **MCP Configs (`mcp.json`, Claude/Cursor)** | `SB-MCP-*` | Unpinned `npx -y`/`uvx` supply-chain execution, shell metacharacters, hardcoded API keys in `env`, overly broad filesystem roots (`/`), and plaintext remote HTTP. |
| **Agent Rules (`SKILL.md`, `AGENTS.md`, `.cursorrules`)** | `SB-AGT-*` | Invisible Unicode/zero-width/Tag-block prompt smuggling, base64-obfuscated shell payloads, and `curl \| sh` instructions. |

## 30-Second Quickstart

```bash
git clone https://github.com/somatic-security/somatic-biopsy
cd somatic-biopsy && pip install -e .

# Run against the built-in poisoned demo fixtures (exit 1)
biopsy scan examples/vulnerable/

# Verify clean configs pass (exit 0)
biopsy scan examples/clean/

# Emit SARIF 2.1.0 for GitHub Code Scanning
biopsy scan . --format sarif --output biopsy.sarif
```

## Why Somatic Biopsy?

Static inspection is the **pre-flight gate**—catching poisoned models, trojanized MCP configs, and smuggled skill instructions before they ever load or execute on your machine or CI runner.

## Contributing & Contact

Found a new GGUF, MCP, or agent-skill attack pattern? See [CONTRIBUTING.md](CONTRIBUTING.md) to add a detection rule and test fixture in minutes.

- **Website:** [https://somatic-security.com](https://somatic-security.com)
- **OWASP Reference:** [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- **General Inquiries:** `contact@somatic-security.com`
- **Security Disclosures:** `security@somatic-security.com`
