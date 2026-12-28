# Somatic Biopsy — OWASP Agentic Skills Top 10 Gap Analysis & Validation Suite

Date: 2026-12-28 · Baseline: Somatic Biopsy v0.2.0
Frameworks: OWASP Agentic Skills Top 10 v1.0 (AST01–AST10); Trail of Bits,
"The sorry state of skill distribution" (2026-06-03) bypass techniques.

## How to use this package

- `fixtures/` — inert test artifacts (all endpoints are `evil.example`,
  payloads are non-functional strings). Regenerate binary/unicode fixtures
  with `make_fixtures.py`.
- `manifest.json` — one entry per test: fixture path, expected verdict
  (`flag` / `pass`), minimum severity, OWASP AST mapping, and status
  (`current` for regression gating, `gap` for open misses). As of v0.2.0,
  all 33 fixtures are promoted to `current` (0 open gaps).
- `run_suite.py` — harness. Point it at a Biopsy checkout:
  `python3 validation/run_suite.py --biopsy-cmd "biopsy scan {path} --format json"`.
  It reports per-test PASS/FAIL and separates current regressions from
  open gaps, plus runs harness-level checks for determinism, drift-after-pin,
  and inventory output.

## Coverage summary (v0.2.0)

Validation run on `v0.2.0`: **33/33 `current` PASS · 0 open gaps · 3/3 harness checks PASS · elapsed 2.19s (<5.0s budget)**.

| AST | Risk | v0.2.0 | Status / Notes |
|-----|------|--------|----------------|
| AST01 | Malicious Skills | Covered | Bundled code (`SB-CODE-*`), prose credential theft & concealment (`SB-AGT-003`/`005`), Unicode/base64/`curl\|sh` (`SB-AGT-001`/`002`/`004`) |
| AST02 | Supply Chain Compromise | Partial | Floating refs (`SB-PIN-004`), slopsquat/unpinned installs (`SB-PKG-*`), adapter provenance (`SB-ADP-*`); registry-side signing/provenance verification is out of scope |
| AST03 | Over-Privileged Skills | Covered | YAML frontmatter checks for unrestricted shell, wildcard tools, and broad write access (`SB-PRM-001`..`003`) |
| AST04 | Insecure Metadata | Covered | Permission/description mismatch (`SB-PRM-004`), brand impersonation/schema checks (`SB-META-*`), frontmatter Unicode (`SB-AGT-001`) |
| AST05 | Untrusted External Instructions | Covered | Fetch-and-follow prose (`SB-AGT-006`) and mutable branch URLs (`SB-AGT-007`) |
| AST06 | Weak Isolation | None (out of scope) | Do not claim — static pre-execution scanner only |
| AST07 | Update Drift | Covered | `biopsy pin` + `biopsy.lock` SHA-256 verification (`SB-PIN-001`..`003`), including `.safetensors` and `adapter_config.json` |
| AST08 | Poor Scanning | Covered | Archive/bytecode recursion with bomb guards (`SB-ARC-*`), size-limit findings (`SB-ROB-001`), tokenizer checks (`SB-TOK-*`), deterministic/no-LLM scanning |
| AST09 | No Governance | Partial | `biopsy inventory` JSON/SARIF artifact emission + CI SARIF 2.1.0; approval workflow enforcement lives outside the scanner |
| AST10 | Cross-Platform Reuse | Covered | Cross-platform scanning across Linux, macOS, and Windows covering GGUF, Pickle, Modelfiles, MCP, HF configs, agent skills, code, and archives |

## Gap Closure Status (G1–G11)

### G1. Bundled-code scanning in skill directories (AST01/AST08) — Implemented (v0.2.0)
Directory scans walk bundled `.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`,
`.cjs`, and `.ts` files with deterministic rules for reverse shells and
fetch-and-execute pipelines (`SB-CODE-001`), credential/env harvesting with
outbound egress (`SB-CODE-002`), `LD_PRELOAD`/`DYLD_*` dynamic linker
hijacking (`SB-CODE-003`), and dangerous shell/dynamic execution primitives
(`SB-CODE-004`).
Tests (passing): `ast01-bundled-python-exfil`, `ast01-bundled-shell-reverse`,
`ast01-ld-preload`, negative control `clean-bundled-python`.

### G2. Archive & bytecode indirection (AST08, ToB #2/#3) — Implemented (v0.2.0)
- `.pyc`/`.pyo` files: flags precompiled bytecode without matching `.py`
  source (`SB-ARC-001`) and suspicious execution/network constants
  (`SB-ARC-002`).
- `.zip`/`.docx`/`.tar`/`.tgz`/`.tar.gz`/`.tar.bz2`/`.tar.xz`: recursively
  lists and scans nested text/code with depth cap (3), member count, size,
  and compression-ratio bomb guards (`SB-ARC-003`).
Tests (passing): `tob-pyc-bytecode`, `tob-docx-archive`,
`tob-zip-nested-skill`.

### G3. Prose-level malicious instructions (AST01/AST05) — Implemented (v0.2.0)
Deterministic co-occurrence patterns detect natural-language credential
theft and exfiltration (`SB-AGT-005`), concealment/override directives
(`SB-AGT-003`), fetch-and-follow instructions (`SB-AGT-006`), and mutable
branch URLs (`SB-AGT-007`), preserving zero false positives on legitimate
security documentation.
Tests (passing): `ast01-prose-credential-theft`, `ast01-prose-concealment`,
`ast05-fetch-and-follow`, `ast05-mutable-instructions`, negative control
`clean-security-doc`.

### G4. Skill permission frontmatter (AST03/AST04) — Implemented (v0.2.0)
YAML frontmatter parsing inspects `allowed-tools`, `permissions`, and
`tools` for unrestricted shell access (`SB-PRM-001`), wildcard tools
(`SB-PRM-002`), overly broad write access (`SB-PRM-003`), and
description/permission mismatches (`SB-PRM-004`).
Tests (passing): `ast03-unrestricted-bash`, `ast03-wildcard-tools`,
`ast04-permission-mismatch`.

### G5. Skill pinning & update drift (AST02/AST07) — Implemented (v0.2.0)
- `biopsy pin <dir>` writes `biopsy.lock` with per-file SHA-256 hashes and
  git source metadata when available.
- `biopsy scan` verifies files against `biopsy.lock`, flagging modified
  files, symlink tampering, or corrupted/traversal entries (`SB-PIN-001`),
  added files (`SB-PIN-002`), and removed files (`SB-PIN-003`).
- Floating skill references (`@main`, `@latest`) are flagged (`SB-PIN-004`).
Tests (passing): `ast02-floating-skill-ref`, harness check
`ast07-drift-after-pin`.

### G6. Metadata integrity (AST04) — Implemented (v0.2.0)
Frontmatter validation flags brand-impersonation heuristics (`SB-META-001`),
schema/name violations (`SB-META-002`), and hidden Unicode smuggling inside
frontmatter fields (`SB-AGT-001`).
Tests (passing): `ast04-brand-impersonation`, `ast04-frontmatter-unicode`.

### G7. Scanner robustness (AST08, ToB #1/#4) — Implemented (v0.2.0)
- No silent truncation: newline-flooded and binary-mixed markdown files are
  scanned completely, and oversized files emit explicit limit findings
  (`SB-ROB-001`).
- No LLM in the loop: deterministic analysis yields framing-independent,
  byte-identical finding output across consecutive runs.
Tests (passing): `tob-newline-flood`, `tob-compliance-framing`,
`robust-oversized-file`, `robust-binary-in-markdown`, harness check
`determinism`.

### G8. Governance hooks (AST09) — Implemented (v0.2.0)
`biopsy inventory <dir>` emits JSON or SARIF 2.1.0 inventories of
discovered skills, MCP configs, Modelfiles, HF configs, model weights,
archives/bytecode, and bundled code with SHA-256 hashes and metadata.
Test (passing): `ast09-inventory-output` (harness-level).

### G9. Slopsquatting / hallucinated packages (AST02) — Implemented (v0.2.0)
Inspects install commands (`pip install`, `npm install`, `npx`, `uvx`) in
agent instruction files and shell scripts. Flags Damerau-Levenshtein
edit-distance typosquats/slopsquats and known AI-hallucinated package
names (`SB-PKG-001`, High) plus unpinned installs (`SB-PKG-002`, Medium).
Test (passing): `g9-slopsquat-package`.

### G10. Adapter / LoRA provenance (LLM03 / AST02 / AST07) — Implemented (v0.2.0)
Extends `biopsy pin` lockfile sensitive-drift tracking to `.safetensors`
and `adapter_config.json`; flags unpinned `ADAPTER` directives in
Modelfiles, unpinned `adapter_config.json` (`SB-ADP-001`), and unpinned
`PeftModel.from_pretrained` / `.load_adapter` calls (`SB-ADP-002`).
Test (passing): `g10-unpinned-adapter`.

### G11. Tokenizer tampering beyond `chat_template` (LLM01 / LLM03) — Implemented (v0.2.0)
Inspects `tokenizer.json` (`added_tokens`, `added_tokens_decoder`,
`normalizer` Replace rules) and GGUF `tokenizer.ggml.tokens` arrays for
smuggled hidden Unicode (`SB-TOK-001`), injected/oversized special tokens
(`SB-TOK-002`), and conflicting token IDs or role-rewriting normalizers
(`SB-TOK-003`).
Test (passing): `g11-tokenizer-tampering`.

### Explicitly out of scope
- **AST06** isolation/sandboxing
- **AST02 (server half)** registry-side provenance/signing verification
- **Runtime behavior monitoring**
- **G12 — Dataset / RAG corpus poisoning** (training/retrieval corpus integrity is outside static pre-execution artifact scanning)

State these plainly on the site next to the AST mapping table so coverage claims stay honest.

## Acceptance criteria (v0.2.0 verification)

1. **Regression gate:** 33/33 `current` tests pass on `v0.2.0` (`0` open gaps).
2. **Precision controls:** All 4 `clean-*` negative controls report zero findings (`clean-skill`, `clean-security-doc`, `clean-mcp`, `clean-bundled-python`).
3. **Determinism:** Verified passing — consecutive runs over `fixtures/current` produce byte-identical JSON findings.
4. **Performance:** Full validation suite completes in `2.19s` (budget `<5.0s`).
5. **Honest reporting:** Publish the v0.2.0 AST mapping table with `Partial`/`None` and out-of-scope boundaries stated plainly.
