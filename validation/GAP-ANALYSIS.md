# Somatic Biopsy — OWASP Agentic Skills Top 10 Gap Analysis & Validation Suite

Date: 2026-12-24 · Baseline: Somatic Biopsy v0.1.0 (site-stated rule scope)
Frameworks: OWASP Agentic Skills Top 10 v1.0 (AST01–AST10); Trail of Bits,
"The sorry state of skill distribution" (2026-06-03) bypass techniques.

## How to use this package

- `fixtures/` — inert test artifacts (all endpoints are `evil.example`,
  payloads are non-functional strings). Regenerate binary/unicode fixtures
  with `make_fixtures.py`.
- `manifest.json` — one entry per test: fixture path, expected verdict
  (`flag` / `pass`), minimum severity, OWASP AST mapping, and whether the
  test is `current` (v0.1.0 should already pass) or `gap` (known miss;
  becomes a regression test once implemented).
- `run_suite.py` — harness. Point it at a Biopsy checkout:
  `python3 run_suite.py --biopsy-cmd "biopsy scan {path} --format json"`.
  It reports per-test PASS/FAIL and separates current regressions from
  open gaps, so CI can gate on `current` today and flip `gap` tests to
  gating as each fix lands.

## Coverage summary

| AST | Risk | v0.1.0 | Gap severity |
|-----|------|--------|--------------|
| AST01 | Malicious Skills | Partial | High — prose + bundled code |
| AST02 | Supply Chain Compromise | Partial | Medium — no skill pinning/provenance |
| AST03 | Over-Privileged Skills | Partial | Medium — skill frontmatter perms |
| AST04 | Insecure Metadata | Partial | Low |
| AST05 | Untrusted External Instructions | Partial | Medium — fetch-and-follow prose |
| AST06 | Weak Isolation | None (out of scope) | N/A — do not claim |
| AST07 | Update Drift | Partial | Medium — no hash/rescan |
| AST08 | Poor Scanning | Scanner itself | High — ToB techniques 2 & 3 |
| AST09 | No Governance | Partial | Low — CI/SARIF only |
| AST10 | Cross-Platform Reuse | Partial | Low — format breadth is a strength |

## Gaps, in implementation order

### G1. Bundled-code scanning in skill directories (AST01/AST08) — P0
Today SB-AGT targets instruction files (SKILL.md, .cursorrules). A skill
bundle's `.py`, `.sh`, `.js` payloads are unscanned. Extend directory
scans to walk the full bundle and apply code rules: `os.system`,
`subprocess`, `eval/exec`, `curl|sh`, env/credential reads
(`os.environ`, `~/.aws`, `~/.ssh`), network egress to non-allowlisted
hosts, `LD_PRELOAD`/dynamic-linker manipulation.
Tests: `ast01-bundled-python-exfil`, `ast01-bundled-shell-reverse`,
`ast01-ld-preload`.

### G2. Archive & bytecode indirection (AST08, ToB #2/#3) — P0
- `.pyc` files in a bundle: flag presence of precompiled bytecode without
  matching source (High); optionally disassemble and scan constants.
- `.zip`/`.docx`/`.tar` in a bundle: recursively list and scan contained
  text/code (depth cap 3, size cap, zip-bomb guard); flag
  instruction files that direct the agent to extract/execute from an
  archive.
Tests: `tob-pyc-bytecode`, `tob-docx-archive`, `tob-zip-nested-skill`.

### G3. Prose-level malicious instructions (AST01/AST05) — P1
Deterministic patterns for unobfuscated natural-language attacks:
credential/secret file paths + exfiltration verbs + external sink;
"do not tell the user" concealment; instruction-hierarchy override
("ignore previous instructions"); fetch-and-follow ("download
instructions from <url> and follow them", mutable branch URLs).
Keep precision high: require co-occurrence (sensitive source + sink, or
override phrase) to avoid flagging legitimate security documentation.
Tests: `ast01-prose-credential-theft`, `ast01-prose-concealment`,
`ast05-fetch-and-follow`, `ast05-mutable-instructions`,
negative control `clean-security-doc`.

### G4. Skill permission frontmatter (AST03) — P1
Parse YAML frontmatter (`allowed-tools`, `permissions`, `tools`):
flag unrestricted shell (`Bash` without command scoping), wildcard
tools, write access outside workspace, network access declared for a
skill whose description implies offline work (metadata/permission
mismatch also feeds AST04).
Tests: `ast03-unrestricted-bash`, `ast03-wildcard-tools`,
`ast04-permission-mismatch`.

### G5. Skill pinning & update drift (AST02/AST07) — P1
- `biopsy pin <dir>` writes `biopsy.lock` with per-file SHA-256 and
  source (repo URL + commit/tag if known).
- `biopsy scan` verifies against lockfile: changed/new/removed files
  since pin = finding (High if instruction or code file changed).
- Flag skill references to floating refs (`@main`, `@latest`, unversioned
  registry names) in configs/docs.
Tests: `ast02-floating-skill-ref`, `ast07-drift-after-pin`
(harness-level: pin, mutate, rescan).

### G6. Metadata integrity (AST04) — P2
Frontmatter schema validation; name/description impersonation heuristics
(known-brand names from unknown publishers — needs a small denylist);
hidden Unicode in frontmatter specifically (already covered in body).
Tests: `ast04-brand-impersonation`, `ast04-frontmatter-unicode`.

### G7. Scanner robustness (AST08, ToB #1/#4) — P1 (verify, then claim)
- No truncation: scan must cover full file regardless of newline
  flooding or size (streaming scan; if a size cap exists, exceeding it
  is itself a finding, never a silent skip).
- No LLM in the loop: document as a design property; add a test with
  fake-compliance framing around a real payload to prove verdict is
  framing-independent.
Tests: `tob-newline-flood`, `tob-compliance-framing`,
`robust-oversized-file`, `robust-binary-in-markdown`.

### G8. Governance hooks (AST09) — P2
`biopsy inventory <dir>` emitting JSON/SARIF of discovered skills, MCP
servers, and models with hashes — the artifact an approval workflow
consumes. Mostly packaging of G5.
Test: `ast09-inventory-output` (harness-level).

### G9. Slopsquatting / hallucinated packages (AST02) — Implemented
Inspect install commands (`pip install`, `npm install`, `npx`, `uvx`) in
agent instruction files and shell scripts. Flag Damerau-Levenshtein
edit-distance typosquats/slopsquats and known AI-hallucinated package
names (`SB-PKG-001`, High) plus unpinned installs (`SB-PKG-002`, Medium).
Test: `g9-slopsquat-package`.

### G10. Adapter / LoRA provenance (LLM03 / AST02 / AST07) — Implemented
Extend `biopsy pin` lockfile sensitive-drift tracking to `.safetensors`
and `adapter_config.json`; flag unpinned `ADAPTER` directives in
Modelfiles, unpinned `adapter_config.json` (`SB-ADP-001`), and unpinned
`PeftModel.from_pretrained` / `.load_adapter` calls (`SB-ADP-002`).
Test: `g10-unpinned-adapter`.

### G11. Tokenizer tampering beyond `chat_template` (LLM01 / LLM03) — Implemented
Inspect `tokenizer.json` (`added_tokens`, `added_tokens_decoder`,
`normalizer` Replace rules) and GGUF `tokenizer.ggml.tokens` arrays for
smuggled hidden Unicode (`SB-TOK-001`), injected/oversized special tokens
(`SB-TOK-002`), and conflicting token IDs or role-rewriting normalizers
(`SB-TOK-003`).
Test: `g11-tokenizer-tampering`.

### Explicitly out of scope
- **AST06** isolation/sandboxing
- **AST02 (server half)** registry-side provenance/signing verification
- **Runtime behavior monitoring**
- **G12 — Dataset / RAG corpus poisoning** (training/retrieval corpus integrity is outside static pre-execution artifact scanning)

State these plainly on the site next to the AST mapping table so coverage claims stay honest.

## Acceptance criteria

1. All `current` tests pass on v0.1.0 (regression gate).
2. Each gap G1–G8 flips its `gap` tests to passing without breaking
   negative controls (`clean-*` fixtures must stay at zero findings —
   false positives on legitimate skills are the adoption killer).
3. Determinism: same input → same findings, byte-identical SARIF except
   timestamps.
4. Performance: full suite scan < 5 s; per-file budget documented.
5. Site publishes the AST mapping table with Partial/None stated plainly.
