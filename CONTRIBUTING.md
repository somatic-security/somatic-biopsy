# Contributing to Somatic Biopsy

Red teamers, AppSec engineers, and AI builders: PRs for new detection rules and anonymized attack fixtures are welcome!

## Adding a Detection Rule
1. Add a regex rule to `rules/example_custom_rules.json` (or add a native scanner check under `src/somatic_biopsy/scanners/`).
2. Add a minimal, non-destructive test fixture under `examples/vulnerable/` (never commit real credentials or live malware).
3. Run the test suite:
   ```bash
   PYTHONPATH=src python3 -m unittest discover -s tests -v
   ```
4. Open a PR describing the attack vector and OWASP LLM / Agentic Security Initiative mapping.
