"""Allow invoking the CLI via `python -m somatic_biopsy`."""

from somatic_biopsy.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
