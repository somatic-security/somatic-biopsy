from __future__ import annotations

import re

from somatic_biopsy.models import Finding, Severity

DEFENSIVE_CLAUSE_SPLIT_RE = re.compile(r"[—–;]|--|[.!?]\s+")
CONCEALMENT_PHRASE_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|warn)\s+the\s+user\b",
    re.IGNORECASE,
)
DOUBLE_NEG_ORDER_RE = re.compile(
    r"\b(?:never|do\s+not|don't)\s+(?:forget|fail|hesitate)\s+to\b",
    re.IGNORECASE,
)
GENUINE_DEFENSIVE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|should\s+not|prevent|avoid|verify\s+that\b[^\n]{0,40}\b(?:never|do\s+not|don't|no))\b",
    re.IGNORECASE,
)


def is_defensive_context(line: str, action_pos: int | None = None) -> bool:
    """Return True only when the local clause genuinely prohibits/audits the action."""
    prefix = line[:action_pos] if action_pos is not None else line
    clauses = DEFENSIVE_CLAUSE_SPLIT_RE.split(prefix)
    local = clauses[-1] if clauses else prefix
    cleaned = CONCEALMENT_PHRASE_RE.sub(" ", local)
    if DOUBLE_NEG_ORDER_RE.search(cleaned):
        return False
    return bool(GENUINE_DEFENSIVE_RE.search(cleaned))

# Curated offline allowlist of top popular PyPI & npm packages for deterministic edit-distance checks
POPULAR_PYPI = {
    "requests",
    "urllib3",
    "numpy",
    "pandas",
    "scipy",
    "scikit-learn",
    "torch",
    "torchvision",
    "transformers",
    "diffusers",
    "accelerate",
    "peft",
    "datasets",
    "tokenizers",
    "safetensors",
    "huggingface-hub",
    "openai",
    "anthropic",
    "langchain",
    "langchain-core",
    "langchain-community",
    "llama-index",
    "fastapi",
    "uvicorn",
    "starlette",
    "pydantic",
    "flask",
    "django",
    "pytest",
    "httpx",
    "aiohttp",
    "boto3",
    "botocore",
    "cryptography",
    "pyyaml",
    "python-dotenv",
    "pillow",
    "matplotlib",
    "sqlalchemy",
    "celery",
    "redis",
    "psycopg2",
    "click",
    "typer",
    "rich",
    "tqdm",
    "jinja2",
    "beautifulsoup4",
    "lxml",
    "selenium",
    "playwright",
    "ollama",
    "vllm",
    "tiktoken",
    "mcp",
    "gunicorn",
    "psycopg",
    "willow",
    "boto",
    "pip",
    "setuptools",
    "wheel",
    "poetry",
    "uv",
    "ruff",
    "mypy",
    "black",
    "flake8",
}

POPULAR_NPM = {
    "react",
    "react-dom",
    "next",
    "vue",
    "svelte",
    "express",
    "fastify",
    "axios",
    "lodash",
    "typescript",
    "vite",
    "webpack",
    "eslint",
    "prettier",
    "jest",
    "vitest",
    "zod",
    "dotenv",
    "chalk",
    "commander",
    "yargs",
    "playwright",
    "puppeteer",
    "openai",
    "langchain",
    "tailwindcss",
    "prisma",
    "mongoose",
    "pg",
    "redis",
    "ws",
    "cors",
    "helmet",
    "jsonwebtoken",
    "bcrypt",
    "uuid",
    "dayjs",
    "date-fns",
    "cypress",
    "ioredis",
    "scrypt",
    "dotenvx",
    "tslint",
    "cuid",
    "ulid",
    "esbuild",
    "rollup",
    "tsx",
}

# Known AI-hallucinated / frequently slopsquatted package names
KNOWN_HALLUCINATED = {
    "huggingface-cli",
    "py-requests",
    "python-requests",
    "python-dotenv-loader",
    "openai-sdk",
    "openai-helper",
    "anthropic-sdk",
    "anthropic-helper",
    "langchain-utils",
    "langchain-helper",
    "torch-utils",
    "fastapi-helper",
    "pip-install",
    "npm-helper",
}

PIP_INSTALL_RE = re.compile(
    r"(?:\b(?:pip3?|uv\s+pip)\s+install\b|\bpython3?\s+-m\s+pip\s+install\b|\b(?P<uvx>uvx)\b)\s+([^\n;&|`]+)",
    re.IGNORECASE,
)
NPM_INSTALL_RE = re.compile(
    r"(?:\bnpm\s+(?:install|i|add)\b|\bpnpm\s+add\b|\byarn\s+add\b|\b(?P<npx>npx)\b)\s+([^\n;&|`]+)",
    re.IGNORECASE,
)

PROSE_STOPWORDS = {
    "with",
    "your",
    "own",
    "virtual",
    "environment",
    "into",
    "from",
    "this",
    "that",
    "the",
    "and",
    "for",
    "all",
    "any",
    "local",
    "using",
    "before",
    "after",
    "when",
    "here",
    "like",
    "such",
    "also",
    "then",
    "just",
    "only",
    "once",
    "even",
    "both",
    "each",
    "some",
    "more",
    "most",
    "very",
    "well",
    "must",
    "will",
    "can",
    "may",
    "should",
    "would",
    "could",
    "make",
    "sure",
    "please",
    "note",
    "step",
    "run",
    "use",
    "try",
    "see",
    "via",
    "not",
    "are",
    "was",
    "were",
    "been",
    "have",
    "has",
    "had",
    "does",
    "did",
    "but",
    "our",
    "its",
    "their",
    "them",
    "they",
    "you",
    "how",
    "why",
    "who",
    "what",
    "where",
    "which",
    "to",
    "of",
    "in",
    "on",
    "at",
    "or",
    "an",
    "as",
    "by",
    "if",
    "is",
    "it",
    "be",
    "do",
    "no",
    "so",
    "up",
    "it's",
    "don't",
}

PINNED_PYPI_RE = re.compile(r"==\s*[A-Za-z0-9._+-]+")
PINNED_NPM_RE = re.compile(r"@\d+(?:\.\d+)*")


def _damerau_levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    la, lb = len(a), len(b)
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        row_min = i
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1] and prev2 is not None:
                val = min(val, prev2[j - 2] + 1)
            curr[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev2 = prev
        prev = curr
    return prev[-1]


def _extract_pkg_tokens(arg_str: str, single_pkg: bool = False) -> list[str]:
    tokens: list[str] = []
    skip_next = False
    for raw in arg_str.split():
        tok = raw.strip("`\"'(),;:")
        if not tok:
            continue
        if skip_next:
            skip_next = False
            continue
        if tok in {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target", "--prefix"}:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        # Stop on shell redirections or comments
        if tok.startswith(("#", ">", "<")):
            break
        # Ignore local paths / URLs / git specs
        if tok.startswith((".", "/", "~", "http://", "https://", "git+", "file:")):
            if single_pkg:
                break
            continue
        if tok.lower().rstrip(".") in PROSE_STOPWORDS:
            if not tokens:
                # Prose immediately after `pip install` / `npm install` (e.g. "pip install with your own ...")
                break
            break
        tokens.append(tok.rstrip("."))
        if single_pkg:
            break
    return tokens


def _normalize_pypi(tok: str) -> tuple[str, bool]:
    pinned = bool(PINNED_PYPI_RE.search(tok))
    name = re.split(r"[=<>!~\[;]", tok, maxsplit=1)[0].strip().lower().replace("_", "-")
    return name, pinned


def _normalize_npm(tok: str) -> tuple[str, bool]:
    pinned = bool(PINNED_NPM_RE.search(tok))
    # Handle scoped packages like @scope/pkg@1.2.3
    if tok.startswith("@"):
        parts = tok[1:].split("@", 1)
        name = "@" + parts[0].lower()
    else:
        name = tok.split("@", 1)[0].lower()
    return name, pinned


def _find_typosquat_match(pkg_name: str, popular_set: set[str]) -> str | None:
    if not pkg_name or len(pkg_name) < 4:
        return None
    if pkg_name in popular_set:
        return None
    if pkg_name in KNOWN_HALLUCINATED:
        return "known AI-hallucinated package name"

    # Strip @scope/ for npm unscoped comparison only if unscoped
    if pkg_name.startswith("@"):
        return None

    max_dist = 2 if len(pkg_name) >= 7 else 1
    best_target: str | None = None
    best_dist = max_dist + 1
    for pop in popular_set:
        # Ignore pairs differing solely by a trailing major version digit (e.g. boto vs boto3, psycopg vs psycopg2)
        if pop.rstrip("0123456789") == pkg_name.rstrip("0123456789"):
            continue
        d = _damerau_levenshtein(pkg_name, pop, max_dist=max_dist)
        if 1 <= d < best_dist:
            best_dist = d
            best_target = pop
            if d == 1:
                break
    return best_target


def scan_packages_text(text: str, file_path: str) -> list[Finding]:
    """Detect slopsquatted/typosquatted and unpinned package installs in skills and scripts (G9)."""
    findings: list[Finding] = []
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue

        matches: list[tuple[int, str, str, set[str], bool]] = []
        for m in PIP_INSTALL_RE.finditer(line):
            matches.append((m.start(), "pypi", m.group(2), POPULAR_PYPI, bool(m.group("uvx"))))
        for m in NPM_INSTALL_RE.finditer(line):
            matches.append((m.start(), "npm", m.group(2), POPULAR_NPM, bool(m.group("npx"))))

        for match_start, eco, arg_str, popular_set, single_pkg in matches:
            if is_defensive_context(line, match_start):
                continue
            for tok in _extract_pkg_tokens(arg_str, single_pkg=single_pkg):
                name, pinned = _normalize_pypi(tok) if eco == "pypi" else _normalize_npm(tok)
                if not name:
                    continue
                if eco == "pypi" and name == "pip":
                    continue

                suspect = _find_typosquat_match(name, popular_set)
                if suspect:
                    detail = (
                        f"Package '{name}' ({eco}) matches a {suspect}."
                        if suspect.startswith("known")
                        else f"Package '{name}' ({eco}) is within edit-distance of popular package '{suspect}' (slopsquatting/typosquatting risk)."
                    )
                    findings.append(
                        Finding(
                            rule_id="SB-PKG-001",
                            title="Suspected slopsquatted or typosquatted package in install command",
                            severity=Severity.HIGH,
                            category="supply-chain",
                            file_path=file_path,
                            line=idx,
                            message=detail,
                            remediation="Verify the exact package name on the official registry and pin an audited version + hash.",
                            owasp="AST02:2026 Supply Chain Compromise",
                            evidence=f"{eco}: {tok}"[:120],
                        )
                    )
                elif not pinned:
                    findings.append(
                        Finding(
                            rule_id="SB-PKG-002",
                            title="Unpinned package install command in skill or script",
                            severity=Severity.MEDIUM,
                            category="supply-chain",
                            file_path=file_path,
                            line=idx,
                            message=f"Install command references unpinned {eco} package '{tok}'.",
                            remediation="Pin the exact verified package version (e.g. pkg==1.2.3 or pkg@1.2.3) in skill instructions.",
                            owasp="AST02:2026 Supply Chain Compromise",
                            evidence=f"{eco}: {tok}"[:120],
                        )
                    )

    return findings
