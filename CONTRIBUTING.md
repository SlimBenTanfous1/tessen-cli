# Contributing to Tessen

Thanks for your interest. Tessen is early-stage (alpha) and contributions are welcome — especially new detection rules, parser support for additional MCP clients, and bug reports from scanning real-world configs.

## Getting started

```bash
git clone https://github.com/SlimBenTanfous1/tessen-cli.git
cd tessen-cli
uv sync
source .venv/bin/activate
pytest tests/ -v
```

All 42+ tests should pass in under a second. If they don't, open an issue.

## Adding a detection rule

This is the highest-value contribution right now. Each rule is a Python class that checks a parsed MCP config and returns findings.

1. Create `src/tessen/rules/builtin/your_rule.py`
2. Subclass `Rule` from `tessen.rules.base`
3. Define `METADATA` with a unique ID matching the pattern `tessen-<name>` (e.g. `tessen-your-rule`)
4. Implement `check(self, result: ParseResult) -> list[Finding]`
5. Register it in `src/tessen/rules/builtin/__init__.py` (add to `BUILTIN_RULES`)
6. Add tests in `tests/test_rules.py` or a new test file
7. Add a test fixture in `tests/fixtures/` if needed

Rules should be **pure functions**: no I/O, no network calls, no global state. Same input, same output. This makes them trivially testable and safe to run in parallel.

Look at `secrets_in_env.py` for a well-documented example. Look at `hook_injection.py` for a more complex one with multiple detection patterns.

## Code style

- Python 3.11+ features are fine (type unions with `|`, `match` statements, etc.)
- Format with `ruff format` before committing
- Lint with `ruff check`
- Type hints on all public functions
- No dependencies beyond what's in `pyproject.toml` without discussion first

## Commit messages

Use this format:

```
Short summary (imperative mood, <72 chars)

Optional longer description explaining what and why.
Reference issue numbers if applicable: fixes #12
```

Examples:

- `Add detection rule for OAuth scope overgrants`
- `Fix false positive in secrets rule for base64 padding`
- `Add Windsurf parser and config auto-detection`

## Pull requests

- One feature or fix per PR
- All tests must pass (`pytest tests/ -v`)
- New rules must include tests covering both positive detection and false-positive avoidance
- Keep PRs small — a 50-line rule with tests is easier to review than a 500-line refactor

## Reporting bugs

Open an issue with:

- What you ran (command + config file, redact any real secrets)
- What you expected
- What actually happened
- Your Python version (`python --version`) and OS

## Reporting security issues

If you find a vulnerability in Tessen itself (not in an MCP server Tessen scans), do **not** open a public issue. Email slimbentanfous2002@gmail.com or see `SECURITY.md`.

## What we need most right now

- Detection rules for new attack patterns (tool poisoning via description fields, OAuth scope abuse, SSRF through MCP server URLs)
- Parser support for Windsurf configs
- Real-world scan reports (anonymized) that help us tune false positive rates
- CI pipeline testing on macOS and Windows (currently only tested on Linux)
