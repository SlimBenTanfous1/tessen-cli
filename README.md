# Tessen

**Security for the next generation of AI agents.**

[![CI](https://github.com/SlimBenTanfous1/tessen-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/SlimBenTanfous1/tessen-cli/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.1.2-blue)
![Status](https://img.shields.io/badge/status-alpha-orange)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Tessen is an open-source security scanner for AI agent configurations, with an initial focus on the Model Context Protocol (MCP).

It helps developers and security teams identify potentially dangerous configurations, exposed credentials, vulnerable integrations and excessive permissions before they reach production.

```bash
tessen scan
```

---

## The Problem

AI agents are evolving from conversational assistants into autonomous systems capable of interacting with external tools, APIs, databases and local environments.

The Model Context Protocol enables these integrations, but also introduces new security risks:

- Exposed API keys and credentials
- Dangerous command execution
- Software supply chain vulnerabilities
- Excessive filesystem permissions
- Hidden Unicode characters
- Insecure authentication configurations
- Unsafe automatic tool approvals

Traditional security tooling may not adequately cover these agent-specific configuration risks.

Tessen aims to address this gap.

## Current Status

Tessen is currently in **alpha (v0.1.2)**.

| Capability | Status |
|---|---|
| Built-in detection rules | 7 |
| Supported AI clients | 3 |
| Automatic configuration discovery | Available |
| Human-readable reports | Available |
| JSON reports | Available |
| Severity-based exit codes | Available |
| Extensible rule engine | Available |
| CI/CD integration foundations | Available |
| Runtime monitoring | Planned |
| Enterprise dashboard | Proposed |

Tessen currently performs static configuration analysis. It does not execute MCP servers or verify exploitability.

## Detection Rules

| Rule | Description |
|---|---|
| Secrets in environment | Detects potentially exposed API keys and credentials |
| Dangerous commands | Flags risky shell wrappers and remote code execution patterns |
| Suspicious arguments | Detects invisible Unicode characters and excessive filesystem access |
| Known vulnerable servers | Matches configured packages against a bundled vulnerability list |
| HTTP without authentication | Identifies remote configurations without visible authentication indicators |
| Automatic approvals | Flags potentially unsafe automatic tool approvals |
| Hook injection | Detects suspicious hook fields and execution patterns |

Findings include severity, location, explanation and remediation guidance.

## Supported Clients

| Client | Support |
|---|---|
| Claude Desktop | Available |
| Claude Code | Available |
| Cursor | Available |
| Windsurf | Planned |

## Installation

Requires Python 3.11 or later.

Install directly from GitHub:

```bash
pipx install git+https://github.com/SlimBenTanfous1/tessen-cli.git
```

Alternatively:

```bash
pip install git+https://github.com/SlimBenTanfous1/tessen-cli.git
```

## Usage

### Automatically discover and scan configurations

```bash
tessen scan
```

### Scan a specific configuration

```bash
tessen scan path/to/config.json
```

### Specify an AI client

```bash
tessen scan .cursor/mcp.json --client cursor
```

### Export machine-readable results

```bash
tessen scan --output json
```

### List available detection rules

```bash
tessen rules
```

### Configure the severity threshold

```bash
tessen scan --fail-on high
```

### Display the current version

```bash
tessen version
```

## CI/CD Integration

Tessen is designed to support preventive security checks within development workflows.

Its severity-based exit codes allow teams to integrate configuration scanning into automated pipelines.

Example GitHub Actions workflow:

```yaml
name: MCP Configuration Security

on:
  pull_request:
  push:
    branches: [main]

jobs:
  security-scan:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install Tessen
        run: |
          pip install git+https://github.com/SlimBenTanfous1/tessen-cli.git

      - name: Scan MCP configurations
        run: tessen scan --fail-on high
```

This workflow is illustrative and should be validated against your environment before production use.

## Architecture

Tessen uses a modular architecture designed to support additional clients, detection rules and reporting formats.

```mermaid
flowchart TD
    A[MCP Configurations] --> B[Client Detection and Parsers]
    B --> C[Normalized Configuration]
    C --> D[Security Rule Engine]
    D --> E[Security Findings]
    E --> F[Terminal Report]
    E --> G[JSON Report]
    E --> H[CI/CD Exit Codes]
```

The detection engine is separated from configuration parsing and reporting, providing a foundation for future extensibility.

## Development

Clone the repository:

```bash
git clone https://github.com/SlimBenTanfous1/tessen-cli.git
cd tessen-cli
```

Install dependencies:

```bash
uv sync
```

Run tests:

```bash
uv run pytest tests/ -v
```

Run linting:

```bash
uv run ruff check src/ tests/
```

Run type checking:

```bash
uv run mypy src/tessen/ --ignore-missing-imports
```

## Security Limitations

Tessen is an early-stage security research and development project.

- Detection rules may produce false positives and false negatives.
- Vulnerable package detection does not yet evaluate affected version ranges.
- Authentication detection is heuristic.
- Vulnerability references require continued validation.
- Runtime behavior is not currently monitored.
- A clean scan does not guarantee a secure configuration.

Tessen should complement, not replace, established security practices and manual security reviews.

## Roadmap

### Phase 1 — Strengthen the Foundation

- [x] Modular detection engine
- [x] Three AI client parsers
- [x] Seven built-in detection rules
- [x] JSON reporting
- [x] Severity-based exit codes
- [ ] Validate vulnerability references
- [ ] Version-aware vulnerability detection
- [ ] Expand regression test coverage
- [ ] Improve detection accuracy

### Phase 2 — Developer Adoption

- [ ] PyPI distribution
- [ ] Dedicated GitHub Action
- [ ] SARIF reporting
- [ ] Additional AI client support
- [ ] Custom security rules
- [ ] Maintained vulnerability intelligence feed

### Phase 3 — Enterprise Security

Proposed long-term capabilities:

- [ ] Centralized security dashboard
- [ ] Organization-wide MCP inventory
- [ ] Security policy enforcement
- [ ] Continuous configuration monitoring
- [ ] Runtime security research
- [ ] Enterprise governance and compliance reporting

## Vision

**Make AI agent integrations as routinely security-scanned as traditional software.**

Tessen's long-term ambition is to evolve from an open-source configuration scanner into a comprehensive security platform for AI agent ecosystems.

The project explores an open-source foundation combined with potential enterprise capabilities for centralized visibility, policy enforcement and security governance.

The goal is to help organizations adopt AI agents securely, responsibly and at scale.

## Early Adopters & Collaboration

Tessen is actively seeking feedback from:

- AI and MCP developers
- Cybersecurity researchers
- DevSecOps engineers
- AI infrastructure teams
- Technology startups
- Potential early adopters and design partners

If you are building AI-powered applications or integrating MCP servers into your workflows, your feedback is welcome.

Open an issue to share ideas, report bugs or discuss potential collaboration.

## Why Tessen?

A tessen (鉄扇) is a traditional Japanese iron fan that could conceal a weapon within an ordinary-looking object.

The name reflects a fundamental security principle:

**What appears harmless may conceal significant risk.**

The same principle applies to AI agent configurations and trusted integrations.

## Author

Built by [Slim Ben Tanfous](https://github.com/SlimBenTanfous1), a cybersecurity engineer focused on infrastructure security, DevSecOps and emerging AI security challenges.

## License

Tessen is released under the MIT License.

See [LICENSE](./LICENSE) for details.

---

**Tessen — Building trust into AI agent ecosystems.**