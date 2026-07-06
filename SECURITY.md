# Security Policy

## Reporting a vulnerability in Tessen

If you find a security vulnerability in Tessen itself — not in an MCP server that Tessen scans — please report it responsibly.

**Do not open a public GitHub issue.**

Email: **slimbentanfous2002@gmail.com**

Include:
- Description of the vulnerability
- Steps to reproduce
- Impact assessment (what can an attacker do?)
- Suggested fix if you have one

I'll acknowledge receipt within 48 hours and aim to ship a fix within 7 days for critical issues.

## Scope

**In scope:**
- Bugs in Tessen's parsing logic that could be exploited by a crafted config file (e.g. denial of service, code execution during parsing)
- Rule logic that could be bypassed to hide real vulnerabilities
- Dependencies with known CVEs that affect Tessen's security

**Out of scope:**
- Vulnerabilities in MCP servers that Tessen scans (report those to the server maintainers; Tessen's job is to detect them, not fix them)
- Feature requests or non-security bugs (use GitHub Issues for those)

## Supported versions

Only the latest release is supported with security fixes. Tessen is alpha software — there are no LTS or backport commitments at this stage.
