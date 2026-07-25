# Dogfooding Research — July 2026

## Configs scanned: 10
## Findings: 4 (all HIGH)
## Finding class: unauthenticated HTTP/SSE transport

### Sources
1. modelcontextprotocol/servers (.mcp.json) — HIGH: unauthenticated HTTP
2. modelcontextprotocol/inspector (.mcp.json) — HIGH: unauthenticated HTTP
3. modelcontextprotocol/inspector (sample-config.json) — clean
4. executeautomation/mcp-playwright (mcp-config.json) — clean
5. mcp-playwright README HTTP mode example — HIGH: unauthenticated HTTP
6. inspector README SSE example — HIGH: unauthenticated SSE
7. servers/filesystem README — clean (scoped paths)
8. servers/fetch README — clean
9. servers/git README — clean
10. mcp-obsidian README — clean (placeholders only)

### Key insight
HTTP/SSE transport without auth is normalized in official MCP documentation.
Developers copy these patterns into production without adding auth.
This is how insecure defaults propagate across an ecosystem.

### Bugs found during research
- v0.1.0/0.1.1: parser crashed on remote server format (type+url without command)
- Fixed in v0.1.2
