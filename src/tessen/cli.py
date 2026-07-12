"""Tessen CLI entry point."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from tessen import __version__
from tessen.output.human import render_findings, render_scan_summary
from tessen.output.json_output import render_json
from tessen.parsers.auto import auto_detect_and_parse
from tessen.parsers.common import ParseError
from tessen.parsers.claude_desktop import parse_claude_desktop
from tessen.parsers.claude_code import parse_claude_code
from tessen.parsers.cursor import parse_cursor
from tessen.rules.builtin import BUILTIN_RULES
from tessen.rules.engine import RuleEngine
from tessen.rules.models import Finding, Severity

app = typer.Typer(
    name="tessen",
    help="Security scanner for AI agent configurations.",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()
error_console = Console(stderr=True)


CLIENT_LABELS = {
    "claude_desktop": "Claude Desktop",
    "claude_code": "Claude Code",
    "cursor": "Cursor",
}


def _resolve_parser(path: Path, client: str | None):
    if client is not None:
        parsers = {
            "claude_desktop": parse_claude_desktop,
            "claude_code": parse_claude_code,
            "cursor": parse_cursor,
        }
        if client not in parsers:
            raise ParseError(
                f"Unknown client: {client!r}. Valid options: {', '.join(parsers)}"
            )
        return parsers[client]

    name = path.name
    if name == ".mcp.json":
        return parse_claude_code
    if name == "mcp.json" and path.parent.name == ".cursor":
        return parse_cursor
    if name == "claude_desktop_config.json":
        return parse_claude_desktop
    return parse_claude_desktop


@app.command()
def scan(
    path: Path | None = typer.Argument(
        None,
        help="Path to MCP config file. If omitted, auto-detects configs.",
        resolve_path=True,
    ),
    client: str | None = typer.Option(
        None,
        "--client",
        "-c",
        help="Force a specific parser: claude_desktop, claude_code, or cursor.",
    ),
    output: str = typer.Option(
        "human",
        "--output",
        "-o",
        help="Output format: human (default) or json.",
    ),
    fail_on: str = typer.Option(
        "high",
        "--fail-on",
        help="Exit non-zero if any finding at or above this severity. "
        "One of: critical, high, medium, low, never.",
    ),
) -> None:
    """Scan MCP configurations for vulnerabilities."""
    if output not in ("human", "json"):
        error_console.print(
            f"[bold red]error:[/bold red] Unknown output format: {output!r}. "
            f"Use 'human' or 'json'."
        )
        raise typer.Exit(code=2)

    try:
        if path is None:
            if output == "human":
                console.print(
                    "[bold cyan]tessen[/bold cyan] auto-detecting MCP configs..."
                )
            results = auto_detect_and_parse()
            if not results:
                if output == "human":
                    console.print(
                        "[yellow]No MCP configs found.[/yellow] "
                        "Try passing a path explicitly."
                    )
                else:
                    print(render_json({}))
                raise typer.Exit(code=0)
        else:
            if output == "human":
                console.print(
                    f"[bold cyan]tessen[/bold cyan] scanning [dim]{path}[/dim]"
                )
            parser_fn = _resolve_parser(path, client)
            results = [parser_fn(path)]
    except ParseError as e:
        error_console.print(f"[bold red]error:[/bold red] {e}")
        raise typer.Exit(code=1)

    engine = RuleEngine(BUILTIN_RULES)
    all_findings: list[Finding] = []
    findings_by_source: dict[str, list[Finding]] = {}

    for result in results:
        label = CLIENT_LABELS.get(result.client_type, result.client_type)
        source = f"{label} ({result.source_path})"
        findings = engine.run(result)
        findings_by_source[source] = findings
        all_findings.extend(findings)

    if output == "json":
        print(render_json(findings_by_source))
    else:
        for source, findings in findings_by_source.items():
            render_findings(console, findings, source)
        render_scan_summary(console, all_findings)

    _exit_with_severity(all_findings, fail_on)


@app.command(name="rules")
def list_rules() -> None:
    """List all available detection rules."""
    table = Table(
        title=f"{len(BUILTIN_RULES)} detection rules",
        title_style="bold",
        show_lines=False,
    )
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Description")

    severity_styles = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "bold yellow",
        Severity.MEDIUM: "cyan",
        Severity.LOW: "dim",
    }

    for rule in BUILTIN_RULES:
        meta = rule.METADATA
        style = severity_styles.get(meta.severity, "")
        table.add_row(
            meta.id,
            f"[{style}]{meta.severity.value}[/{style}]",
            meta.description[:80] + ("..." if len(meta.description) > 80 else ""),
        )

    console.print(table)


def _exit_with_severity(findings: list[Finding], fail_on: str) -> None:
    if fail_on == "never":
        raise typer.Exit(code=0)

    threshold_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }
    if fail_on not in threshold_map:
        error_console.print(
            f"[bold red]error:[/bold red] Unknown --fail-on value: {fail_on!r}. "
            f"Use one of: {', '.join(threshold_map)}, never."
        )
        raise typer.Exit(code=2)

    threshold = threshold_map[fail_on]
    if any(f.severity.rank >= threshold.rank for f in findings):
        raise typer.Exit(code=1)
    raise typer.Exit(code=0)


@app.command()
def version() -> None:
    """Show Tessen version."""
    console.print(f"tessen {__version__}")


if __name__ == "__main__":
    app()
