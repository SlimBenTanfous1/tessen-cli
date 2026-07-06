"""Human-readable Rich output for findings."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from tessen.rules.models import Finding, Severity


SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold yellow",
    Severity.MEDIUM: "cyan",
    Severity.LOW: "dim",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "●",
    Severity.HIGH: "●",
    Severity.MEDIUM: "○",
    Severity.LOW: "○",
}


def render_findings(console: Console, findings: list[Finding], source: str) -> None:
    """Render a list of findings for a single config file."""
    if not findings:
        console.print(f"[green]✓[/green] No findings for [dim]{source}[/dim]\n")
        return

    counts = _count_by_severity(findings)
    header = _severity_summary(counts)
    console.print(f"\n[bold]Findings for[/bold] [dim]{source}[/dim]  {header}\n")

    for i, finding in enumerate(findings, 1):
        _render_finding(console, i, finding)


def render_scan_summary(console: Console, all_findings: list[Finding]) -> None:
    """Render a summary across all scanned configs."""
    if not all_findings:
        console.print("\n[bold green]All configs clean — no findings.[/bold green]")
        return

    counts = _count_by_severity(all_findings)
    console.print("\n[bold]Scan summary[/bold]")
    console.print(f"  Total findings: {len(all_findings)}")
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
        if counts[sev] > 0:
            style = SEVERITY_STYLES[sev]
            console.print(f"  [{style}]{sev.value.title():<9}[/{style}] {counts[sev]}")


def _render_finding(console: Console, index: int, finding: Finding) -> None:
    style = SEVERITY_STYLES[finding.severity]
    icon = SEVERITY_ICONS[finding.severity]

    title = Text()
    title.append(f"{icon} ", style=style)
    title.append(f"[{finding.severity.value.upper()}] ", style=style)
    title.append(finding.title, style="bold")

    body = Text()
    body.append(finding.message + "\n\n")
    body.append("Location:    ", style="dim")
    body.append(finding.location + "\n", style="cyan")
    body.append("Rule:        ", style="dim")
    body.append(finding.rule_id + "\n", style="magenta")
    if finding.remediation:
        body.append("Remediation: ", style="dim")
        body.append(finding.remediation + "\n", style="green")

    panel = Panel(
        body,
        title=title,
        title_align="left",
        border_style=style,
        padding=(0, 1),
    )
    console.print(panel)


def _count_by_severity(findings: list[Finding]) -> dict[Severity, int]:
    counts = {sev: 0 for sev in Severity}
    for f in findings:
        counts[f.severity] += 1
    return counts


def _severity_summary(counts: dict[Severity, int]) -> str:
    parts = []
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
        if counts[sev] > 0:
            style = SEVERITY_STYLES[sev]
            parts.append(f"[{style}]{counts[sev]} {sev.value}[/{style}]")
    return " · ".join(parts)
