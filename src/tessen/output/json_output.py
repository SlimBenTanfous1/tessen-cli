"""Machine-readable JSON output for findings."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from tessen import __version__
from tessen.rules.models import Finding


def render_json(
    findings_by_source: dict[str, list[Finding]],
    file=None,
) -> str:
    """Render all findings as a JSON document.

    Returns the JSON string and optionally writes it to a file handle.
    """
    output = {
        "version": __version__,
        "scanner": "tessen",
        "summary": {
            "total": sum(len(f) for f in findings_by_source.values()),
            "by_severity": _count_severities(findings_by_source),
            "configs_scanned": len(findings_by_source),
        },
        "results": [
            {
                "source": source,
                "findings": [_finding_to_dict(f) for f in findings],
            }
            for source, findings in findings_by_source.items()
        ],
    }

    json_str = json.dumps(output, indent=2, default=str)

    if file is not None:
        file.write(json_str)

    return json_str


def _finding_to_dict(finding: Finding) -> dict:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "title": finding.title,
        "message": finding.message,
        "location": finding.location,
        "remediation": finding.remediation,
        "references": finding.references,
    }


def _count_severities(
    findings_by_source: dict[str, list[Finding]],
) -> dict[str, int]:
    counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    for findings in findings_by_source.values():
        for f in findings:
            counts[f.severity.value] += 1
    return counts