from __future__ import annotations

from solsoc.triage.models import TriageReport, TriageResult

_VERDICT_ALIASES = {
    "tp": "TRUE_POSITIVE",
    "true_positive": "TRUE_POSITIVE",
    "fp": "FALSE_POSITIVE",
    "false_positive": "FALSE_POSITIVE",
    "review": "NEEDS_REVIEW",
    "needs_review": "NEEDS_REVIEW",
}

_SEVERITY_ALIASES = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "med": "MEDIUM",
    "low": "LOW",
    "informational": "INFORMATIONAL",
    "info": "INFORMATIONAL",
}


def _parse_filter(raw: str) -> tuple[str, str]:
    """Parse 'key=value' filter string. Returns (field, value)."""
    if "=" not in raw:
        raise ValueError(
            f"Invalid filter '{raw}'. Use format: field=value "
            f"(e.g. verdict=TP, severity=HIGH)"
        )
    field, _, value = raw.partition("=")
    return field.strip().lower(), value.strip().lower()


def apply_filters(report: TriageReport, filters: list[str]) -> TriageReport:
    """
    Apply one or more filters to a TriageReport.
    Returns a new TriageReport with only the matching results.
    Filters are ANDed together.
    """
    if not filters:
        return report

    verdict_filter: str | None = None
    severity_filter: str | None = None

    for raw in filters:
        field, value = _parse_filter(raw)

        if field == "verdict":
            resolved = _VERDICT_ALIASES.get(value)
            if not resolved:
                raise ValueError(
                    f"Unknown verdict filter '{value}'. "
                    f"Valid values: tp, fp, review (or full names)"
                )
            verdict_filter = resolved

        elif field == "severity":
            resolved = _SEVERITY_ALIASES.get(value)
            if not resolved:
                raise ValueError(
                    f"Unknown severity filter '{value}'. "
                    f"Valid values: critical, high, medium, low, informational"
                )
            severity_filter = resolved

        else:
            raise ValueError(
                f"Unknown filter field '{field}'. Valid fields: verdict, severity"
            )

    def matches(r: TriageResult) -> bool:
        if verdict_filter and r.verdict != verdict_filter:
            return False
        if severity_filter and r.severity != severity_filter:
            return False
        return True

    filtered = [r for r in report.results if matches(r)]

    return TriageReport(
        total=report.total,
        true_positives=report.true_positives,
        false_positives=report.false_positives,
        needs_review=report.needs_review,
        results=filtered,
        provider=report.provider,
    )
