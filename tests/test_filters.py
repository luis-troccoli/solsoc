from __future__ import annotations

import pytest

from solsoc.triage.filters import apply_filters
from solsoc.triage.models import TriageReport, TriageResult


def _make_result(alert_id: str, verdict: str, severity: str) -> TriageResult:
    return TriageResult(
        alert_id=alert_id,
        alert_title=f"Alert {alert_id}",
        verdict=verdict,
        severity=severity,
        reason="Test reason",
        recommended_action="Test action",
        confidence_score=80,
        reasoning=None,
        mitre_technique=None,
        provider="mock",
    )


def _make_report() -> TriageReport:
    return TriageReport(
        total=4,
        true_positives=2,
        false_positives=1,
        needs_review=1,
        provider="mock",
        results=[
            _make_result("a1", "TRUE_POSITIVE", "CRITICAL"),
            _make_result("a2", "TRUE_POSITIVE", "HIGH"),
            _make_result("a3", "FALSE_POSITIVE", "INFORMATIONAL"),
            _make_result("a4", "NEEDS_REVIEW", "MEDIUM"),
        ],
    )


class TestFilters:
    def test_no_filters_returns_all(self):
        report = apply_filters(_make_report(), [])
        assert len(report.results) == 4

    def test_filter_verdict_tp(self):
        report = apply_filters(_make_report(), ["verdict=TP"])
        assert all(r.verdict == "TRUE_POSITIVE" for r in report.results)
        assert len(report.results) == 2

    def test_filter_verdict_fp(self):
        report = apply_filters(_make_report(), ["verdict=FP"])
        assert len(report.results) == 1
        assert report.results[0].verdict == "FALSE_POSITIVE"

    def test_filter_verdict_review(self):
        report = apply_filters(_make_report(), ["verdict=review"])
        assert len(report.results) == 1
        assert report.results[0].verdict == "NEEDS_REVIEW"

    def test_filter_verdict_full_name(self):
        report = apply_filters(_make_report(), ["verdict=TRUE_POSITIVE"])
        assert len(report.results) == 2

    def test_filter_severity_critical(self):
        report = apply_filters(_make_report(), ["severity=CRITICAL"])
        assert len(report.results) == 1
        assert report.results[0].severity == "CRITICAL"

    def test_filter_severity_alias(self):
        report = apply_filters(_make_report(), ["severity=info"])
        assert len(report.results) == 1
        assert report.results[0].severity == "INFORMATIONAL"

    def test_combined_filters(self):
        report = apply_filters(_make_report(), ["verdict=TP", "severity=CRITICAL"])
        assert len(report.results) == 1
        assert report.results[0].alert_id == "a1"

    def test_no_match_returns_empty(self):
        report = apply_filters(_make_report(), ["verdict=TP", "severity=LOW"])
        assert len(report.results) == 0

    def test_invalid_field_raises(self):
        with pytest.raises(ValueError, match="Unknown filter field"):
            apply_filters(_make_report(), ["source=wazuh"])

    def test_invalid_verdict_raises(self):
        with pytest.raises(ValueError, match="Unknown verdict filter"):
            apply_filters(_make_report(), ["verdict=invalid"])

    def test_invalid_severity_raises(self):
        with pytest.raises(ValueError, match="Unknown severity filter"):
            apply_filters(_make_report(), ["severity=superduper"])

    def test_missing_equals_raises(self):
        with pytest.raises(ValueError, match="Invalid filter"):
            apply_filters(_make_report(), ["verdictTP"])

    def test_total_preserved_after_filter(self):
        report = apply_filters(_make_report(), ["verdict=TP"])
        assert report.total == 4
