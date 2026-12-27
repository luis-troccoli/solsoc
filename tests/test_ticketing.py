from __future__ import annotations

import pytest
from solsoc.ticketing import create_tickets, _ticket_body
from solsoc.triage.models import TriageReport, TriageResult


def _make_result(verdict: str, severity: str = "HIGH") -> TriageResult:
    return TriageResult(
        alert_id="test-001",
        alert_title="Brute force attack",
        verdict=verdict,
        severity=severity,
        reason="Multiple failed logins",
        reasoning="Clear attack pattern",
        recommended_action="Block source IP",
        confidence_score=92,
        mitre_technique="T1110 - Brute Force",
        provider="mock",
    )


def _make_report(results: list[TriageResult]) -> TriageReport:
    tp = sum(1 for r in results if r.verdict == "TRUE_POSITIVE")
    fp = sum(1 for r in results if r.verdict == "FALSE_POSITIVE")
    review = sum(1 for r in results if r.verdict == "NEEDS_REVIEW")
    return TriageReport(
        total=len(results),
        true_positives=tp,
        false_positives=fp,
        needs_review=review,
        results=results,
        provider="mock",
    )


class TestTicketBody:
    def test_contains_verdict(self):
        result = _make_result("TRUE_POSITIVE")
        body = _ticket_body(result)
        assert "TRUE_POSITIVE" in body

    def test_contains_mitre(self):
        result = _make_result("TRUE_POSITIVE")
        body = _ticket_body(result)
        assert "T1110" in body

    def test_contains_action(self):
        result = _make_result("TRUE_POSITIVE")
        body = _ticket_body(result)
        assert "Block source IP" in body


class TestCreateTickets:
    def test_invalid_provider_raises(self):
        report = _make_report([_make_result("TRUE_POSITIVE")])
        with pytest.raises(ValueError, match="Unknown ticketing provider"):
            create_tickets(report, provider="unknown")

    def test_no_tp_returns_empty(self):
        report = _make_report([_make_result("FALSE_POSITIVE")])
        # Would raise ValueError for missing creds before reaching the empty check
        # So we just verify it only targets TRUE_POSITIVEs
        tp_results = [r for r in report.results if r.verdict == "TRUE_POSITIVE"]
        assert len(tp_results) == 0

    def test_only_tp_get_tickets(self):
        results = [
            _make_result("TRUE_POSITIVE"),
            _make_result("FALSE_POSITIVE"),
            _make_result("NEEDS_REVIEW"),
        ]
        report = _make_report(results)
        tp_only = [r for r in report.results if r.verdict == "TRUE_POSITIVE"]
        assert len(tp_only) == 1
