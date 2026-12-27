from __future__ import annotations

from solsoc.output.executive_output import _make_summary, render_executive, print_executive_terminal
from solsoc.triage.models import TriageReport, TriageResult


def _make_result(alert_id: str, verdict: str, severity: str, title: str = "Test alert") -> TriageResult:
    return TriageResult(
        alert_id=alert_id,
        alert_title=title,
        verdict=verdict,
        severity=severity,
        reason="Test reason",
        reasoning="Test reasoning",
        recommended_action="Take action immediately.",
        confidence_score=85,
        mitre_technique=None,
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


class TestMakeSummary:
    def test_all_false_positives(self):
        report = _make_report([_make_result("a1", "FALSE_POSITIVE", "LOW")])
        summary = _make_summary(report)
        assert "false alarm" in summary.lower()
        assert "no action" in summary.lower() or "no confirmed" in summary.lower() or "none were" in summary.lower()

    def test_with_true_positives(self):
        report = _make_report([
            _make_result("a1", "TRUE_POSITIVE", "HIGH"),
            _make_result("a2", "FALSE_POSITIVE", "LOW"),
        ])
        summary = _make_summary(report)
        assert "confirmed" in summary.lower()
        assert "threat" in summary.lower()

    def test_with_critical(self):
        report = _make_report([
            _make_result("a1", "TRUE_POSITIVE", "CRITICAL"),
        ])
        summary = _make_summary(report)
        assert "critical" in summary.lower()
        assert "immediate" in summary.lower()

    def test_with_needs_review(self):
        report = _make_report([
            _make_result("a1", "NEEDS_REVIEW", "MEDIUM"),
        ])
        summary = _make_summary(report)
        assert "investigation" in summary.lower() or "under" in summary.lower()


class TestRenderExecutive:
    def test_renders_html(self):
        report = _make_report([_make_result("a1", "TRUE_POSITIVE", "HIGH", "Brute force")])
        html = render_executive(report)
        assert "<!DOCTYPE html>" in html
        assert "Security Briefing" in html

    def test_contains_summary(self):
        report = _make_report([_make_result("a1", "FALSE_POSITIVE", "LOW")])
        html = render_executive(report)
        assert "false alarm" in html.lower()

    def test_contains_threat_title(self):
        report = _make_report([_make_result("a1", "TRUE_POSITIVE", "CRITICAL", "SQL injection attack")])
        html = render_executive(report)
        assert "SQL injection attack" in html

    def test_writes_to_file(self, tmp_path):
        report = _make_report([_make_result("a1", "TRUE_POSITIVE", "HIGH")])
        out = tmp_path / "briefing.html"
        render_executive(report, output_path=str(out))
        assert out.exists()
        assert "Security Briefing" in out.read_text()

    def test_no_jargon_in_summary(self):
        report = _make_report([_make_result("a1", "TRUE_POSITIVE", "HIGH")])
        summary = _make_summary(report)
        assert "TRUE_POSITIVE" not in summary
        assert "FALSE_POSITIVE" not in summary
        assert "NEEDS_REVIEW" not in summary
