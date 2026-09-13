from __future__ import annotations

from solsoc.output.report_output import render_period_report
from solsoc.triage.models import TriageReport, TriageResult


def _make_report() -> TriageReport:
    return TriageReport(
        total=3,
        true_positives=1,
        false_positives=1,
        needs_review=1,
        provider="mock",
        results=[
            TriageResult(
                alert_id="a1", alert_title="Brute force",
                verdict="TRUE_POSITIVE", severity="HIGH",
                reason="Real attack", recommended_action="Block IP",
                confidence_score=92, mitre_technique="T1110 - Brute Force",
                provider="mock",
            ),
            TriageResult(
                alert_id="a2", alert_title="AV update",
                verdict="FALSE_POSITIVE", severity="INFORMATIONAL",
                reason="Routine update", recommended_action="No action",
                confidence_score=99, mitre_technique=None,
                provider="mock",
            ),
            TriageResult(
                alert_id="a3", alert_title="Large transfer",
                verdict="NEEDS_REVIEW", severity="HIGH",
                reason="Possible exfil", recommended_action="Investigate",
                confidence_score=55, mitre_technique="T1048 - Exfiltration",
                provider="mock",
            ),
        ],
    )


class TestReportOutput:
    def test_renders_daily(self):
        html = render_period_report(_make_report(), period="daily")
        assert "Daily Report" in html
        assert "<!DOCTYPE html>" in html

    def test_renders_weekly(self):
        html = render_period_report(_make_report(), period="weekly")
        assert "Weekly Report" in html

    def test_contains_stats(self):
        html = render_period_report(_make_report(), period="daily")
        assert "True positives" in html
        assert "False positives" in html
        assert "Needs review" in html

    def test_contains_mitre(self):
        html = render_period_report(_make_report(), period="daily")
        assert "T1110 - Brute Force" in html

    def test_contains_tp_results(self):
        html = render_period_report(_make_report(), period="daily")
        assert "Brute force" in html

    def test_writes_to_file(self, tmp_path):
        out = tmp_path / "report.html"
        render_period_report(_make_report(), period="daily", output_path=str(out))
        assert out.exists()
        assert "SolSOC" in out.read_text()
