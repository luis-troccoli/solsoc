from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from jinja2 import BaseLoader, Environment

from solsoc.triage.models import TriageReport

_REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SolSOC — {{ period_label }} Report</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 14px; background: #f5f5f5; color: #1a1a1a; padding: 2rem; }
  .container { max-width: 1100px; margin: 0 auto; }
  h1 { font-size: 22px; font-weight: 600; margin-bottom: 4px; }
  .meta { color: #666; font-size: 13px; margin-bottom: 2rem; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 2rem; }
  .stat { background: #fff; border: 0.5px solid #e0e0e0; border-radius: 10px; padding: 1rem 1.25rem; }
  .stat-label { font-size: 11px; font-weight: 500; text-transform: uppercase; letter-spacing: .05em; color: #888; margin-bottom: 4px; }
  .stat-value { font-size: 28px; font-weight: 600; }
  .stat-value.tp { color: #c0392b; } .stat-value.fp { color: #27ae60; }
  .stat-value.nr { color: #e67e22; } .stat-value.total { color: #2c3e50; }
  .card { background: #fff; border: 0.5px solid #e0e0e0; border-radius: 10px; overflow: hidden; margin-bottom: 2rem; }
  .card-title { font-size: 13px; font-weight: 600; padding: 12px 16px; border-bottom: 0.5px solid #e0e0e0; background: #f8f8f8; text-transform: uppercase; letter-spacing: .05em; color: #666; }
  table { width: 100%; border-collapse: collapse; }
  thead th { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .05em; color: #666; padding: 10px 14px; text-align: left; border-bottom: 0.5px solid #e0e0e0; background: #f8f8f8; }
  tbody tr { border-bottom: 0.5px solid #f0f0f0; }
  tbody tr:last-child { border-bottom: none; }
  tbody tr:hover { background: #fafafa; }
  td { padding: 11px 14px; vertical-align: top; font-size: 13px; }
  .badge { display: inline-block; font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 4px; white-space: nowrap; }
  .v-tp { background: #fde8e8; color: #a32d2d; } .v-fp { background: #e8f8ee; color: #1a6b3a; } .v-nr { background: #fef3e2; color: #854f0b; }
  .s-critical { background: #fde8e8; color: #a32d2d; } .s-high { background: #fde8e8; color: #c0392b; }
  .s-medium { background: #fef3e2; color: #854f0b; } .s-low { background: #e8f4fd; color: #185fa5; }
  .s-informational { background: #f0f0f0; color: #666; }
  .conf-high { color: #27ae60; font-weight: 600; } .conf-mid { color: #e67e22; font-weight: 600; } .conf-low { color: #c0392b; font-weight: 600; }
  .mitre { font-family: monospace; font-size: 12px; color: #555; }
  .mitre-section { padding: 1rem 1.25rem; }
  .mitre-item { display: flex; justify-content: space-between; align-items: center; padding: 8px 0; border-bottom: 0.5px solid #f0f0f0; }
  .mitre-item:last-child { border-bottom: none; }
  footer { margin-top: 2rem; font-size: 12px; color: #aaa; text-align: center; }
</style>
</head>
<body>
<div class="container">
  <h1>SolSOC — {{ period_label }} Report</h1>
  <p class="meta">Period: {{ period_start }} → {{ period_end }} &nbsp;·&nbsp; Provider: {{ provider }} &nbsp;·&nbsp; Generated: {{ generated_at }}</p>

  <div class="stats">
    <div class="stat"><div class="stat-label">Total alerts</div><div class="stat-value total">{{ total }}</div></div>
    <div class="stat"><div class="stat-label">True positives</div><div class="stat-value tp">{{ true_positives }}</div></div>
    <div class="stat"><div class="stat-label">False positives</div><div class="stat-value fp">{{ false_positives }}</div></div>
    <div class="stat"><div class="stat-label">Needs review</div><div class="stat-value nr">{{ needs_review }}</div></div>
    <div class="stat"><div class="stat-label">TP rate</div><div class="stat-value total">{{ tp_rate }}%</div></div>
  </div>

  {% if top_mitre %}
  <div class="card">
    <div class="card-title">Top MITRE ATT&CK techniques</div>
    <div class="mitre-section">
      {% for technique, count in top_mitre %}
      <div class="mitre-item">
        <span class="mitre">{{ technique }}</span>
        <span class="badge v-tp">{{ count }} alert{{ 's' if count > 1 else '' }}</span>
      </div>
      {% endfor %}
    </div>
  </div>
  {% endif %}

  <div class="card">
    <div class="card-title">True positives requiring action</div>
    <table>
      <thead>
        <tr><th>Alert</th><th>Severity</th><th>Confidence</th><th>MITRE</th><th>Reason</th><th>Action</th></tr>
      </thead>
      <tbody>
        {% for r in true_positive_results %}
        <tr>
          <td>{{ r.alert_title }}</td>
          <td><span class="badge s-{{ r.severity | lower }}">{{ r.severity | title }}</span></td>
          <td>
            {% if r.confidence_score >= 80 %}<span class="conf-high">{{ r.confidence_score }}%</span>
            {% elif r.confidence_score >= 50 %}<span class="conf-mid">{{ r.confidence_score }}%</span>
            {% else %}<span class="conf-low">{{ r.confidence_score }}%</span>{% endif %}
          </td>
          <td><span class="mitre">{{ r.mitre_technique or '—' }}</span></td>
          <td>{{ r.reason }}</td>
          <td>{{ r.recommended_action }}</td>
        </tr>
        {% endfor %}
        {% if not true_positive_results %}
        <tr><td colspan="6" style="text-align:center;color:#aaa;padding:20px">No true positives in this period.</td></tr>
        {% endif %}
      </tbody>
    </table>
  </div>

  {% if needs_review_results %}
  <div class="card">
    <div class="card-title">Needs review</div>
    <table>
      <thead>
        <tr><th>Alert</th><th>Severity</th><th>Confidence</th><th>MITRE</th><th>Reason</th><th>Action</th></tr>
      </thead>
      <tbody>
        {% for r in needs_review_results %}
        <tr>
          <td>{{ r.alert_title }}</td>
          <td><span class="badge s-{{ r.severity | lower }}">{{ r.severity | title }}</span></td>
          <td>
            {% if r.confidence_score >= 80 %}<span class="conf-high">{{ r.confidence_score }}%</span>
            {% elif r.confidence_score >= 50 %}<span class="conf-mid">{{ r.confidence_score }}%</span>
            {% else %}<span class="conf-low">{{ r.confidence_score }}%</span>{% endif %}
          </td>
          <td><span class="mitre">{{ r.mitre_technique or '—' }}</span></td>
          <td>{{ r.reason }}</td>
          <td>{{ r.recommended_action }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
  {% endif %}

  <footer>Generated by SolSOC &nbsp;·&nbsp; <a href="https://github.com/luis-troccoli/solsoc">github.com/luis-troccoli/solsoc</a></footer>
</div>
</body>
</html>"""


def render_period_report(
    report: TriageReport,
    period: str = "daily",
    output_path: str | None = None,
) -> str:
    """
    Render a daily or weekly executive summary report as HTML.
    period: 'daily' or 'weekly'
    """
    now = datetime.now(timezone.utc)
    if period == "weekly":
        period_start = now - timedelta(days=7)
        period_label = "Weekly"
    else:
        period_start = now - timedelta(days=1)
        period_label = "Daily"

    tp_rate = round(report.true_positives / report.total * 100) if report.total > 0 else 0

    mitre_counts: dict[str, int] = {}
    for r in report.results:
        if r.mitre_technique and r.verdict == "TRUE_POSITIVE":
            mitre_counts[r.mitre_technique] = mitre_counts.get(r.mitre_technique, 0) + 1
    top_mitre = sorted(mitre_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    true_positive_results = [r for r in report.results if r.verdict == "TRUE_POSITIVE"]
    needs_review_results = [r for r in report.results if r.verdict == "NEEDS_REVIEW"]

    env = Environment(loader=BaseLoader())
    template = env.from_string(_REPORT_TEMPLATE)
    html = template.render(
        period_label=period_label,
        period_start=period_start.strftime("%Y-%m-%d %H:%M UTC"),
        period_end=now.strftime("%Y-%m-%d %H:%M UTC"),
        provider=report.provider,
        generated_at=now.strftime("%Y-%m-%d %H:%M UTC"),
        total=report.total,
        true_positives=report.true_positives,
        false_positives=report.false_positives,
        needs_review=report.needs_review,
        tp_rate=tp_rate,
        top_mitre=top_mitre,
        true_positive_results=true_positive_results,
        needs_review_results=needs_review_results,
    )

    if output_path:
        Path(output_path).write_text(html, encoding="utf-8")
    return html
