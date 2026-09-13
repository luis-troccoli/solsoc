from __future__ import annotations

import os

import requests

from solsoc.triage.models import TriageReport


def _build_slack_payload(report: TriageReport, title: str = "SolSOC — Triage Report") -> dict:
    """Build a Slack Block Kit message payload from a triage report."""
    critical_results = [
        r for r in report.results
        if r.verdict == "TRUE_POSITIVE" and r.severity in ("CRITICAL", "HIGH")
    ]

    color = "#FF0000" if report.true_positives > 0 else "#36a64f"

    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"🛡️ {title}"},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Provider:* {report.provider}"},
                {"type": "mrkdwn", "text": f"*Total alerts:* {report.total}"},
                {"type": "mrkdwn", "text": f"*🔴 True positives:* {report.true_positives}"},
                {"type": "mrkdwn", "text": f"*🟢 False positives:* {report.false_positives}"},
                {"type": "mrkdwn", "text": f"*🟡 Needs review:* {report.needs_review}"},
            ],
        },
    ]

    if critical_results:
        blocks.append({"type": "divider"})
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": "*⚠️ Critical / High true positives:*"},
        })
        for r in critical_results[:5]:
            mitre = f" `{r.mitre_technique}`" if r.mitre_technique else ""
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*{r.alert_title}*{mitre}\n"
                        f"_{r.reason}_\n"
                        f"→ {r.recommended_action}"
                    ),
                },
            })

    return {"attachments": [{"color": color, "blocks": blocks}]}


def send_webhook(report: TriageReport, webhook_url: str | None = None) -> None:
    """
    Send a triage report summary to a Slack or Teams webhook URL.
    URL can be passed directly or set via SLACK_WEBHOOK_URL / TEAMS_WEBHOOK_URL env var.
    """
    url = webhook_url or os.getenv("SLACK_WEBHOOK_URL") or os.getenv("TEAMS_WEBHOOK_URL")
    if not url:
        raise ValueError(
            "No webhook URL provided. Pass --webhook or set "
            "SLACK_WEBHOOK_URL / TEAMS_WEBHOOK_URL in your .env file."
        )

    # Teams uses a different payload format (MessageCard)
    is_teams = "webhook.office.com" in url or "logic.azure.com" in url

    if is_teams:
        payload = _build_teams_payload(report)
    else:
        payload = _build_slack_payload(report)

    resp = requests.post(url, json=payload, timeout=15)
    resp.raise_for_status()


def _build_teams_payload(report: TriageReport) -> dict:
    """Build a Microsoft Teams MessageCard payload."""
    critical_results = [
        r for r in report.results
        if r.verdict == "TRUE_POSITIVE" and r.severity in ("CRITICAL", "HIGH")
    ]
    color = "FF0000" if report.true_positives > 0 else "36a64f"

    facts = [
        {"name": "Provider", "value": report.provider},
        {"name": "Total alerts", "value": str(report.total)},
        {"name": "🔴 True positives", "value": str(report.true_positives)},
        {"name": "🟢 False positives", "value": str(report.false_positives)},
        {"name": "🟡 Needs review", "value": str(report.needs_review)},
    ]

    sections = [{"facts": facts}]

    for r in critical_results[:5]:
        mitre = f" [{r.mitre_technique}]" if r.mitre_technique else ""
        sections.append({
            "activityTitle": f"⚠️ {r.alert_title}{mitre}",
            "activityText": f"{r.reason}<br>→ {r.recommended_action}",
        })

    return {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": f"SolSOC: {report.true_positives} TP / {report.total} total",
        "title": "🛡️ SolSOC — Triage Report",
        "sections": sections,
    }
