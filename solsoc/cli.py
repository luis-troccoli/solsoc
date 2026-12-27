from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console

import solsoc.config  # noqa: F401 — loads .env before any command reads it

app = typer.Typer(
    name="solsoc",
    help="SolSOC — AI-powered SOC alert triage. Cut through the noise, surface what matters.",
    add_completion=False,
)
console = Console(stderr=True)


def _read_input(source: str) -> tuple[str, str | None]:
    if source == "-":
        content = sys.stdin.read()
        return content, None
    path = Path(source)
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] File not found: {source}")
        raise typer.Exit(code=1)
    content = path.read_text(encoding="utf-8")
    hint = path.suffix.lstrip(".").lower() or None
    return content, hint


def _run_output(report, format: str | None, output: str | None) -> None:
    from solsoc.output.json_output import print_json
    from solsoc.output.rich_output import print_report

    use_html = (format == "html") or (output is not None and output.endswith(".html"))
    use_json = (format == "json") or (output is not None and not output.endswith(".html"))

    if use_html:
        from solsoc.output.html_output import render_html
        render_html(report, output_path=output)
        if output:
            console.print(f"[dim]HTML report saved to: {output}[/dim]")
        else:
            sys.stdout.write(render_html(report))
    elif use_json:
        print_json(report, output_path=output)
    else:
        print_report(report)


def _apply_filters_and_output(report, format, output, filters, webhook):
    from solsoc.triage.filters import apply_filters
    if filters:
        try:
            report = apply_filters(report, list(filters))
            if not report.results:
                console.print("[yellow]No alerts matched the filters.[/yellow]")
                raise typer.Exit(code=0)
            console.print(f"[dim]Filters applied — showing {len(report.results)} of {report.total} alerts.[/dim]")
        except ValueError as exc:
            console.print(f"[bold red]Filter error:[/bold red] {exc}")
            raise typer.Exit(code=1)

    _run_output(report, format, output)

    if webhook:
        try:
            from solsoc.notify import send_webhook
            send_webhook(report, webhook_url=webhook)
            console.print("[dim]Webhook notification sent.[/dim]")
        except Exception as exc:
            console.print(f"[yellow]Webhook error:[/yellow] {exc}")


@app.command()
def triage(
    source: str = typer.Argument(..., help="Path to alert file (JSON or CSV) or '-' for stdin."),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider: anthropic | openai | gemini"),
    format: Optional[str] = typer.Option(None, "--format", "-f", help="Output format: table | json | html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Save to file (.json or .html)"),
    input_format: Optional[str] = typer.Option(None, "--input-format", help="Force input format: json | csv"),
    batch: int = typer.Option(10, "--batch", "-b", help="Alerts per batch (default: 10)", min=1),
    filter: Optional[List[str]] = typer.Option(None, "--filter", help="Filter results: verdict=TP, severity=HIGH (can repeat)"),
    from_time: Optional[str] = typer.Option(None, "--from", help='Start of time range, e.g. "8:00am" or "2026-09-10 8:00am"'),
    to_time: Optional[str] = typer.Option(None, "--to", help='End of time range, e.g. "4:00pm" or "2026-09-10 4:00pm"'),
    since: Optional[str] = typer.Option(None, "--since", help='Alerts from the last X time: "15h", "8h", "30m", "2d"'),
    webhook: Optional[str] = typer.Option(None, "--webhook", "-w", help="Webhook URL for Slack/Teams notification (or set SLACK_WEBHOOK_URL in .env)"),
    no_ignore: bool = typer.Option(False, "--no-ignore", help="Skip .solsocignore filtering"),
    context: Optional[str] = typer.Option(None, "--context", help="Override org context for this run (e.g. 'financial services, Azure-based')"),
    executive: bool = typer.Option(False, "--executive", help="Output in plain English for CISOs and managers (no technical jargon)"),
    ticket: Optional[str] = typer.Option(None, "--ticket", help="Create tickets for TRUE_POSITIVEs: jira | pagerduty | servicenow"),
    correlate: bool = typer.Option(False, "--correlate", help="Group related alerts into incidents and generate a combined LLM assessment"),
    correlate_window: int = typer.Option(15, "--correlate-window", help="Time window in minutes for alert correlation (default: 15)", min=1),
) -> None:
    """
    Triage a file of SIEM alerts using an LLM and report verdicts.

    Examples:\n
      solsoc triage alerts.json\n
      solsoc triage alerts.json --since 8h\n
      solsoc triage alerts.json --filter verdict=TP --filter severity=HIGH\n
      solsoc triage alerts.json --from "8:00am" --to "4:00pm"\n
      solsoc triage alerts.json --format html --output report.html\n
      solsoc triage alerts.json --webhook https://hooks.slack.com/...
    """
    from solsoc.config import get_provider
    from solsoc.config_wizard import is_configured, run_wizard
    from solsoc.parsers.auto import detect_and_parse
    from solsoc.triage.engine import run_triage
    from solsoc.triage.ignore import apply_ignore
    from solsoc.triage.since import filter_since
    from solsoc.triage.timefilter import filter_by_time

    # Onboarding wizard — runs only on first use
    if not is_configured():
        run_wizard()

    try:
        content, hint = _read_input(source)
    except typer.Exit:
        raise

    if not content.strip():
        console.print("[bold red]Error:[/bold red] Input is empty.")
        raise typer.Exit(code=1)

    console.print("[dim]Parsing alerts...[/dim]")
    try:
        alerts = detect_and_parse(content, hint=input_format or hint)
    except Exception as exc:
        console.print(f"[bold red]Parse error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not no_ignore:
        alerts, ignored = apply_ignore(alerts)
        if ignored:
            console.print(f"[dim].solsocignore: {ignored} alert(s) skipped.[/dim]")

    if since:
        try:
            alerts = filter_since(alerts, since)
            console.print(f"[dim]--since {since}: {len(alerts)} alert(s) in range.[/dim]")
        except ValueError as exc:
            console.print(f"[bold red]--since error:[/bold red] {exc}")
            raise typer.Exit(code=1)

    if from_time or to_time:
        try:
            alerts = filter_by_time(alerts, from_time, to_time)
            console.print(f"[dim]Time filter applied — {len(alerts)} alert(s) in range.[/dim]")
        except ValueError as exc:
            console.print(f"[bold red]Time filter error:[/bold red] {exc}")
            raise typer.Exit(code=1)

    if not alerts:
        console.print("[yellow]No alerts found in input.[/yellow]")
        raise typer.Exit(code=0)

    console.print(f"[dim]Found {len(alerts)} alert(s). Triaging with [bold]{provider}[/bold]...[/dim]")

    try:
        llm = get_provider(provider, context=context)
    except ValueError as exc:
        console.print(f"[bold red]Provider error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    report = run_triage(alerts, llm, batch_size=batch)

    if executive:
        if output and output.endswith(".html"):
            from solsoc.output.executive_output import render_executive
            render_executive(report, output_path=output)
            console.print(f"[dim]Executive briefing saved to: {output}[/dim]")
        else:
            from solsoc.output.executive_output import print_executive_terminal
            print_executive_terminal(report)
    else:
        _apply_filters_and_output(report, format, output, filter, webhook)

    if ticket:
        from solsoc.ticketing import create_tickets
        try:
            tickets = create_tickets(report, provider=ticket)
            if tickets:
                console.print(f"\n[dim]Tickets created ({ticket}):[/dim]")
                for t in tickets:
                    console.print(f"  [green]✓[/green] {t['alert_title']} → {t.get('url') or t['ticket_id']}")
            else:
                console.print("[dim]No TRUE_POSITIVE results — no tickets created.[/dim]")
        except Exception as exc:
            console.print(f"[yellow]Ticket error:[/yellow] {exc}")

    if correlate:
        from solsoc.output.correlation_output import print_correlation_report
        from solsoc.triage.correlate import correlate_alerts, enrich_incidents_with_llm
        console.print(f"[dim]Correlating alerts (window: {correlate_window}m)...[/dim]")
        incidents, uncorrelated = correlate_alerts(alerts, report.results, window_minutes=correlate_window)
        if incidents:
            console.print("[dim]Generating incident assessments...[/dim]")
            incidents = enrich_incidents_with_llm(incidents, llm)
        print_correlation_report(incidents, uncorrelated)


@app.command()
def pull(
    siems: List[str] = typer.Argument(..., help="SIEM(s) to pull from: wazuh sentinel splunk (space-separated for multiple)"),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider: anthropic | openai | gemini"),
    limit: int = typer.Option(100, "--limit", "-l", help="Max alerts to pull (default: 100)", min=1),
    batch: int = typer.Option(10, "--batch", "-b", help="Alerts per triage batch (default: 10)", min=1),
    format: Optional[str] = typer.Option(None, "--format", "-f", help="Output format: table | json | html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Save to file (.json or .html)"),
    filter: Optional[List[str]] = typer.Option(None, "--filter", help="Filter results: verdict=TP, severity=HIGH"),
    since: Optional[str] = typer.Option(None, "--since", help='Alerts from the last X time: "15h", "8h", "30m", "2d"'),
    from_time: Optional[str] = typer.Option(None, "--from", help='Pull alerts from this time, e.g. "8:00am"'),
    to_time: Optional[str] = typer.Option(None, "--to", help='Pull alerts up to this time, e.g. "4:00pm"'),
    webhook: Optional[str] = typer.Option(None, "--webhook", "-w", help="Webhook URL for Slack/Teams notification"),
    wazuh_url: Optional[str] = typer.Option(None, "--url", help="[Wazuh/Splunk] Base URL"),
    wazuh_user: Optional[str] = typer.Option(None, "--username", help="[Wazuh/Splunk] Username"),
    wazuh_password: Optional[str] = typer.Option(None, "--password", help="[Wazuh/Splunk] Password", hide_input=True),
    wazuh_no_verify: bool = typer.Option(False, "--no-verify-ssl", help="[Wazuh/Splunk] Skip SSL verification"),
    sentinel_sub: Optional[str] = typer.Option(None, "--subscription-id", help="[Sentinel] Azure subscription ID"),
    sentinel_rg: Optional[str] = typer.Option(None, "--resource-group", help="[Sentinel] Resource group name"),
    sentinel_ws: Optional[str] = typer.Option(None, "--workspace-name", help="[Sentinel] Log Analytics workspace name"),
    sentinel_tenant: Optional[str] = typer.Option(None, "--tenant-id", help="[Sentinel] Azure tenant ID"),
    sentinel_client: Optional[str] = typer.Option(None, "--client-id", help="[Sentinel] Service principal client ID"),
    sentinel_secret: Optional[str] = typer.Option(None, "--client-secret", help="[Sentinel] Service principal secret", hide_input=True),
    splunk_query: Optional[str] = typer.Option(None, "--query", "-q", help="[Splunk] SPL search query"),
) -> None:
    """
    Pull alerts directly from one or more SIEMs, triage them, and report verdicts.

    Examples:\n
      solsoc pull wazuh --since 15h\n
      solsoc pull wazuh sentinel splunk --limit 100\n
      solsoc pull wazuh --filter verdict=TP --filter severity=CRITICAL\n
      solsoc pull sentinel --from "8:00am" --to "4:00pm"
    """
    from solsoc.config import (
        get_provider,
        get_sentinel_integration,
        get_splunk_integration,
        get_wazuh_integration,
    )
    from solsoc.triage.engine import run_triage
    from solsoc.triage.since import filter_since
    from solsoc.triage.timefilter import filter_by_time

    # Normalize and validate SIEM names
    siem_names = [s.lower() for s in siems]
    for s in siem_names:
        if s not in ("wazuh", "sentinel", "splunk"):
            console.print(f"[bold red]Error:[/bold red] Unknown SIEM '{s}'. Choose: wazuh | sentinel | splunk")
            raise typer.Exit(code=1)

    try:
        llm = get_provider(provider)
    except ValueError as exc:
        console.print(f"[bold red]Provider error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    # Build integrations
    integrations = []
    try:
        for s in siem_names:
            if s == "wazuh":
                integrations.append(get_wazuh_integration(url=wazuh_url, username=wazuh_user, password=wazuh_password, verify_ssl=not wazuh_no_verify if wazuh_url else None))
            elif s == "sentinel":
                integrations.append(get_sentinel_integration(subscription_id=sentinel_sub, resource_group=sentinel_rg, workspace_name=sentinel_ws, tenant_id=sentinel_tenant, client_id=sentinel_client, client_secret=sentinel_secret))
            else:
                integrations.append(get_splunk_integration(url=wazuh_url, username=wazuh_user, password=wazuh_password, query=splunk_query, verify_ssl=not wazuh_no_verify if wazuh_url else None))
    except ValueError as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    siem_label = " + ".join(s.upper() for s in siem_names)
    console.print(f"[dim]Pulling up to {limit} alerts from [bold]{siem_label}[/bold]...[/dim]")

    # Fetch — parallel if multiple SIEMs, direct if single
    try:
        if len(integrations) == 1:
            alerts = integrations[0].fetch_alerts(limit=limit)
        else:
            from solsoc.integrations.multi import fetch_all
            alerts = fetch_all(integrations, limit=limit)
    except Exception as exc:
        console.print(f"[bold red]Fetch error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if since:
        try:
            alerts = filter_since(alerts, since)
            console.print(f"[dim]--since {since}: {len(alerts)} alert(s) in range.[/dim]")
        except ValueError as exc:
            console.print(f"[bold red]--since error:[/bold red] {exc}")
            raise typer.Exit(code=1)

    if from_time or to_time:
        try:
            alerts = filter_by_time(alerts, from_time, to_time)
            console.print(f"[dim]Time filter applied — {len(alerts)} alert(s) in range.[/dim]")
        except ValueError as exc:
            console.print(f"[bold red]Time filter error:[/bold red] {exc}")
            raise typer.Exit(code=1)

    if not alerts:
        console.print("[yellow]No alerts found.[/yellow]")
        raise typer.Exit(code=0)

    console.print(f"[dim]Pulled {len(alerts)} alert(s). Triaging with [bold]{provider}[/bold]...[/dim]")
    report = run_triage(alerts, llm, batch_size=batch, siem=siem_label)
    _apply_filters_and_output(report, format, output, filter, webhook)


@app.command()
def explain(
    alert_id: str = typer.Argument(..., help="Alert ID from a previous triage run"),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider: anthropic | openai | gemini"),
    source: Optional[str] = typer.Option(None, "--from-file", "-f", help="JSON report file to look up the alert ID in"),
) -> None:
    """
    Get a deep-dive explanation of a specific alert from a previous triage run.

    Examples:\n
      solsoc explain wazuh-001 --from-file results.json\n
      solsoc explain sentinel-a1b2c3 --provider openai
    """
    import json

    from rich.markdown import Markdown

    from solsoc.config import get_provider
    from solsoc.triage.explain import explain_result
    from solsoc.triage.models import TriageResult

    try:
        llm = get_provider(provider)
    except ValueError as exc:
        console.print(f"[bold red]Provider error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    result: TriageResult | None = None

    if source:
        try:
            data = json.loads(Path(source).read_text(encoding="utf-8"))
            for r in data.get("results", []):
                if r.get("alert_id") == alert_id:
                    result = TriageResult(**r)
                    break
        except Exception as exc:
            console.print(f"[bold red]Error reading file:[/bold red] {exc}")
            raise typer.Exit(code=1)

    if not result:
        console.print(f"[bold red]Error:[/bold red] Alert ID '{alert_id}' not found. Run triage with --format json --output results.json first.")
        raise typer.Exit(code=1)

    console.print(f"[dim]Generating deep-dive explanation for [bold]{alert_id}[/bold]...[/dim]")
    console.print()

    explanation = explain_result(result, llm)
    from rich.console import Console as RichConsole
    rc = RichConsole()
    rc.print(Markdown(explanation))


@app.command()
def watch(
    siems: List[str] = typer.Argument(..., help="SIEM(s) to monitor: wazuh sentinel splunk (space-separated for multiple)"),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider: anthropic | openai | gemini"),
    interval: int = typer.Option(60, "--interval", "-i", help="Polling interval in seconds (default: 60)", min=10),
    batch: int = typer.Option(10, "--batch", "-b", help="Alerts per triage batch (default: 10)", min=1),
    webhook: Optional[str] = typer.Option(None, "--webhook", "-w", help="Webhook URL — auto-notifies on CRITICAL/HIGH TPs"),
    wazuh_url: Optional[str] = typer.Option(None, "--url", help="[Wazuh/Splunk] Base URL"),
    wazuh_user: Optional[str] = typer.Option(None, "--username", help="[Wazuh/Splunk] Username"),
    wazuh_password: Optional[str] = typer.Option(None, "--password", help="[Wazuh/Splunk] Password", hide_input=True),
    wazuh_no_verify: bool = typer.Option(False, "--no-verify-ssl", help="Skip SSL verification"),
    sentinel_sub: Optional[str] = typer.Option(None, "--subscription-id", help="[Sentinel] Azure subscription ID"),
    sentinel_rg: Optional[str] = typer.Option(None, "--resource-group", help="[Sentinel] Resource group name"),
    sentinel_ws: Optional[str] = typer.Option(None, "--workspace-name", help="[Sentinel] Log Analytics workspace name"),
    sentinel_tenant: Optional[str] = typer.Option(None, "--tenant-id", help="[Sentinel] Azure tenant ID"),
    sentinel_client: Optional[str] = typer.Option(None, "--client-id", help="[Sentinel] Service principal client ID"),
    sentinel_secret: Optional[str] = typer.Option(None, "--client-secret", help="[Sentinel] Service principal secret", hide_input=True),
    splunk_query: Optional[str] = typer.Option(None, "--query", "-q", help="[Splunk] SPL search query"),
) -> None:
    """
    Continuously monitor one or more SIEMs and triage new alerts as they arrive. Press Ctrl+C to stop.

    Examples:\n
      solsoc watch wazuh --interval 60\n
      solsoc watch wazuh sentinel --interval 120\n
      solsoc watch sentinel --webhook https://hooks.slack.com/...\n
      solsoc watch wazuh sentinel splunk --interval 30 --provider openai
    """
    from solsoc.config import (
        get_provider,
        get_sentinel_integration,
        get_splunk_integration,
        get_wazuh_integration,
    )
    from solsoc.triage.livefeed import run_live_feed

    siem_names = [s.lower() for s in siems]
    for s in siem_names:
        if s not in ("wazuh", "sentinel", "splunk"):
            console.print(f"[bold red]Error:[/bold red] Unknown SIEM '{s}'. Choose: wazuh | sentinel | splunk")
            raise typer.Exit(code=1)

    try:
        llm = get_provider(provider)
    except ValueError as exc:
        console.print(f"[bold red]Provider error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    integrations = []
    try:
        for s in siem_names:
            if s == "wazuh":
                integrations.append(get_wazuh_integration(url=wazuh_url, username=wazuh_user, password=wazuh_password, verify_ssl=not wazuh_no_verify if wazuh_url else None))
            elif s == "sentinel":
                integrations.append(get_sentinel_integration(subscription_id=sentinel_sub, resource_group=sentinel_rg, workspace_name=sentinel_ws, tenant_id=sentinel_tenant, client_id=sentinel_client, client_secret=sentinel_secret))
            else:
                integrations.append(get_splunk_integration(url=wazuh_url, username=wazuh_user, password=wazuh_password, query=splunk_query, verify_ssl=not wazuh_no_verify if wazuh_url else None))
    except ValueError as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    run_live_feed(
        integrations=integrations,
        provider=llm,
        interval_seconds=interval,
        batch_size=batch,
        webhook_url=webhook,
    )


@app.command()
def report(
    source: str = typer.Argument(..., help="JSON triage results file to generate report from"),
    period: str = typer.Option("daily", "--period", help="Report period: daily | weekly"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Save HTML report to this file"),
) -> None:
    """
    Generate a daily or weekly executive summary report from a triage results file.

    Examples:\n
      solsoc report results.json --period daily --output daily-report.html\n
      solsoc report results.json --period weekly --output weekly-report.html
    """
    import json
    import sys

    from solsoc.output.report_output import render_period_report
    from solsoc.triage.models import TriageReport

    if period not in ("daily", "weekly"):
        console.print("[bold red]Error:[/bold red] --period must be 'daily' or 'weekly'")
        raise typer.Exit(code=1)

    try:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
        triage_report = TriageReport(**data)
    except Exception as exc:
        console.print(f"[bold red]Error reading results file:[/bold red] {exc}")
        raise typer.Exit(code=1)

    html = render_period_report(triage_report, period=period, output_path=output)

    if output:
        console.print(f"[dim]{period.capitalize()} report saved to: {output}[/dim]")
    else:
        sys.stdout.write(html)


@app.command()
def watchlist(
    top: Optional[int] = typer.Option(None, "--top", "-n", help="Show only top N entities by score"),
    host: Optional[str] = typer.Option(None, "--host", help="Show history for a specific host"),
    user: Optional[str] = typer.Option(None, "--user", help="Show history for a specific user"),
    days: int = typer.Option(30, "--last", "-l", help="Look back N days (default: 30)", min=1),
    entity_type: Optional[str] = typer.Option(None, "--type", "-t", help="Filter by type: host | user"),
) -> None:
    """
    Show threat scores and watchlist for hosts and users.

    Entities accumulate scores from TRUE_POSITIVE triage results.
    Scores decay over time — older findings contribute less.
    Entities above the threshold appear on the watchlist.

    Examples:\n
      solsoc watchlist\n
      solsoc watchlist --top 10\n
      solsoc watchlist --host web-server-01\n
      solsoc watchlist --user john.smith\n
      solsoc watchlist --type host --last 7
    """
    from rich import box
    from rich.table import Table

    from solsoc.db.store import get_db_path
    from solsoc.db.watchlist import (
        WATCHLIST_THRESHOLD,
        get_entity_history,
        get_scores,
    )

    db_path = get_db_path()

    # Show history for a specific entity
    if host or user:
        entity_name = host or user
        history = get_entity_history(entity_name, db_path=db_path, days=days)
        if not history:
            console.print(f"[yellow]No history found for '{entity_name}' in the last {days} day(s).[/yellow]")
            raise typer.Exit(code=0)

        console.print()
        console.rule(f"[bold blue]Threat history — {entity_name}[/bold blue]")
        console.print()
        for entry in history:
            console.print(
                f"  [dim]{entry['scored_at'][:19]}[/dim]  "
                f"[red]{entry['severity']:<12}[/red]  "
                f"+{entry['points']} pts  "
                f"{entry['alert_title']}"
            )
        console.print()
        return

    # Show watchlist / scores
    scores = get_scores(db_path=db_path, entity_type=entity_type, days=days, top=top)

    if not scores:
        console.print(
            f"[yellow]No threat scores found for the last {days} day(s).[/yellow]\n"
            "  Scores are built automatically from TRUE_POSITIVE triage results."
        )
        raise typer.Exit(code=0)

    console.print()
    console.rule("[bold blue]SolSOC — Threat Scores & Watchlist[/bold blue]")
    console.print(
        f"  [dim]Last {days} day(s) · "
        f"Watchlist threshold: {WATCHLIST_THRESHOLD} pts · "
        f"Scores decay over 30 days[/dim]\n"
    )

    t = Table(box=box.SIMPLE, show_header=True, header_style="bold blue", expand=True)
    t.add_column("Entity", style="bold")
    t.add_column("Type", style="dim")
    t.add_column("Score", justify="right")
    t.add_column("TPs", justify="right")
    t.add_column("Last seen", style="dim")
    t.add_column("Status", justify="center")

    for s in scores:
        status = "[bold red]🚨 WATCHLIST[/bold red]" if s["on_watchlist"] else "[dim]—[/dim]"
        score_style = "bold red" if s["on_watchlist"] else "white"
        last_seen = s["last_seen"].strftime("%Y-%m-%d %H:%M") if s["last_seen"] else "—"
        t.add_row(
            s["entity_name"],
            s["entity_type"],
            f"[{score_style}]{s['score']}[/{score_style}]",
            str(s["tp_count"]),
            last_seen,
            status,
        )

    console.print(t)
    watchlisted = sum(1 for s in scores if s["on_watchlist"])
    if watchlisted:
        console.print(
            f"  [bold red]{watchlisted}[/bold red] entity(ies) on watchlist. "
            f"SolSOC will flag these automatically in future triage runs.\n"
        )


@app.command()
def patterns(
    days: int = typer.Option(7, "--last", "-l", help="Look back N days for pattern detection (default: 7)", min=1),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider for pattern assessment: anthropic | openai | gemini"),
    min_techniques: int = typer.Option(2, "--min-techniques", help="Minimum distinct MITRE technique stages to flag a pattern", min=2),
    min_sessions: int = typer.Option(2, "--min-sessions", help="Minimum separate triage sessions to flag a pattern", min=2),
) -> None:
    """
    Detect multi-stage attack patterns across past triage sessions.

    Analyzes your triage history in SQLite and looks for MITRE technique
    progressions that suggest a coordinated attack campaign across time.

    Examples:\n
      solsoc patterns\n
      solsoc patterns --last 14\n
      solsoc patterns --last 30 --min-sessions 3
    """
    from solsoc.config import get_provider
    from solsoc.db.store import get_db_path
    from solsoc.output.patterns_output import print_patterns_report
    from solsoc.triage.patterns import detect_patterns, enrich_patterns_with_llm

    db_path = get_db_path()
    if not db_path.exists():
        console.print("[yellow]No triage history found. Run some triages first.[/yellow]")
        raise typer.Exit(code=0)

    console.print(f"[dim]Analyzing triage history for the last {days} day(s)...[/dim]")
    detected = detect_patterns(db_path, days=days, min_techniques=min_techniques, min_sessions=min_sessions)

    if detected:
        console.print(f"[dim]Generating pattern assessments with {provider}...[/dim]")
        try:
            llm = get_provider(provider)
            detected = enrich_patterns_with_llm(detected, llm)
        except Exception as exc:
            console.print(f"[yellow]LLM assessment skipped:[/yellow] {exc}")

    print_patterns_report(detected, days=days)


@app.command()
def tune() -> None:
    """
    Analyze your triage override history and get actionable suggestions to improve accuracy.
    Patterns where you consistently override the LLM are flagged — you decide whether to apply each fix.

    Examples:\n
      solsoc tune
    """
    from solsoc.triage.tune import run_tune
    run_tune()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Host to bind to"),
    port: int = typer.Option(8080, "--port", "-p", help="Port to listen on"),
    reload: bool = typer.Option(False, "--reload", help="Auto-reload on code changes (dev mode)"),
) -> None:
    """
    Start the SolSOC REST API server.

    Examples:\n
      solsoc serve\n
      solsoc serve --port 9000\n
      solsoc serve --host 0.0.0.0 --port 8080
    """
    try:
        import uvicorn
    except ImportError:
        console.print("[bold red]Error:[/bold red] API dependencies not installed. Run: pip install 'solsoc[api]'")
        raise typer.Exit(code=1)

    try:
        from solsoc.api import create_app
        create_app()  # validate it builds
    except Exception as exc:
        console.print(f"[bold red]API error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    console.print(f"[bold blue]SolSOC API[/bold blue] running on http://{host}:{port}")
    console.print(f"  Docs: [link]http://{host}:{port}/docs[/link]")
    console.print("  Press Ctrl+C to stop.\n")
    uvicorn.run("solsoc.api:create_app", host=host, port=port, reload=reload, factory=True)


@app.command(name="config")
def config_cmd(
    reset: bool = typer.Option(False, "--reset", help="Re-run the setup wizard from scratch"),
    show: bool = typer.Option(False, "--show", help="Show current configuration"),
) -> None:
    """
    Manage SolSOC environment configuration.

    Examples:\n
      solsoc config          # re-run setup wizard\n
      solsoc config --show   # show current config\n
      solsoc config --reset  # start from scratch
    """
    from solsoc.config_wizard import _CONFIG_PATH, get_config, run_wizard

    if show:
        cfg = get_config()
        if not cfg:
            console.print("[yellow]No configuration found. Run 'solsoc config' to set it up.[/yellow]")
            return
        console.print()
        console.rule("[bold blue]SolSOC — Current Configuration[/bold blue]")
        ctx = cfg.get("context", {})
        for key, value in ctx.items():
            console.print(f"  [bold]{key}:[/bold] {value}")
        console.print(f"\n  [dim]File: {_CONFIG_PATH}[/dim]")
        console.print()
        return

    run_wizard(force=reset or True)


@app.command()
def version() -> None:
    """Show SolSOC version."""
    from importlib.metadata import version as pkg_version
    try:
        v = pkg_version("solsoc")
    except Exception:
        v = "1.1.0-dev"
    typer.echo(f"SolSOC v{v}")


if __name__ == "__main__":
    app()


@app.command()
def interactive(
    source: str = typer.Argument(..., help="Path to alert file (JSON or CSV) or '-' for stdin."),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider: anthropic | openai | gemini"),
    input_format: Optional[str] = typer.Option(None, "--input-format", help="Force input format: json | csv"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Save session decisions to this JSON file"),
    no_ignore: bool = typer.Option(False, "--no-ignore", help="Skip .solsocignore filtering"),
) -> None:
    """
    Triage alerts one by one — review each LLM verdict and accept, reject, or override it.

    Examples:\n
      solsoc interactive alerts.json\n
      solsoc interactive alerts.json --output session.json
    """
    from solsoc.config import get_provider
    from solsoc.parsers.auto import detect_and_parse
    from solsoc.triage.ignore import apply_ignore
    from solsoc.triage.interactive import run_interactive_triage

    try:
        content, hint = _read_input(source)
    except typer.Exit:
        raise

    if not content.strip():
        console.print("[bold red]Error:[/bold red] Input is empty.")
        raise typer.Exit(code=1)

    console.print("[dim]Parsing alerts...[/dim]")
    try:
        alerts = detect_and_parse(content, hint=input_format or hint)
    except Exception as exc:
        console.print(f"[bold red]Parse error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not no_ignore:
        alerts, ignored = apply_ignore(alerts)
        if ignored:
            console.print(f"[dim].solsocignore: {ignored} alert(s) skipped.[/dim]")

    if not alerts:
        console.print("[yellow]No alerts to review.[/yellow]")
        raise typer.Exit(code=0)

    try:
        llm = get_provider(provider)
    except ValueError as exc:
        console.print(f"[bold red]Provider error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    run_interactive_triage(
        alerts=alerts,
        triage_fn=llm.triage,
        provider_name=provider,
        output_path=output,
    )


@app.command()
def stats(
    days: Optional[int] = typer.Option(None, "--last", "-l", help="Show stats for the last N days (e.g. --last 7)"),
    siem: Optional[str] = typer.Option(None, "--siem", "-s", help="Filter by SIEM: wazuh | sentinel | splunk"),
) -> None:
    """
    Show aggregated triage statistics from all past sessions.

    Examples:\n
      solsoc stats\n
      solsoc stats --last 7\n
      solsoc stats --siem wazuh\n
      solsoc stats --last 30 --siem sentinel
    """
    from solsoc.db.store import get_stats
    from solsoc.output.stats_output import print_stats

    label_parts = []
    if days:
        label_parts.append(f"last {days} days")
    if siem:
        label_parts.append(siem)
    label = " · ".join(label_parts) if label_parts else "All time"

    try:
        data = get_stats(days=days, siem=siem)
    except Exception as exc:
        console.print(f"[bold red]Error reading stats:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if data["runs"] == 0:
        console.print("[yellow]No triage sessions found. Run some triages first.[/yellow]")
        raise typer.Exit(code=0)

    print_stats(data, label=label)


@app.command(name="schedule")
def schedule_cmd(
    action: str = typer.Argument(..., help="Action: add | list | stop"),
    siem: Optional[str] = typer.Argument(None, help="SIEM to schedule: wazuh | sentinel | splunk"),
    interval: Optional[str] = typer.Option(None, "--interval", "-i", help="Run every X time: '6h', '30m'"),
    at: Optional[str] = typer.Option(None, "--at", help="Run at specific times: '8:00am,8:00pm'"),
    provider: str = typer.Option("anthropic", "--provider", "-p", help="LLM provider"),
    limit: int = typer.Option(50, "--limit", "-l", help="Max alerts to pull per run"),
    webhook: Optional[str] = typer.Option(None, "--webhook", "-w", help="Webhook URL for notifications"),
    email: Optional[str] = typer.Option(None, "--email", "-e", help="Email address for notifications"),
    all_siems: bool = typer.Option(False, "--all", help="[stop] Remove all schedules"),
) -> None:
    """
    Manage scheduled triage runs.

    Examples:\n
      solsoc schedule add wazuh --interval 6h\n
      solsoc schedule add sentinel --at "8:00am,8:00pm"\n
      solsoc schedule add splunk --interval 2h --webhook https://hooks.slack.com/...\n
      solsoc schedule list\n
      solsoc schedule stop wazuh\n
      solsoc schedule stop --all
    """
    from solsoc.scheduler import add_schedule, list_schedules, remove_schedule

    action = action.lower()

    if action == "list":
        schedules = list_schedules()
        if not schedules:
            console.print("[yellow]No active schedules.[/yellow]")
            return
        console.print()
        console.rule("[bold blue]SolSOC — Active Schedules[/bold blue]")
        for s in schedules:
            timing = f"every {s['interval']}" if s.get("interval") else f"at {s['at']} daily"
            console.print(
                f"  [bold]{s['siem']}[/bold] — {timing} | "
                f"provider: {s.get('provider', 'anthropic')} | "
                f"webhook: {'yes' if s.get('webhook') else 'no'} | "
                f"email: {s.get('email') or 'no'}"
            )
        console.print()
        return

    elif action == "stop":
        if not siem and not all_siems:
            console.print("[bold red]Error:[/bold red] Specify a SIEM or use --all.")
            raise typer.Exit(code=1)
        removed = remove_schedule(siem=siem, all_schedules=all_siems)
        if removed:
            for s in removed:
                console.print(f"[green]✓[/green] Schedule removed for [bold]{s}[/bold].")
        else:
            console.print("[yellow]No matching schedule found.[/yellow]")
        return

    elif action == "add":
        if not siem:
            console.print("[bold red]Error:[/bold red] Specify a SIEM (wazuh | sentinel | splunk).")
            raise typer.Exit(code=1)
        if siem.lower() not in ("wazuh", "sentinel", "splunk"):
            console.print(f"[bold red]Error:[/bold red] Unknown SIEM '{siem}'.")
            raise typer.Exit(code=1)
        try:
            extra = f"--provider {provider} --limit {limit}"
            description = add_schedule(
                siem=siem.lower(),
                interval=interval,
                at=at,
                extra_args=extra,
                webhook=webhook,
                email=email,
            )
            console.print(f"[green]✓[/green] Scheduled [bold]{siem}[/bold] triage {description}.")
            if email:
                console.print(f"  Reports will be sent to [bold]{email}[/bold].")
            if webhook:
                console.print("  Webhook notifications enabled.")
        except Exception as exc:
            console.print(f"[bold red]Schedule error:[/bold red] {exc}")
            raise typer.Exit(code=1)
    else:
        console.print(f"[bold red]Error:[/bold red] Unknown action '{action}'. Use: add | list | stop")
        raise typer.Exit(code=1)
