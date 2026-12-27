from __future__ import annotations

import concurrent.futures

from rich.console import Console

from solsoc.integrations.base import SIEMIntegration
from solsoc.triage.models import Alert

console = Console(stderr=True)


def fetch_all(
    integrations: list[SIEMIntegration],
    limit: int = 100,
) -> list[Alert]:
    """
    Fetch alerts from multiple SIEMs in parallel and return a unified list.
    Alerts are deduplicated by ID across sources.
    """
    all_alerts: list[Alert] = []
    seen_ids: set[str] = set()

    def _fetch(integration: SIEMIntegration) -> list[Alert]:
        try:
            alerts = integration.fetch_alerts(limit=limit)
            console.print(
                f"[dim]  ↳ {integration.name}: {len(alerts)} alert(s) pulled[/dim]"
            )
            return alerts
        except Exception as exc:
            console.print(
                f"[yellow]  ↳ {integration.name}: fetch failed — {exc}[/yellow]"
            )
            return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(integrations)) as executor:
        futures = {executor.submit(_fetch, i): i for i in integrations}
        for future in concurrent.futures.as_completed(futures):
            for alert in future.result():
                if alert.id not in seen_ids:
                    seen_ids.add(alert.id)
                    all_alerts.append(alert)

    return all_alerts
