from __future__ import annotations

import sys
from pathlib import Path

import tomli_w

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
from rich.console import Console
from rich.prompt import Prompt

console = Console()

_CONFIG_PATH = Path.home() / ".solsoc" / "config.toml"


def get_config() -> dict:
    """Load the current config. Returns empty dict if not set up yet."""
    if _CONFIG_PATH.exists():
        with open(_CONFIG_PATH, "rb") as f:
            return tomllib.load(f)
    return {}


def save_config(config: dict) -> None:
    """Save config to ~/.solsoc/config.toml."""
    _CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_PATH, "wb") as f:
        tomli_w.dump(config, f)


def is_configured() -> bool:
    """Check if the user has already run the onboarding wizard."""
    return _CONFIG_PATH.exists()


def run_wizard(force: bool = False) -> dict:
    """
    Run the onboarding wizard. Only runs once unless force=True.
    Returns the saved config dict.
    """
    if is_configured() and not force:
        return get_config()

    console.print()
    console.rule("[bold blue]Welcome to SolSOC![/bold blue]")
    console.print(
        "\n  Let's set up your environment context. This helps the AI make better\n"
        "  decisions tailored to your organization.\n\n"
        "  [dim]Press Enter to skip any question. "
        "You can update this anytime with: [bold]solsoc config[/bold][/dim]\n"
    )

    config: dict = {"context": {}}

    industry = Prompt.ask(
        "  [bold]Industry / sector[/bold] (e.g. financial services, healthcare, tech)",
        default="",
    ).strip()
    if industry:
        config["context"]["industry"] = industry

    size = Prompt.ask(
        "  [bold]Organization size[/bold] (e.g. 500 employees, 10,000+)",
        default="",
    ).strip()
    if size:
        config["context"]["size"] = size

    infra = Prompt.ask(
        "  [bold]Infrastructure[/bold] (e.g. Azure, AWS, GCP, On-premise, Hybrid)",
        default="",
    ).strip()
    if infra:
        config["context"]["infrastructure"] = infra

    compliance = Prompt.ask(
        "  [bold]Compliance frameworks[/bold] (e.g. SOC 2, ISO 27001, DORA — leave blank if none)",
        default="",
    ).strip()
    if compliance:
        config["context"]["compliance"] = compliance

    hours = Prompt.ask(
        "  [bold]Business hours[/bold] (e.g. 8:00am-6:00pm CET)",
        default="",
    ).strip()
    if hours:
        config["context"]["business_hours"] = hours

    remote = Prompt.ask(
        "  [bold]Remote work policy[/bold]",
        choices=["yes", "no", "hybrid", "skip"],
        default="skip",
    ).strip()
    if remote != "skip":
        config["context"]["remote_work"] = remote

    assets = Prompt.ask(
        "  [bold]High-value assets to flag[/bold] (hostnames/patterns, comma-separated — leave blank to skip)",
        default="",
    ).strip()
    if assets:
        config["context"]["high_value_assets"] = [a.strip() for a in assets.split(",")]

    save_config(config)

    console.print()
    console.print(f"  [green]✓[/green] Configuration saved to [dim]{_CONFIG_PATH}[/dim]")
    console.print("  [dim]Update anytime with: [bold]solsoc config[/bold][/dim]")
    console.print()

    return config


def build_context_string(config: dict | None = None) -> str | None:
    """
    Build a context string from the config to inject into the LLM prompt.
    Returns None if no context is configured.
    """
    cfg = config or get_config()
    ctx = cfg.get("context", {})
    if not ctx:
        return None

    parts = []
    if ctx.get("industry"):
        parts.append(f"Industry: {ctx['industry']}")
    if ctx.get("size"):
        parts.append(f"Organization size: {ctx['size']}")
    if ctx.get("infrastructure"):
        parts.append(f"Infrastructure: {ctx['infrastructure']}")
    if ctx.get("compliance"):
        parts.append(f"Compliance frameworks: {ctx['compliance']}")
    if ctx.get("business_hours"):
        parts.append(f"Business hours: {ctx['business_hours']}")
    if ctx.get("remote_work"):
        parts.append(f"Remote work policy: {ctx['remote_work']}")
    if ctx.get("high_value_assets"):
        assets = ", ".join(ctx["high_value_assets"])
        parts.append(f"High-value assets (treat with elevated severity): {assets}")

    return "\n".join(parts) if parts else None
