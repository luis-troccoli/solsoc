from __future__ import annotations

import pytest
from pathlib import Path

from solsoc.config_wizard import (
    build_context_string,
    get_config,
    is_configured,
    save_config,
)


@pytest.fixture
def tmp_config(tmp_path, monkeypatch):
    """Redirect config path to a temp directory."""
    config_file = tmp_path / "config.toml"
    monkeypatch.setattr("solsoc.config_wizard._CONFIG_PATH", config_file)
    return config_file


class TestConfigWizard:
    def test_not_configured_initially(self, tmp_config):
        assert not is_configured()

    def test_save_and_load(self, tmp_config):
        cfg = {"context": {"industry": "financial services", "size": "2000 employees"}}
        save_config(cfg)
        assert is_configured()
        loaded = get_config()
        assert loaded["context"]["industry"] == "financial services"

    def test_build_context_string_empty(self, tmp_config):
        save_config({})
        result = build_context_string()
        assert result is None

    def test_build_context_string_full(self, tmp_config):
        cfg = {
            "context": {
                "industry": "financial services",
                "size": "2000 employees",
                "infrastructure": "Azure",
                "compliance": "SOC 2, DORA",
                "business_hours": "8:00am-6:00pm CET",
                "remote_work": "no",
                "high_value_assets": ["payment-server-*", "db-prod-*"],
            }
        }
        save_config(cfg)
        result = build_context_string()
        assert result is not None
        assert "financial services" in result
        assert "Azure" in result
        assert "SOC 2" in result
        assert "payment-server-*" in result

    def test_build_context_string_partial(self, tmp_config):
        cfg = {"context": {"industry": "healthcare"}}
        save_config(cfg)
        result = build_context_string()
        assert result is not None
        assert "healthcare" in result

    def test_context_injected_into_prompt(self, tmp_config):
        from solsoc.triage.prompt import build_user_prompt
        from solsoc.triage.models import Alert
        alert = Alert(id="test", title="Test alert")
        ctx = "financial services, Azure-based"
        prompt = build_user_prompt(alert, context=ctx)
        assert "ORGANIZATION CONTEXT" in prompt
        assert "financial services" in prompt

    def test_no_context_prompt_unchanged(self, tmp_config):
        from solsoc.triage.prompt import build_user_prompt
        from solsoc.triage.models import Alert
        alert = Alert(id="test", title="Test alert")
        prompt = build_user_prompt(alert, context=None)
        assert "ORGANIZATION CONTEXT" not in prompt
        assert "Test alert" in prompt
