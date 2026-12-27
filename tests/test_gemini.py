from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

genai = pytest.importorskip("google.generativeai")

from solsoc.llm.gemini_provider import GeminiProvider  # noqa: E402
from solsoc.triage.correlate import CorrelatedIncident, enrich_incidents_with_llm  # noqa: E402
from solsoc.triage.explain import explain_result  # noqa: E402
from solsoc.triage.models import Alert  # noqa: E402
from solsoc.triage.patterns import AttackPattern, enrich_patterns_with_llm  # noqa: E402

REPLY = {"verdict": "TRUE_POSITIVE", "severity": "HIGH", "reason": "r", "recommended_action": "a",
         "confidence_score": 90, "assessment": "story"}


def test_every_gemini_call_uses_the_current_model(monkeypatch):
    """Google's API is replaced; the real SDK still builds each model from its name."""
    used = []

    def fake(self, prompt, **kwargs):
        used.append(self.model_name)
        return SimpleNamespace(text=json.dumps(REPLY))

    monkeypatch.setattr(genai.GenerativeModel, "generate_content", fake)
    provider = GeminiProvider(api_key="test")
    alert = Alert(id="1", title="t")
    result = provider.triage(alert)
    assert (result.verdict, result.error) == ("TRUE_POSITIVE", None)
    assert "story" in explain_result(result, provider)
    assert enrich_incidents_with_llm([CorrelatedIncident(1, [alert], [result])], provider)[0].assessment == "story"
    assert enrich_patterns_with_llm([AttackPattern(1)], provider)[0].assessment == "story"
    assert used == ["models/gemini-3.8-flash"] * 4
