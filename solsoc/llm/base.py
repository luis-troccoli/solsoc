from __future__ import annotations

from abc import ABC, abstractmethod

from solsoc.triage.models import Alert, TriageResult


class LLMProvider(ABC):
    """Base class for all LLM providers."""

    name: str = "base"
    context: str | None = None  # organization context injected into prompts

    @abstractmethod
    def triage(self, alert: Alert) -> TriageResult:
        """Triage a single alert and return a verdict."""
        ...

    def _build_prompt(self, alert: Alert) -> str:
        """Build the user prompt, injecting org context if available."""
        from solsoc.triage.prompt import build_user_prompt
        return build_user_prompt(alert, context=self.context)

    def _parse_response(self, alert: Alert, raw_text: str) -> TriageResult:
        """Parse the JSON response from the LLM into a TriageResult."""
        import json
        import re

        cleaned = re.sub(r"```(?:json)?|```", "", raw_text).strip()

        try:
            data = json.loads(cleaned)
            raw_confidence = data.get("confidence_score", 50)
            confidence = max(0, min(100, int(raw_confidence)))
            return TriageResult(
                alert_id=alert.id,
                alert_title=alert.title,
                verdict=data["verdict"],
                severity=data["severity"],
                reason=data["reason"],
                reasoning=data.get("reasoning") or None,
                recommended_action=data["recommended_action"],
                confidence_score=confidence,
                mitre_technique=data.get("mitre_technique") or None,
                provider=self.name,
            )
        except (json.JSONDecodeError, KeyError) as exc:
            return TriageResult(
                alert_id=alert.id,
                alert_title=alert.title,
                verdict="NEEDS_REVIEW",
                severity="MEDIUM",
                reason="SolSOC could not parse the LLM response — review manually.",
                recommended_action="Investigate this alert manually.",
                confidence_score=0,
                provider=self.name,
                error=f"Parse error: {exc} | Raw response: {raw_text[:200]}",
            )
