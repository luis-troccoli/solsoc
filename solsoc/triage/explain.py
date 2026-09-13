from __future__ import annotations

from solsoc.llm.base import LLMProvider
from solsoc.triage.models import TriageResult

EXPLAIN_SYSTEM_PROMPT = """You are a senior SOC analyst and incident responder with 10+ years of \
experience. A junior analyst has asked you to explain a security alert verdict in depth so they \
can learn and act on it effectively.

Provide a detailed, structured explanation covering:
1. What happened — what the alert is actually describing in plain language
2. Why this verdict — the specific evidence and reasoning behind the TRUE_POSITIVE / \
FALSE_POSITIVE / NEEDS_REVIEW classification
3. Attack context — if a MITRE ATT&CK technique was identified, explain what that technique is, \
how attackers use it, and what the kill chain looks like
4. Investigation steps — concrete, ordered steps the analyst should take right now
5. Containment — if this is a TRUE_POSITIVE, what to do to stop the threat from spreading
6. What to look for next — related indicators, log sources, or lateral movement patterns to hunt for

Write in plain English, as if explaining to a junior analyst on the phone. Be specific, not generic."""


def explain_result(result: TriageResult, provider: LLMProvider) -> str:
    """Generate a deep-dive explanation for a single triage result."""

    user_prompt = f"""Please explain this triage result in detail:

Alert ID: {result.alert_id}
Alert title: {result.alert_title}
Verdict: {result.verdict}
Severity: {result.severity}
Confidence: {result.confidence_score}%
MITRE technique: {result.mitre_technique or 'None identified'}
Reason: {result.reason}
Recommended action: {result.recommended_action}

Provide a thorough explanation following your structured format."""

    # Use the provider's client directly for a plain-text response
    if provider.name == "anthropic":
        message = provider.client.messages.create(
            model=provider.model,
            max_tokens=1500,
            system=EXPLAIN_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )
        return message.content[0].text

    elif provider.name == "openai":
        response = provider.client.chat.completions.create(
            model=provider.model,
            max_tokens=1500,
            messages=[
                {"role": "system", "content": EXPLAIN_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        )
        return response.choices[0].message.content or ""

    elif provider.name == "gemini":
        import google.generativeai as genai
        model = genai.GenerativeModel(
            model_name=provider.model,
            system_instruction=EXPLAIN_SYSTEM_PROMPT,
        )
        response = model.generate_content(user_prompt)
        return response.text or ""

    return "Explanation not available for this provider."
