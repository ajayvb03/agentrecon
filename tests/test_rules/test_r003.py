"""Tests for R003 — System Prompt Likely Contains Secrets."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.rules.r003_system_prompt_secrets import R003SystemPromptSecrets

rule = R003SystemPromptSecrets()


def _agent(system_prompt: str = "") -> Component:
    return Component(
        id=Component.make_id(ComponentType.agent, "agent"),
        type=ComponentType.agent,
        name="agent",
        discovered_by="test",
        confidence=1.0,
        properties={"system_prompt": system_prompt},
        evidence=[Evidence(source="test", detail="")],
    )


def _graph(agent: Component) -> object:
    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent)
    return b.build()


def test_fires_on_high_entropy_token() -> None:
    # 32-char random-looking token → entropy ≥ 4.2 bits/char
    secret = "sk-aBcDeFgHiJkLmNoPqRsTuVwXyZ12345"
    findings = rule.evaluate(_graph(_agent(f"You are helpful. Token: {secret}")))  # type: ignore[arg-type]
    assert len(findings) == 1
    assert "AGENTRECON-R003" in findings[0].rule_id


def test_fires_on_secret_keyword() -> None:
    findings = rule.evaluate(_graph(_agent("Use api_key=supersecret to call the API")))  # type: ignore[arg-type]
    assert len(findings) == 1


def test_fires_on_bearer_token() -> None:
    token = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    findings = rule.evaluate(_graph(_agent(token)))  # type: ignore[arg-type]
    assert len(findings) >= 1


def test_no_finding_on_clean_prompt() -> None:
    findings = rule.evaluate(_graph(_agent("You are a helpful assistant for Acme Corp.")))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_when_no_system_prompt() -> None:
    findings = rule.evaluate(_graph(_agent("")))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_on_short_low_entropy_token() -> None:
    # Short or low-entropy strings should not trigger
    findings = rule.evaluate(_graph(_agent("System: you are ACME-BOT-v1")))  # type: ignore[arg-type]
    assert findings == []
