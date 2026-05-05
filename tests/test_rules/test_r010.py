"""Tests for R010 — Authentication Context Confusion Between Agent Layers."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence
from agentrecon.rules.r010_auth_context_confusion import R010AuthContextConfusion

rule = R010AuthContextConfusion()


def _comp(ctype: ComponentType, name: str) -> Component:
    return Component(
        id=Component.make_id(ctype, name),
        type=ctype,
        name=name,
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="")],
    )


def test_fires_on_auth_context_mismatch() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "public_agent")
    backend = _comp(ComponentType.external_service, "internal_api")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent).add_component(backend)
    # User → agent with no auth ("none"), agent → backend with service account
    b.add_edge(user.id, agent.id, EdgeType.invokes, auth_context="none")
    b.add_edge(agent.id, backend.id, EdgeType.invokes, auth_context="service_account")
    findings = rule.evaluate(b.build())

    assert len(findings) >= 1
    assert "AGENTRECON-R010" in findings[0].rule_id


def test_no_finding_when_auth_contexts_match() -> None:
    a = _comp(ComponentType.agent, "agent_a")
    b_comp = _comp(ComponentType.agent, "agent_b")
    svc = _comp(ComponentType.external_service, "svc")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(a).add_component(b_comp).add_component(svc)
    b.add_edge(a.id, b_comp.id, EdgeType.invokes, auth_context="bearer")
    b.add_edge(b_comp.id, svc.id, EdgeType.invokes, auth_context="bearer")
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_no_auth_context_on_edges() -> None:
    a = _comp(ComponentType.agent, "agent")
    svc = _comp(ComponentType.external_service, "svc")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(a).add_component(svc)
    b.add_edge(a.id, svc.id, EdgeType.invokes)  # no auth_context
    findings = rule.evaluate(b.build())

    assert findings == []


def test_fires_on_three_layer_escalation() -> None:
    # internet (none) → frontend agent (none) → backend agent (service_account)
    user = _comp(ComponentType.user, "user")
    frontend = _comp(ComponentType.agent, "frontend_agent")
    backend = _comp(ComponentType.agent, "backend_agent")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(frontend).add_component(backend)
    b.add_edge(user.id, frontend.id, EdgeType.invokes, auth_context="none")
    b.add_edge(frontend.id, backend.id, EdgeType.invokes, auth_context="service_account")
    findings = rule.evaluate(b.build())

    assert len(findings) >= 1
