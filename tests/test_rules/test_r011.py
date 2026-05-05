"""Tests for R011 — Agent Endpoint Accessible Without Authentication."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence
from agentrecon.rules.r011_no_auth_endpoint import R011NoAuthEndpoint

rule = R011NoAuthEndpoint()


def _comp(ctype: ComponentType, name: str) -> Component:
    return Component(
        id=Component.make_id(ctype, name),
        type=ctype,
        name=name,
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="")],
    )


def test_fires_when_trust_boundary_crossed_with_no_auth() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "agent")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent)
    b.add_edge(
        user.id, agent.id, EdgeType.invokes,
        user_controlled=True,
        crosses_trust_boundary=True,
        auth_context=None,
    )
    findings = rule.evaluate(b.build())

    assert len(findings) == 1
    assert "AGENTRECON-R011" in findings[0].rule_id


def test_no_finding_when_auth_present() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "agent")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent)
    b.add_edge(
        user.id, agent.id, EdgeType.invokes,
        user_controlled=True,
        crosses_trust_boundary=True,
        auth_context="bearer",
    )
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_no_trust_boundary() -> None:
    a1 = _comp(ComponentType.agent, "agent1")
    a2 = _comp(ComponentType.agent, "agent2")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(a1).add_component(a2)
    # Internal edge, no trust boundary crossing
    b.add_edge(a1.id, a2.id, EdgeType.invokes, user_controlled=True, crosses_trust_boundary=False)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_not_user_controlled() -> None:
    svc_a = _comp(ComponentType.external_service, "svc_a")
    svc_b = _comp(ComponentType.external_service, "svc_b")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(svc_a).add_component(svc_b)
    b.add_edge(
        svc_a.id, svc_b.id, EdgeType.invokes,
        user_controlled=False,
        crosses_trust_boundary=True,
    )
    findings = rule.evaluate(b.build())

    assert findings == []
