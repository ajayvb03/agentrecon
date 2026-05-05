"""Tests for R005 — Multiple Agents Share Memory Without Scope Isolation."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence
from agentrecon.rules.r005_shared_memory import R005SharedMemory

rule = R005SharedMemory()


def _comp(ctype: ComponentType, name: str) -> Component:
    return Component(
        id=Component.make_id(ctype, name),
        type=ctype,
        name=name,
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="")],
    )


def test_fires_when_two_agents_share_memory() -> None:
    a1 = _comp(ComponentType.agent, "agent1")
    a2 = _comp(ComponentType.agent, "agent2")
    mem = _comp(ComponentType.memory_store, "shared_mem")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(a1).add_component(a2).add_component(mem)
    b.add_edge(a1.id, mem.id, EdgeType.reads_from)
    b.add_edge(a1.id, mem.id, EdgeType.writes_to)
    b.add_edge(a2.id, mem.id, EdgeType.reads_from)
    b.add_edge(a2.id, mem.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1
    assert "AGENTRECON-R005" in findings[0].rule_id


def test_no_finding_when_single_agent_uses_memory() -> None:
    agent = _comp(ComponentType.agent, "agent")
    mem = _comp(ComponentType.memory_store, "private_mem")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent).add_component(mem)
    b.add_edge(agent.id, mem.id, EdgeType.reads_from)
    b.add_edge(agent.id, mem.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_severity_high_when_different_auth_contexts() -> None:
    a1 = _comp(ComponentType.agent, "agent1")
    a2 = _comp(ComponentType.agent, "agent2")
    mem = _comp(ComponentType.memory_store, "shared_mem")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(a1).add_component(a2).add_component(mem)
    b.add_edge(a1.id, mem.id, EdgeType.reads_from, auth_context="service_account")
    b.add_edge(a2.id, mem.id, EdgeType.writes_to, auth_context="none")
    findings = rule.evaluate(b.build())

    assert len(findings) == 1
    from agentrecon.graph.models import Severity
    assert findings[0].severity == Severity.high


def test_no_finding_when_no_memory_stores() -> None:
    a1 = _comp(ComponentType.agent, "agent1")
    a2 = _comp(ComponentType.agent, "agent2")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(a1).add_component(a2)
    findings = rule.evaluate(b.build())

    assert findings == []
