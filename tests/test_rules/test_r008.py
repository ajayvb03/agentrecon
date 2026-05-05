"""Tests for R008 — External API Call Uses User-Controllable URL (SSRF)."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence
from agentrecon.rules.r008_ssrf_vector import R008SSRFVector

rule = R008SSRFVector()


def _comp(ctype: ComponentType, name: str, props: dict[str, object] | None = None) -> Component:
    return Component(
        id=Component.make_id(ctype, name),
        type=ctype,
        name=name,
        discovered_by="test",
        confidence=1.0,
        properties=props or {},
        evidence=[Evidence(source="test", detail="")],
    )


def test_fires_on_http_tool_with_url_param_user_reachable() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "agent")
    tool = _comp(ComponentType.tool, "http_request", {
        "capability": "network",
        "user_controlled_url": True,
    })

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent).add_component(tool)
    b.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    b.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1
    assert "AGENTRECON-R008" in findings[0].rule_id


def test_fires_on_url_parameter_in_schema() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "agent")
    tool = _comp(ComponentType.tool, "fetch_url", {
        "capability": "network",
        "parameters": [{"name": "url", "type": "string"}],
    })

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent).add_component(tool)
    b.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    b.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1


def test_no_finding_when_not_user_reachable() -> None:
    agent = _comp(ComponentType.agent, "agent")
    tool = _comp(ComponentType.tool, "http_request", {
        "capability": "network",
        "user_controlled_url": True,
    })

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent).add_component(tool)
    # No user_controlled edge
    b.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=False)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_no_url_param() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "agent")
    tool = _comp(ComponentType.tool, "http_tool_fixed_url", {"capability": "network"})

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent).add_component(tool)
    b.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    b.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_on_non_network_tool() -> None:
    user = _comp(ComponentType.user, "user")
    agent = _comp(ComponentType.agent, "agent")
    tool = _comp(ComponentType.tool, "calculator", {
        "parameters": [{"name": "url", "type": "string"}],  # url param but not network tool
    })

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(agent).add_component(tool)
    b.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    b.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    findings = rule.evaluate(b.build())

    assert findings == []
