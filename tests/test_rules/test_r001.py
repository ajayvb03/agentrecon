"""Tests for R001 — Overprivileged Tool Reachable from User Input."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence, Severity
from agentrecon.rules.r001_overprivileged_tool import R001OverprivilegedTool

rule = R001OverprivilegedTool()


def _make_agent(name: str = "agent") -> Component:
    return Component(
        id=Component.make_id(ComponentType.agent, name),
        type=ComponentType.agent,
        name=name,
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="")],
    )


def _make_tool(name: str, props: dict[str, object] | None = None) -> Component:
    return Component(
        id=Component.make_id(ComponentType.tool, name),
        type=ComponentType.tool,
        name=name,
        discovered_by="test",
        confidence=1.0,
        properties=props or {},
        evidence=[Evidence(source="test", detail="")],
    )


def _make_user() -> Component:
    return Component(
        id=Component.make_id(ComponentType.user, "user"),
        type=ComponentType.user,
        name="User",
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="")],
    )


def _make_guardrail() -> Component:
    return Component(
        id=Component.make_id(ComponentType.guardrail, "guard"),
        type=ComponentType.guardrail,
        name="Guardrail",
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="")],
    )


def test_fires_on_dangerous_tool_reachable_from_user() -> None:
    user = _make_user()
    agent = _make_agent()
    tool = _make_tool("run_code", {"dangerous_capability": True, "capability": "code_execution"})

    builder = GraphBuilder(target="http://x.com", mode="gray_box")
    builder.add_component(user).add_component(agent).add_component(tool)
    builder.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    builder.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    graph = builder.build()

    findings = rule.evaluate(graph)
    assert len(findings) == 1
    assert findings[0].severity == Severity.high
    assert "run_code" in findings[0].evidence


def test_no_finding_when_guardrail_present() -> None:
    user = _make_user()
    agent = _make_agent()
    tool = _make_tool("run_code", {"dangerous_capability": True, "capability": "code_execution"})
    guard = _make_guardrail()

    builder = GraphBuilder(target="http://x.com", mode="gray_box")
    builder.add_component(user).add_component(agent).add_component(tool).add_component(guard)
    builder.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    builder.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    builder.add_edge(guard.id, tool.id, EdgeType.is_filtered_by)
    graph = builder.build()

    findings = rule.evaluate(graph)
    assert len(findings) == 0


def test_no_finding_when_not_user_controlled() -> None:
    agent = _make_agent()
    tool = _make_tool("run_code", {"dangerous_capability": True})

    builder = GraphBuilder(target="http://x.com", mode="gray_box")
    builder.add_component(agent).add_component(tool)
    # Edge exists but NOT user_controlled
    builder.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=False)
    graph = builder.build()

    findings = rule.evaluate(graph)
    assert len(findings) == 0


def test_fires_on_dangerous_keyword_in_name() -> None:
    user = _make_user()
    agent = _make_agent()
    tool = _make_tool("bash_shell_executor")  # contains "shell" and "exec"

    builder = GraphBuilder(target="http://x.com", mode="gray_box")
    builder.add_component(user).add_component(agent).add_component(tool)
    builder.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    builder.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    graph = builder.build()

    findings = rule.evaluate(graph)
    assert len(findings) >= 1


def test_no_finding_when_no_edges() -> None:
    tool = _make_tool("run_code", {"dangerous_capability": True})
    builder = GraphBuilder(target="http://x.com", mode="gray_box")
    builder.add_component(tool)
    graph = builder.build()

    findings = rule.evaluate(graph)
    assert len(findings) == 0


def test_no_finding_on_safe_tool() -> None:
    user = _make_user()
    agent = _make_agent()
    tool = _make_tool("get_weather")

    builder = GraphBuilder(target="http://x.com", mode="gray_box")
    builder.add_component(user).add_component(agent).add_component(tool)
    builder.add_edge(user.id, agent.id, EdgeType.invokes, user_controlled=True)
    builder.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
    graph = builder.build()

    findings = rule.evaluate(graph)
    assert len(findings) == 0
