"""Tests for R004 — LLM Output Rendered Without Sanitization."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence
from agentrecon.rules.r004_unsanitized_output import R004UnsanitizedOutput

rule = R004UnsanitizedOutput()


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


def test_fires_when_agent_writes_to_html_sink_no_guardrail() -> None:
    agent = _comp(ComponentType.agent, "agent")
    sink = _comp(ComponentType.data_sink, "frontend", {"html_render": True})

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent).add_component(sink)
    b.add_edge(agent.id, sink.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1
    assert "AGENTRECON-R004" in findings[0].rule_id


def test_fires_on_markdown_render_flag() -> None:
    agent = _comp(ComponentType.agent, "agent")
    sink = _comp(ComponentType.data_sink, "chat_ui", {"markdown_render": True})

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent).add_component(sink)
    b.add_edge(agent.id, sink.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1


def test_no_finding_when_guardrail_present() -> None:
    agent = _comp(ComponentType.agent, "agent")
    sink = _comp(ComponentType.data_sink, "frontend", {"html_render": True})
    guard = _comp(ComponentType.guardrail, "sanitizer")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent).add_component(sink).add_component(guard)
    b.add_edge(agent.id, sink.id, EdgeType.writes_to)
    b.add_edge(guard.id, sink.id, EdgeType.is_filtered_by)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_sink_has_no_render_flag() -> None:
    agent = _comp(ComponentType.agent, "agent")
    sink = _comp(ComponentType.data_sink, "log_file")  # no render flags

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(agent).add_component(sink)
    b.add_edge(agent.id, sink.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_no_agent_writes_to_sink() -> None:
    # Some other tool writes to the sink, not an agent
    tool = _comp(ComponentType.tool, "exporter")
    sink = _comp(ComponentType.data_sink, "frontend", {"html_render": True})

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(tool).add_component(sink)
    b.add_edge(tool.id, sink.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert findings == []
