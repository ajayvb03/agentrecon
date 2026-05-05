"""Tests for R009 — Untrusted Document Sources Feed RAG Without Filtering."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, EdgeType, Evidence
from agentrecon.rules.r009_untrusted_rag_source import R009UntrustedRAGSource

rule = R009UntrustedRAGSource()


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


def test_fires_when_untrusted_source_writes_to_rag() -> None:
    user = _comp(ComponentType.user, "user")
    source = _comp(ComponentType.data_source, "web_upload", {"untrusted": True})
    rag = _comp(ComponentType.rag_store, "vector_db")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(source).add_component(rag)
    b.add_edge(user.id, source.id, EdgeType.invokes, user_controlled=True)
    b.add_edge(source.id, rag.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1
    assert "AGENTRECON-R009" in findings[0].rule_id


def test_infers_untrusted_from_user_controlled_incoming_edge() -> None:
    user = _comp(ComponentType.user, "user")
    source = _comp(ComponentType.data_source, "chat_upload")  # no explicit untrusted flag
    rag = _comp(ComponentType.rag_store, "vector_db")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(user).add_component(source).add_component(rag)
    b.add_edge(user.id, source.id, EdgeType.invokes, user_controlled=True)
    b.add_edge(source.id, rag.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert len(findings) == 1


def test_no_finding_when_guardrail_present() -> None:
    source = _comp(ComponentType.data_source, "web_upload", {"untrusted": True})
    rag = _comp(ComponentType.rag_store, "vector_db")
    guard = _comp(ComponentType.guardrail, "sanitizer")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(source).add_component(rag).add_component(guard)
    b.add_edge(source.id, rag.id, EdgeType.writes_to)
    b.add_edge(guard.id, rag.id, EdgeType.is_filtered_by)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_source_not_untrusted() -> None:
    source = _comp(ComponentType.data_source, "internal_db")  # no user_controlled
    rag = _comp(ComponentType.rag_store, "vector_db")

    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(source).add_component(rag)
    b.add_edge(source.id, rag.id, EdgeType.writes_to)
    findings = rule.evaluate(b.build())

    assert findings == []


def test_no_finding_when_no_rag_stores() -> None:
    source = _comp(ComponentType.data_source, "web_upload", {"untrusted": True})
    b = GraphBuilder(target="http://x", mode="gray_box")
    b.add_component(source)
    findings = rule.evaluate(b.build())

    assert findings == []
