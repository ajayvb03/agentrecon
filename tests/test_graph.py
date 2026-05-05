"""Tests for graph models, builder, and serializer."""
from __future__ import annotations

import json
from pathlib import Path

from agentrecon.graph import serializer
from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import (
    AttackSurfaceGraph,
    Component,
    ComponentType,
    Edge,
    EdgeType,
    Evidence,
    Finding,
    Severity,
)


def _agent(name: str = "test-agent") -> Component:
    cid = Component.make_id(ComponentType.agent, name)
    return Component(
        id=cid,
        type=ComponentType.agent,
        name=name,
        discovered_by="test",
        confidence=1.0,
        evidence=[Evidence(source="test", detail="fixture")],
    )


def _tool(name: str, dangerous: bool = False) -> Component:
    cid = Component.make_id(ComponentType.tool, name)
    props = {}
    if dangerous:
        props["dangerous_capability"] = True
        props["capability"] = "code_execution"
    return Component(
        id=cid,
        type=ComponentType.tool,
        name=name,
        discovered_by="test",
        confidence=0.9,
        properties=props,
        evidence=[Evidence(source="test", detail="fixture")],
    )


class TestComponentMakeId:
    def test_deterministic(self) -> None:
        a = Component.make_id(ComponentType.agent, "foo", "ns")
        b = Component.make_id(ComponentType.agent, "foo", "ns")
        assert a == b

    def test_different_types_different_ids(self) -> None:
        a = Component.make_id(ComponentType.agent, "foo")
        b = Component.make_id(ComponentType.tool, "foo")
        assert a != b

    def test_id_length(self) -> None:
        assert len(Component.make_id(ComponentType.agent, "foo")) == 16


class TestEdgeMakeId:
    def test_deterministic(self) -> None:
        a = Edge.make_id("src", "tgt", EdgeType.invokes)
        b = Edge.make_id("src", "tgt", EdgeType.invokes)
        assert a == b

    def test_type_matters(self) -> None:
        a = Edge.make_id("src", "tgt", EdgeType.invokes)
        b = Edge.make_id("src", "tgt", EdgeType.reads_from)
        assert a != b


class TestGraphBuilder:
    def test_add_component(self) -> None:
        builder = GraphBuilder(target="http://example.com", mode="gray_box")
        comp = _agent()
        builder.add_component(comp)
        graph = builder.build()
        assert len(graph.components) == 1
        assert graph.components[0].id == comp.id

    def test_deduplicates_components(self) -> None:
        builder = GraphBuilder(target="http://example.com", mode="gray_box")
        comp = _agent()
        builder.add_component(comp).add_component(comp)
        assert len(builder.build().components) == 1

    def test_add_edge(self) -> None:
        builder = GraphBuilder(target="http://example.com", mode="gray_box")
        agent = _agent()
        tool = _tool("bash_exec")
        builder.add_component(agent).add_component(tool)
        builder.add_edge(agent.id, tool.id, EdgeType.invokes, user_controlled=True)
        graph = builder.build()
        assert len(graph.edges) == 1
        assert graph.edges[0].user_controlled is True

    def test_deduplicates_edges(self) -> None:
        builder = GraphBuilder(target="http://example.com", mode="gray_box")
        agent = _agent()
        tool = _tool("bash_exec")
        builder.add_component(agent).add_component(tool)
        builder.add_edge(agent.id, tool.id, EdgeType.invokes)
        builder.add_edge(agent.id, tool.id, EdgeType.invokes)
        assert len(builder.build().edges) == 1

    def test_build_returns_graph(self) -> None:
        graph = GraphBuilder(target="http://example.com", mode="gray_box").build()
        assert isinstance(graph, AttackSurfaceGraph)
        assert graph.target == "http://example.com"
        assert graph.mode == "gray_box"


class TestGraphQueries:
    def setup_method(self) -> None:
        self.agent = _agent()
        self.tool = _tool("run_code", dangerous=True)
        builder = GraphBuilder(target="http://example.com", mode="gray_box")
        builder.add_component(self.agent).add_component(self.tool)
        builder.add_edge(self.agent.id, self.tool.id, EdgeType.invokes, user_controlled=True)
        self.graph = builder.build()

    def test_get_component(self) -> None:
        comp = self.graph.get_component(self.agent.id)
        assert comp is not None
        assert comp.name == "test-agent"

    def test_get_component_missing(self) -> None:
        assert self.graph.get_component("nonexistent") is None

    def test_get_components_by_type(self) -> None:
        agents = self.graph.get_components_by_type(ComponentType.agent)
        assert len(agents) == 1
        tools = self.graph.get_components_by_type(ComponentType.tool)
        assert len(tools) == 1

    def test_get_outgoing_edges(self) -> None:
        edges = self.graph.get_outgoing_edges(self.agent.id)
        assert len(edges) == 1
        assert edges[0].target == self.tool.id

    def test_get_incoming_edges(self) -> None:
        edges = self.graph.get_incoming_edges(self.tool.id)
        assert len(edges) == 1
        assert edges[0].source == self.agent.id


class TestSerializer:
    def test_round_trip(self) -> None:
        agent = _agent()
        builder = GraphBuilder(target="http://example.com", mode="gray_box")
        builder.add_component(agent)
        original = builder.build()
        original.findings.append(
            Finding(
                rule_id="AGENTRECON-R001",
                rule_name="Test",
                severity=Severity.high,
                evidence="test evidence",
                why_it_matters="matters",
                attacker_could="do stuff",
            )
        )

        json_str = serializer.serialize(original)
        recovered = serializer.deserialize(json_str)

        assert recovered.target == original.target
        assert len(recovered.components) == 1
        assert len(recovered.findings) == 1
        assert recovered.findings[0].severity == Severity.high

    def test_write_read(self, tmp_path: Path) -> None:
        graph = GraphBuilder(target="http://example.com", mode="gray_box").build()
        path = tmp_path / "surface.json"
        serializer.write(graph, path)
        recovered = serializer.read(path)
        assert recovered.target == graph.target

    def test_json_is_valid(self) -> None:
        graph = GraphBuilder(target="http://example.com", mode="gray_box").build()
        json_str = serializer.serialize(graph)
        data = json.loads(json_str)
        assert "target" in data
        assert "components" in data
        assert "edges" in data
        assert "findings" in data
