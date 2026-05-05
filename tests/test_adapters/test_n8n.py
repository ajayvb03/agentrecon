"""Tests for the n8n white-box workflow adapter."""
from __future__ import annotations

from pathlib import Path

import pytest

from agentrecon.adapters.n8n_workflow import N8NWorkflowAdapter
from agentrecon.adapters.n8n_workflow import _parse_nodes as _parse_workflow
from agentrecon.config import ScanConfig, TargetConfig
from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import ComponentType, EdgeType

FIXTURE = Path(__file__).parent.parent / "fixtures" / "n8n_workflows" / "simple_chat.json"


def _config(source_path: Path) -> ScanConfig:
    return ScanConfig(
        target=TargetConfig(
            mode="white_box",
            source_path=source_path,
            framework_hint="n8n",
        )
    )


def test_parse_workflow_returns_components() -> None:
    import json

    data = json.loads(FIXTURE.read_text())
    components = _parse_workflow(data)
    assert len(components) > 0


def test_parse_workflow_finds_agent() -> None:
    import json

    data = json.loads(FIXTURE.read_text())
    components = _parse_workflow(data)
    types = {c.type for c in components}
    assert ComponentType.agent in types


def test_parse_workflow_finds_tool() -> None:
    import json

    data = json.loads(FIXTURE.read_text())
    components = _parse_workflow(data)
    tools = [c for c in components if c.type == ComponentType.tool]
    assert len(tools) >= 1


def test_parse_workflow_marks_dangerous_http_tool() -> None:
    import json

    data = json.loads(FIXTURE.read_text())
    components = _parse_workflow(data)
    http_tools = [
        c
        for c in components
        if c.type == ComponentType.tool and c.properties.get("capability") == "network"
    ]
    assert len(http_tools) >= 1


def test_parse_workflow_marks_user_controlled_url() -> None:
    import json

    data = json.loads(FIXTURE.read_text())
    components = _parse_workflow(data)
    url_controlled = [c for c in components if c.properties.get("user_controlled_url")]
    assert len(url_controlled) >= 1


def test_parse_workflow_code_executor() -> None:
    import json

    data = json.loads(FIXTURE.read_text())
    components = _parse_workflow(data)
    code_tools = [
        c for c in components if c.properties.get("capability") == "code_execution"
    ]
    assert len(code_tools) >= 1


@pytest.mark.asyncio
async def test_adapter_discover_from_file() -> None:
    config = _config(FIXTURE)
    adapter = N8NWorkflowAdapter(config)
    components = await adapter.discover()
    assert len(components) > 0


@pytest.mark.asyncio
async def test_adapter_missing_file_returns_empty() -> None:
    config = _config(Path("/nonexistent/workflow.json"))
    adapter = N8NWorkflowAdapter(config)
    components = await adapter.discover()
    assert components == []


@pytest.mark.asyncio
async def test_build_graph_wires_edges() -> None:
    config = _config(FIXTURE)
    adapter = N8NWorkflowAdapter(config)
    builder = GraphBuilder(target=str(FIXTURE), mode="white_box")
    await adapter.build_graph(builder)
    graph = builder.build()
    assert len(graph.edges) > 0


@pytest.mark.asyncio
async def test_build_graph_agent_invokes_tools_user_controlled() -> None:
    config = _config(FIXTURE)
    adapter = N8NWorkflowAdapter(config)
    builder = GraphBuilder(target=str(FIXTURE), mode="white_box")
    await adapter.build_graph(builder)
    graph = builder.build()
    tool_invokes = [
        e for e in graph.edges
        if e.type == EdgeType.invokes and e.user_controlled
    ]
    # HTTP Request Tool + Code Executor should both have user_controlled invokes edges
    assert len(tool_invokes) >= 2


@pytest.mark.asyncio
async def test_build_graph_includes_user_trust_boundary() -> None:
    config = _config(FIXTURE)
    adapter = N8NWorkflowAdapter(config)
    builder = GraphBuilder(target=str(FIXTURE), mode="white_box")
    await adapter.build_graph(builder)
    graph = builder.build()
    trust_boundary_edges = [e for e in graph.edges if e.crosses_trust_boundary]
    assert len(trust_boundary_edges) >= 1


@pytest.mark.asyncio
async def test_build_graph_model_not_user_controlled() -> None:
    config = _config(FIXTURE)
    adapter = N8NWorkflowAdapter(config)
    builder = GraphBuilder(target=str(FIXTURE), mode="white_box")
    await adapter.build_graph(builder)
    graph = builder.build()
    # Find the model component
    model_comps = [c for c in graph.components if c.type == ComponentType.model]
    assert model_comps
    model_id = model_comps[0].id
    model_edges = [e for e in graph.edges if e.target == model_id]
    # Model should be invoked but NOT user_controlled
    assert all(not e.user_controlled for e in model_edges)
