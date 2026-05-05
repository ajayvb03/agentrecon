"""Tests for R006 — MCP Server Lacks Authentication."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.rules.r006_mcp_no_auth import R006MCPNoAuth

rule = R006MCPNoAuth()


def _svc(name: str, props: dict[str, object]) -> Component:
    return Component(
        id=Component.make_id(ComponentType.external_service, name),
        type=ComponentType.external_service,
        name=name,
        discovered_by="test",
        confidence=1.0,
        properties=props,
        evidence=[Evidence(source="test", detail="")],
    )


def _graph(*comps: Component) -> object:
    b = GraphBuilder(target="http://x", mode="gray_box")
    for c in comps:
        b.add_component(c)
    return b.build()


def test_fires_on_mcp_without_auth() -> None:
    mcp = _svc("mcp_server", {"protocol": "mcp", "auth_required": False, "url": "http://mcp"})
    findings = rule.evaluate(_graph(mcp))  # type: ignore[arg-type]
    assert len(findings) == 1
    assert "AGENTRECON-R006" in findings[0].rule_id


def test_no_finding_when_mcp_has_auth() -> None:
    mcp = _svc("mcp_server", {"protocol": "mcp", "auth_required": True, "url": "http://mcp"})
    findings = rule.evaluate(_graph(mcp))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_for_non_mcp_service() -> None:
    svc = _svc("rest_api", {"protocol": "http", "auth_required": False})
    findings = rule.evaluate(_graph(svc))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_when_auth_required_missing() -> None:
    # auth_required defaults to True if absent
    mcp = _svc("mcp_server", {"protocol": "mcp", "url": "http://mcp"})
    findings = rule.evaluate(_graph(mcp))  # type: ignore[arg-type]
    assert findings == []
