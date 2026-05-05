"""Tests for R012 — Management API Accessible Without Authentication."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.rules.r012_admin_api_no_auth import R012AdminApiNoAuth

rule = R012AdminApiNoAuth()


def _svc(name: str, props: dict[str, object]) -> Component:
    return Component(
        id=Component.make_id(ComponentType.external_service, name),
        type=ComponentType.external_service,
        name=name,
        discovered_by="n8n_rest_probe",
        confidence=0.95,
        properties=props,
        evidence=[Evidence(source="n8n_rest_api_unauthenticated", detail="unauthenticated")],
    )


def _graph(*comps: Component) -> object:
    b = GraphBuilder(target="http://x", mode="gray_box")
    for c in comps:
        b.add_component(c)
    return b.build()


def test_fires_on_unauthenticated_admin_api() -> None:
    svc = _svc("n8n REST API /rest/settings", {
        "auth_required": False,
        "url": "https://example.n8n.cloud/rest/settings",
        "response_keys": ["data"],
    })
    findings = rule.evaluate(_graph(svc))  # type: ignore[arg-type]

    assert len(findings) == 1
    assert "AGENTRECON-R012" in findings[0].rule_id


def test_no_finding_when_auth_required_true() -> None:
    svc = _svc("n8n REST API /rest/workflows", {
        "auth_required": True,
        "url": "https://example.n8n.cloud/rest/workflows",
    })
    findings = rule.evaluate(_graph(svc))  # type: ignore[arg-type]

    assert findings == []


def test_no_finding_when_auth_required_missing() -> None:
    svc = _svc("some_service", {"url": "https://example.com/api"})
    findings = rule.evaluate(_graph(svc))  # type: ignore[arg-type]

    assert findings == []


def test_fires_on_multiple_unauthenticated_endpoints() -> None:
    s1 = _svc("n8n REST API /rest/settings", {
        "auth_required": False, "url": "https://x/rest/settings", "response_keys": ["data"],
    })
    s2 = _svc("n8n REST API /rest/active-workflows", {
        "auth_required": False, "url": "https://x/rest/active-workflows",
        "response_keys": ["data"],
    })
    findings = rule.evaluate(_graph(s1, s2))  # type: ignore[arg-type]

    assert len(findings) == 2
