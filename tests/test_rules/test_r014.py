"""Tests for R014 — adjacent resolving subdomain non-2xx."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, Evidence, Severity
from agentrecon.rules.r014_adjacent_subdomain import R014AdjacentSubdomain

RULE = R014AdjacentSubdomain()
TARGET = "https://api.acme.com/chat"


def _make_subdomain_comp(status_code: int, name: str = "api.acme.com") -> Component:
    comp_id = Component.make_id(ComponentType.external_service, name, TARGET)
    return Component(
        id=comp_id,
        type=ComponentType.external_service,
        name=name,
        discovered_by="subdomain_discovery",
        confidence=0.85,
        properties={
            "url": f"https://{name}",
            "status_code": status_code,
        },
        evidence=[Evidence(source="dns_and_http_probe", detail="resolved and probed")],
    )


def _graph_with(comp: Component):
    builder = GraphBuilder(target=TARGET, mode="black_box")
    builder.add_component(comp)
    return builder.build()


def test_fires_on_404_subdomain() -> None:
    comp = _make_subdomain_comp(404)
    graph = _graph_with(comp)
    findings = RULE.evaluate(graph)
    assert len(findings) == 1
    assert findings[0].severity == Severity.info
    assert "404" in findings[0].evidence


def test_fires_on_500_subdomain() -> None:
    comp = _make_subdomain_comp(500)
    graph = _graph_with(comp)
    findings = RULE.evaluate(graph)
    assert len(findings) == 1
    assert "500" in findings[0].evidence


def test_does_not_fire_on_200_subdomain() -> None:
    comp = _make_subdomain_comp(200)
    graph = _graph_with(comp)
    findings = RULE.evaluate(graph)
    assert findings == []


def test_does_not_fire_on_non_subdomain_component() -> None:
    comp_id = Component.make_id(ComponentType.external_service, "some_service", TARGET)
    comp = Component(
        id=comp_id,
        type=ComponentType.external_service,
        name="some_service",
        discovered_by="n8n_rest_probe",  # not subdomain_discovery
        confidence=0.95,
        properties={"status_code": 404},
        evidence=[],
    )
    graph = _graph_with(comp)
    findings = RULE.evaluate(graph)
    assert findings == []
