"""Tests for R013 — Community Nodes Enabled on n8n Instance."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.rules.r013_community_nodes_enabled import R013CommunityNodesEnabled

rule = R013CommunityNodesEnabled()


def _cfg(community_nodes: bool) -> Component:
    return Component(
        id=Component.make_id(ComponentType.external_service, "n8n_instance_config"),
        type=ComponentType.external_service,
        name="n8n Instance Config",
        discovered_by="n8n_settings_probe",
        confidence=1.0,
        properties={
            "community_nodes_enabled": community_nodes,
            "auth_method": "email",
            "source": "/rest/settings",
            "auth_required": False,
        },
        evidence=[Evidence(source="n8n_settings", detail="parsed from /rest/settings")],
    )


def _graph(*comps: Component) -> object:
    b = GraphBuilder(target="http://x", mode="gray_box")
    for c in comps:
        b.add_component(c)
    return b.build()


def test_fires_when_community_nodes_enabled() -> None:
    findings = rule.evaluate(_graph(_cfg(True)))  # type: ignore[arg-type]
    assert len(findings) == 1
    assert findings[0].rule_id == "AGENTRECON-R013"
    assert "community" in findings[0].evidence.lower()


def test_no_finding_when_community_nodes_disabled() -> None:
    findings = rule.evaluate(_graph(_cfg(False)))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_when_no_instance_config_component() -> None:
    b = GraphBuilder(target="http://x", mode="gray_box")
    findings = rule.evaluate(b.build())  # type: ignore[arg-type]
    assert findings == []
