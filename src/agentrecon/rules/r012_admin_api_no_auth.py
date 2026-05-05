from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule


class R012AdminApiNoAuth(RiskRule):
    id = "AGENTRECON-R012"
    name = "Management API Accessible Without Authentication"
    severity = Severity.high
    description = (
        "An internal management or administration API endpoint responded to unauthenticated "
        "requests, leaking instance metadata or operational state."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for comp in graph.get_components_by_type(ComponentType.external_service):
            if comp.discovered_by != "n8n_rest_probe":
                continue
            if comp.properties.get("auth_required") is not False:
                continue

            url = str(comp.properties.get("url", comp.name))
            keys = comp.properties.get("response_keys", [])

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[comp.id],
                    evidence=(
                        f"Management endpoint '{url}' returned unauthenticated JSON"
                        f" (top-level keys: {keys})."
                    ),
                    why_it_matters=(
                        "Unauthenticated admin APIs expose instance configuration, version"
                        " details, workflow lists, and credential type inventories. This"
                        " information directly aids targeted exploitation of the deployment."
                    ),
                    attacker_could=(
                        "Read /rest/settings to enumerate n8n version and instance ID for"
                        " targeted exploit selection; read /rest/workflows to map all active"
                        " automations and their trigger conditions without authentication."
                    ),
                )
            )

        return findings
