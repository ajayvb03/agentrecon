from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule


class R014AdjacentSubdomain(RiskRule):
    id = "AGENTRECON-R014"
    name = "Resolving Subdomain Returns Non-2xx Response"
    severity = Severity.info
    description = (
        "A subdomain under the target's base domain resolves via DNS but returns a non-2xx "
        "HTTP response. Resolving subdomains with unexpected response codes may indicate "
        "shadow APIs, misconfigured services, or infrastructure no longer in active use."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for comp in graph.get_components_by_type(ComponentType.external_service):
            if comp.discovered_by != "subdomain_discovery":
                continue
            status_code = comp.properties.get("status_code")
            if not isinstance(status_code, int):
                continue
            if 200 <= status_code < 300:
                continue

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[comp.id],
                    evidence=(
                        f"Subdomain '{comp.name}' resolves in DNS but returned"
                        f" HTTP {status_code}. URL: {comp.properties.get('url', 'unknown')}"
                    ),
                    why_it_matters=(
                        "A resolving subdomain that does not serve a normal response may be "
                        "a shadow API endpoint, a partially decommissioned service, or an "
                        "internal service inadvertently exposed. Its security posture is "
                        "likely lower than the main application."
                    ),
                    attacker_could=(
                        "Probe the subdomain for unauthenticated endpoints, path traversal, "
                        "or API methods that were removed from the main surface but remain "
                        "accessible here. Non-2xx subdomains are frequently overlooked in "
                        "access control reviews."
                    ),
                )
            )

        return findings
