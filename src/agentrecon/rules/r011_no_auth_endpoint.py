from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule


class R011NoAuthEndpoint(RiskRule):
    id = "AGENTRECON-R011"
    name = "Agent Endpoint Accessible Without Authentication"
    severity = Severity.high
    description = (
        "An agent or service endpoint is reachable from the internet across a trust boundary "
        "with no authentication requirement."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for edge in graph.edges:
            if not edge.crosses_trust_boundary:
                continue
            if not edge.user_controlled:
                continue
            # None auth_context = no authentication configured on this path
            if edge.auth_context and edge.auth_context != "none":
                continue

            target = graph.get_component(edge.target)
            if target is None:
                continue
            if target.type not in (ComponentType.agent, ComponentType.external_service):
                continue

            source = graph.get_component(edge.source)
            source_name = source.name if source else edge.source

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[edge.source, edge.target],
                    affected_edges=[edge.id],
                    evidence=(
                        f"'{source_name}' → '{target.name}' crosses a trust boundary"
                        " with no authentication context on the edge."
                    ),
                    why_it_matters=(
                        "Any internet-connected client can send arbitrary messages to the agent"
                        " without proving identity. Combined with tool access, this means any"
                        " attacker can attempt to drive the agent's capabilities."
                    ),
                    attacker_could=(
                        "Send crafted chat messages directly to the webhook — no credentials"
                        " required — to attempt prompt injection, tool abuse, or enumeration"
                        " of the agent's system prompt and capabilities."
                    ),
                )
            )

        return findings
