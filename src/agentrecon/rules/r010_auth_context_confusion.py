from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, EdgeType, Finding, Severity
from agentrecon.rules.base import RiskRule


class R010AuthContextConfusion(RiskRule):
    id = "AGENTRECON-R010"
    name = "Authentication Context Confusion Between Agent Layers"
    severity = Severity.medium
    description = (
        "Adjacent edges carry different authentication contexts, creating a trust "
        "escalation path where a lower-trust component can drive a higher-trust one."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for edge in graph.edges:
            if edge.type not in (EdgeType.invokes, EdgeType.passes_through):
                continue
            if not edge.auth_context:
                continue

            # Look at outgoing edges from the target — they represent what the target can invoke
            for downstream_edge in graph.get_outgoing_edges(edge.target):
                if not downstream_edge.auth_context:
                    continue
                if downstream_edge.auth_context == edge.auth_context:
                    continue

                source_comp = graph.get_component(edge.source)
                target_comp = graph.get_component(edge.target)
                dest_comp = graph.get_component(downstream_edge.target)

                source_name = source_comp.name if source_comp else edge.source
                target_name = target_comp.name if target_comp else edge.target
                dest_name = dest_comp.name if dest_comp else downstream_edge.target

                findings.append(
                    Finding(
                        rule_id=self.id,
                        rule_name=self.name,
                        severity=self.severity,
                        affected_components=[edge.source, edge.target, downstream_edge.target],
                        affected_edges=[edge.id, downstream_edge.id],
                        evidence=(
                            f"Auth context mismatch: '{source_name}' → '{target_name}' uses "
                            f"'{edge.auth_context}', but '{target_name}' → '{dest_name}' uses "
                            f"'{downstream_edge.auth_context}'."
                        ),
                        why_it_matters=(
                            "A component that receives unauthenticated or low-privilege requests"
                            " can forward those requests to a layer that operates with higher"
                            " privileges, if the intermediate layer performs no authorization"
                            " check."
                        ),
                        attacker_could=(
                            "Send requests as an unauthenticated user to the public-facing agent"
                            " layer, which forwards them to an internally-trusted service layer"
                            " using a high-privilege service account — gaining unauthorized"
                            " access to privileged operations."
                        ),
                    )
                )

        return findings
