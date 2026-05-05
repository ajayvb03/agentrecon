from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule


class R013CommunityNodesEnabled(RiskRule):
    id = "AGENTRECON-R013"
    name = "Community Nodes Enabled on n8n Instance"
    severity = Severity.high
    description = (
        "n8n community nodes are enabled. Community nodes are third-party npm packages "
        "that execute arbitrary code inside the n8n process with full system access."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for comp in graph.get_components_by_type(ComponentType.external_service):
            if not comp.properties.get("community_nodes_enabled"):
                continue

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[comp.id],
                    evidence=(
                        "communityNodesEnabled=true in /rest/settings. "
                        "Any workflow can install and execute arbitrary npm packages."
                    ),
                    why_it_matters=(
                        "Community nodes run as npm packages inside the n8n worker process. "
                        "A malicious or compromised community node has full filesystem, "
                        "network, and process access — equivalent to code execution on the host."
                    ),
                    attacker_could=(
                        "Install a malicious community node via a workflow (or social-engineer "
                        "an admin to do so) to achieve persistent code execution on the n8n host, "
                        "exfiltrate all stored credentials, or pivot to internal services."
                    ),
                )
            )

        return findings
