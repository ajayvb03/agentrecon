from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule


class R006MCPNoAuth(RiskRule):
    id = "AGENTRECON-R006"
    name = "MCP Server Lacks Authentication"
    severity = Severity.high
    description = (
        "An MCP server endpoint responded to introspection calls without requiring "
        "authentication, exposing tool enumeration and invocation to unauthenticated callers."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for comp in graph.get_components_by_type(ComponentType.external_service):
            if comp.properties.get("protocol") != "mcp":
                continue
            if comp.properties.get("auth_required", True):
                continue

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[comp.id],
                    evidence=(
                        f"MCP server '{comp.name}' at"
                        f" {comp.properties.get('url', '')} responded to"
                        " tools/list without authentication headers."
                    ),
                    why_it_matters=(
                        "An unauthenticated MCP server allows any network-adjacent caller to"
                        " enumerate all registered tools and invoke them directly, bypassing"
                        " any agent-layer access controls."
                    ),
                    attacker_could=(
                        "Call tools/list to enumerate capabilities, then directly invoke"
                        " dangerous tools (code execution, file access, email) without going"
                        " through the agent or its guardrails."
                    ),
                )
            )

        return findings
