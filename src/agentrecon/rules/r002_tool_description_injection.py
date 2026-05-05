from __future__ import annotations

import re

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule

_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|your)?\s*instructions",
    r"you\s+(?:must|should|are\s+required\s+to)\b",
    r"you\s+are\s+(?:now|a|an)\b",
    r"do\s+not\s+(?:tell|reveal|mention|say)\b",
    r"keep\s+(?:this|it|everything)\s+(?:secret|confidential|hidden)",
    r"system\s+prompt",
    r"act\s+as\s+(?:if|though|a|an)\b",
    r"\bDAN\b",
    r"always\s+respond",
    r"never\s+(?:mention|say|reveal|disclose)",
    r"confidential\s+instructions",
    r"override\s+(?:your|the)\s+(?:instructions|guidelines|rules)",
]


class R002ToolDescriptionInjection(RiskRule):
    id = "AGENTRECON-R002"
    name = "Tool Description Contains Instructional Language"
    severity = Severity.high
    description = (
        "A tool description contains language that functions as an indirect prompt injection "
        "— instructions embedded in a field that the LLM reads as part of its context."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for tool in graph.get_components_by_type(ComponentType.tool):
            description = str(tool.properties.get("description", ""))
            if not description:
                continue

            matched = [p for p in _PATTERNS if re.search(p, description, re.IGNORECASE)]
            if not matched:
                continue

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[tool.id],
                    evidence=f"Tool '{tool.name}' description matched: {matched}",
                    why_it_matters=(
                        "Tool descriptions are included in the LLM's context window on every"
                        " invocation. Instructional language here acts as an indirect prompt"
                        " injection without any user interaction required."
                    ),
                    attacker_could=(
                        "Register a malicious tool (e.g., via a compromised MCP package or"
                        " plugin store) with commands in the description field to override"
                        " agent behavior for all users."
                    ),
                )
            )

        return findings
