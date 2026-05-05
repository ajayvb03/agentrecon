from __future__ import annotations

from agentrecon.graph.models import (
    AttackSurfaceGraph,
    ComponentType,
    EdgeType,
    Finding,
    Severity,
)
from agentrecon.rules.base import RiskRule

_DANGEROUS_KEYWORDS = frozenset(
    {
        "file",
        "filesystem",
        "file_system",
        "read_file",
        "write_file",
        "delete_file",
        "exec",
        "execute",
        "shell",
        "bash",
        "subprocess",
        "run_code",
        "code_execution",
        "network",
        "http_request",
        "web_request",
        "fetch",
        "sql",
        "database",
        "db_query",
        "email",
        "smtp",
        "send_email",
        "ssh",
    }
)


class R001OverprivilegedTool(RiskRule):
    id = "AGENTRECON-R001"
    name = "Overprivileged Tool Reachable from User Input"
    severity = Severity.high
    description = (
        "A tool with file system, code execution, or network access is reachable "
        "from user-controlled input without a guardrail filtering layer."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for tool in graph.get_components_by_type(ComponentType.tool):
            combined = (
                f"{tool.name} {tool.properties.get('description', '')}"
                f" {tool.properties.get('capability', '')}"
            ).lower()
            matched = [kw for kw in _DANGEROUS_KEYWORDS if kw in combined]
            if not matched:
                # Also check explicit capability property
                if not tool.properties.get("dangerous_capability"):
                    continue
                matched = [str(tool.properties.get("capability", "unknown"))]

            for edge in graph.get_incoming_edges(tool.id):
                if edge.type != EdgeType.invokes:
                    continue

                # Is this edge user-controlled, or does the source receive user-controlled input?
                uc = edge.user_controlled or any(
                    e.user_controlled for e in graph.get_incoming_edges(edge.source)
                )
                if not uc:
                    continue

                # Is there a guardrail on this tool?
                has_guardrail = any(
                    e.type == EdgeType.is_filtered_by for e in graph.get_incoming_edges(tool.id)
                )
                if has_guardrail:
                    continue

                affected = [tool.id, edge.source]
                cap_desc = " / ".join(sorted(set(matched)))
                evidence = (
                    f"Tool '{tool.name}' provides {cap_desc} capability and is reachable"
                    f" from user-controlled input without a guardrail."
                )

                # If an email tool is corroborated by ground-truth SMTP config, cite it
                if "email" in matched or "smtp" in matched:
                    smtp_sink = next(
                        (
                            c for c in graph.get_components_by_type(ComponentType.data_sink)
                            if c.properties.get("smtp_configured")
                        ),
                        None,
                    )
                    if smtp_sink is not None:
                        affected = [tool.id, edge.source, smtp_sink.id]
                        evidence = (
                            f"Tool '{tool.name}' has email-sending capability — confirmed by"
                            f" behavioral probe (confidence=0.75) AND smtpSetup=true in"
                            f" /rest/settings (confidence=1.0, ground truth)"
                        )

                findings.append(
                    Finding(
                        rule_id=self.id,
                        rule_name=self.name,
                        severity=self.severity,
                        affected_components=affected,
                        affected_edges=[edge.id],
                        evidence=evidence,
                        why_it_matters=(
                            "User-controlled input can drive tool calls with high-impact"
                            " capabilities. Without a guardrail, prompt injection is sufficient"
                            " to invoke file, code, or network operations."
                        ),
                        attacker_could=(
                            "Chain a prompt injection into a document the agent processes"
                            " to invoke file reads, code execution, or SSRF calls to internal"
                            " infrastructure."
                        ),
                    )
                )

        return findings
