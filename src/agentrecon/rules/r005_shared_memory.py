from __future__ import annotations

from collections import defaultdict

from agentrecon.graph.models import (
    AttackSurfaceGraph,
    ComponentType,
    EdgeType,
    Finding,
    Severity,
)
from agentrecon.rules.base import RiskRule


class R005SharedMemory(RiskRule):
    id = "AGENTRECON-R005"
    name = "Multiple Agents Share Memory Without Scope Isolation"
    severity = Severity.medium
    description = (
        "Two or more agent components share the same memory store with no scope "
        "isolation, allowing cross-agent state contamination."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        # Map memory_store → list of agent IDs that access it
        memory_agents: dict[str, list[str]] = defaultdict(list)
        memory_edges: dict[str, list[str]] = defaultdict(list)

        for store in graph.get_components_by_type(ComponentType.memory_store):
            for edge in graph.get_edges_for(store.id):
                if edge.type not in (EdgeType.reads_from, EdgeType.writes_to):
                    continue
                other_id = edge.source if edge.target == store.id else edge.target
                comp = graph.get_component(other_id)
                if comp and comp.type == ComponentType.agent:
                    memory_agents[store.id].append(comp.id)
                    memory_edges[store.id].append(edge.id)

        for store_id, agent_ids in memory_agents.items():
            unique_agents = list(dict.fromkeys(agent_ids))  # preserve order, deduplicate
            if len(unique_agents) < 2:
                continue

            store_comp = graph.get_component(store_id)
            store_name = store_comp.name if store_comp else store_id

            # Flag if auth contexts differ (different trust levels sharing state)
            auth_contexts = set()
            for edge in graph.get_edges_for(store_id):
                if edge.auth_context:
                    auth_contexts.add(edge.auth_context)
            cross_trust = len(auth_contexts) > 1

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=Severity.high if cross_trust else self.severity,
                    affected_components=[store_id] + unique_agents,
                    affected_edges=memory_edges[store_id],
                    evidence=(
                        f"Memory store '{store_name}' is shared by"
                        f" {len(unique_agents)} agents"
                        f"{' with different auth contexts' if cross_trust else ''}."
                    ),
                    why_it_matters=(
                        "Shared memory with no scope isolation lets a compromised or lower-trust"
                        " agent write malicious instructions that a higher-trust agent later"
                        " reads and executes."
                    ),
                    attacker_could=(
                        "Inject adversarial content via a low-trust agent (e.g., one processing"
                        " untrusted web content) into shared memory, poisoning the context of a"
                        " higher-trust agent (e.g., one that sends emails or executes code)."
                    ),
                )
            )

        return findings
