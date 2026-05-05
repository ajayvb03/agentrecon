from __future__ import annotations

from abc import ABC, abstractmethod

from agentrecon.graph.models import AttackSurfaceGraph, Finding, Severity


class RiskRule(ABC):
    id: str
    name: str
    severity: Severity
    description: str

    @abstractmethod
    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        """Pure function: inspect the graph, return zero or more findings.

        Must not make network calls, mutate the graph, or have side effects.
        """
        ...
