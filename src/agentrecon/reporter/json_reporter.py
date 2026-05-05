from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph
from agentrecon.graph.serializer import serialize


def render(graph: AttackSurfaceGraph) -> str:
    return serialize(graph)
