from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, Component, Edge, EdgeType


class GraphBuilder:
    def __init__(self, target: str, mode: str) -> None:
        self._graph = AttackSurfaceGraph(target=target, mode=mode)

    def add_component(self, component: Component) -> GraphBuilder:
        if not any(c.id == component.id for c in self._graph.components):
            self._graph.components.append(component)
        return self

    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType,
        *,
        data_type: str | None = None,
        user_controlled: bool = False,
        crosses_trust_boundary: bool = False,
        auth_context: str | None = None,
    ) -> GraphBuilder:
        edge_id = Edge.make_id(source, target, edge_type)
        if not any(e.id == edge_id for e in self._graph.edges):
            self._graph.edges.append(
                Edge(
                    id=edge_id,
                    source=source,
                    target=target,
                    type=edge_type,
                    data_type=data_type,
                    user_controlled=user_controlled,
                    crosses_trust_boundary=crosses_trust_boundary,
                    auth_context=auth_context,
                )
            )
        return self

    def build(self) -> AttackSurfaceGraph:
        return self._graph
