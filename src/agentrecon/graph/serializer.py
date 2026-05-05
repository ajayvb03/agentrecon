from __future__ import annotations

from pathlib import Path

from agentrecon.graph.models import AttackSurfaceGraph


def serialize(graph: AttackSurfaceGraph) -> str:
    return graph.model_dump_json(indent=2)


def deserialize(data: str) -> AttackSurfaceGraph:
    return AttackSurfaceGraph.model_validate_json(data)


def write(graph: AttackSurfaceGraph, path: Path) -> None:
    path.write_text(serialize(graph))


def read(path: Path) -> AttackSurfaceGraph:
    return deserialize(path.read_text())
