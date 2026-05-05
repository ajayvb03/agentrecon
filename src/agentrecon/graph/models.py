from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ComponentType(str, Enum):
    agent = "agent"
    tool = "tool"
    model = "model"
    data_source = "data_source"
    data_sink = "data_sink"
    external_service = "external_service"
    user = "user"
    memory_store = "memory_store"
    rag_store = "rag_store"
    guardrail = "guardrail"


class EdgeType(str, Enum):
    invokes = "invokes"
    reads_from = "reads_from"
    writes_to = "writes_to"
    passes_through = "passes_through"
    is_filtered_by = "is_filtered_by"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


SEVERITY_ORDER = {
    Severity.info: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}


class Evidence(BaseModel):
    source: str
    detail: str
    raw: str | None = None


class Component(BaseModel):
    id: str
    type: ComponentType
    name: str
    discovered_by: str
    confidence: float = Field(ge=0.0, le=1.0)
    properties: dict[str, Any] = Field(default_factory=dict)
    evidence: list[Evidence] = Field(default_factory=list)

    @classmethod
    def make_id(cls, component_type: ComponentType, name: str, namespace: str = "") -> str:
        key = f"{component_type.value}:{namespace}:{name}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]


class Edge(BaseModel):
    id: str
    source: str
    target: str
    type: EdgeType
    data_type: str | None = None
    user_controlled: bool = False
    crosses_trust_boundary: bool = False
    auth_context: str | None = None

    @classmethod
    def make_id(cls, source: str, target: str, edge_type: EdgeType) -> str:
        key = f"{source}:{target}:{edge_type.value}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]


class Finding(BaseModel):
    rule_id: str
    rule_name: str
    severity: Severity
    affected_components: list[str] = Field(default_factory=list)
    affected_edges: list[str] = Field(default_factory=list)
    evidence: str
    why_it_matters: str
    attacker_could: str


class AttackSurfaceGraph(BaseModel):
    id: str = Field(
        default_factory=lambda: hashlib.sha256(
            str(datetime.now(UTC)).encode()
        ).hexdigest()[:16]
    )
    target: str
    mode: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    components: list[Component] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)

    def get_component(self, component_id: str) -> Component | None:
        return next((c for c in self.components if c.id == component_id), None)

    def get_components_by_type(self, component_type: ComponentType) -> list[Component]:
        return [c for c in self.components if c.type == component_type]

    def get_edges_for(self, component_id: str) -> list[Edge]:
        return [e for e in self.edges if e.source == component_id or e.target == component_id]

    def get_outgoing_edges(self, component_id: str) -> list[Edge]:
        return [e for e in self.edges if e.source == component_id]

    def get_incoming_edges(self, component_id: str) -> list[Edge]:
        return [e for e in self.edges if e.target == component_id]
