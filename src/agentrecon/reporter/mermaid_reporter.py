from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Severity

# Mermaid shape per component type.
# user: (">", "]") would be the asymmetric shape but Mermaid requires the label
# BEFORE the closing bracket which conflicts with quoted labels — use plain rect.
_SHAPES: dict[ComponentType, tuple[str, str]] = {
    ComponentType.agent: ("[[", "]]"),
    ComponentType.tool: ("[/", "/]"),
    ComponentType.model: ("[(", ")]"),
    ComponentType.data_source: ("([", "])"),
    ComponentType.data_sink: ("([", "])"),
    ComponentType.external_service: ("[", "]"),
    ComponentType.user: ("([", "])"),
    ComponentType.memory_store: ("[(", ")]"),
    ComponentType.rag_store: ("[(", ")]"),
    ComponentType.guardrail: ("{", "}"),
}

_FINDING_STYLE = {
    Severity.critical: "fill:#c0392b,color:#fff",
    Severity.high: "fill:#e67e22,color:#fff",
    Severity.medium: "fill:#f1c40f,color:#000",
    Severity.low: "fill:#3498db,color:#fff",
    Severity.info: "fill:#95a5a6,color:#fff",
}


def _node_id(component_id: str) -> str:
    return f"n{component_id[:8]}"


def _escape(text: str) -> str:
    return text.replace('"', "'").replace("\n", " ")[:40]


def render(graph: AttackSurfaceGraph) -> str:
    lines = ["graph LR"]

    # Nodes
    for comp in graph.components:
        nid = _node_id(comp.id)
        open_br, close_br = _SHAPES.get(comp.type, ("[", "]"))
        label = _escape(f"{comp.type.value}: {comp.name}")
        lines.append(f'    {nid}{open_br}"{label}"{close_br}')

    lines.append("")

    # Edges
    for edge in graph.edges:
        src = _node_id(edge.source)
        tgt = _node_id(edge.target)
        label = edge.type.value
        if edge.user_controlled:
            label += " [user]"
        lines.append(f"    {src} -->|\"{label}\"| {tgt}")

    # Style nodes that have findings
    finding_components: dict[str, Severity] = {}
    for finding in graph.findings:
        for cid in finding.affected_components:
            existing = finding_components.get(cid)
            sev_order = list(Severity)
            if existing is None or sev_order.index(finding.severity) > sev_order.index(existing):
                finding_components[cid] = finding.severity

    if finding_components:
        lines.append("")
        for cid, severity in finding_components.items():
            nid = _node_id(cid)
            style = _FINDING_STYLE.get(severity, "")
            if style:
                lines.append(f"    style {nid} {style}")

    return "\n".join(lines)
