from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Severity

_SEVERITY_EMOJI = {
    Severity.critical: "🔴",
    Severity.high: "🟠",
    Severity.medium: "🟡",
    Severity.low: "🔵",
    Severity.info: "⚪",
}

_SEP = "-" * 60


def _executive_summary(graph: AttackSurfaceGraph) -> list[str]:
    """One-paragraph plain-English summary for client-facing reports."""
    lines: list[str] = []

    tools = graph.get_components_by_type(ComponentType.tool)
    models = graph.get_components_by_type(ComponentType.model)
    guardrails = graph.get_components_by_type(ComponentType.guardrail)
    rag_stores = graph.get_components_by_type(ComponentType.rag_store)
    agents = graph.get_components_by_type(ComponentType.agent)
    data_sinks = graph.get_components_by_type(ComponentType.data_sink)

    # Confidence tier labels
    def _tier(c: float) -> str:
        if c >= 0.95:
            return "confirmed"
        if c >= 0.75:
            return "likely"
        return "possible"

    # Auth posture
    unauthenticated = any(
        e.crosses_trust_boundary and e.auth_context is None
        for e in graph.edges
    )

    # Build sentences
    sentences: list[str] = []

    if agents:
        agent_name = agents[0].name
        sentences.append(
            f"The scan target is an AI agent deployment at `{agent_name}`."
        )

    if unauthenticated:
        sentences.append(
            "The agent endpoint is **accessible without authentication** — "
            "any internet-connected client can send messages directly."
        )
    else:
        sentences.append("The agent endpoint requires authentication.")

    if tools:
        tool_parts: list[str] = []
        for t in tools:
            cap = str(t.properties.get("capability", t.name))
            # Check if corroborated by a data sink
            corroborated = any(
                e.source == t.id
                for e in graph.edges
                if any(
                    s.id == e.target and s.type == ComponentType.data_sink
                    for s in data_sinks
                )
            )
            label = f"**{cap}**" + (" *(infrastructure-confirmed)*" if corroborated else "")
            tool_parts.append(label)
        sentences.append(
            f"Tool access surface: {', '.join(tool_parts)} — "
            f"all reachable from user input"
            + (" without guardrails." if not guardrails else " (guardrails detected).")
        )
    else:
        sentences.append("No tools were identified.")

    real_models = [m for m in models if not m.properties.get("probe_inconclusive")]
    inconclusive_models = [m for m in models if m.properties.get("probe_inconclusive")]
    if real_models:
        model_parts: list[str] = []
        for m in real_models:
            if not m.properties.get("model_disclosed", True):
                model_parts.append(f"**{m.name}** *(specific version undisclosed by agent)*")
            else:
                model_parts.append(f"**{m.name}**")
        sentences.append(f"Underlying model identified: {', '.join(model_parts)}.")
    elif inconclusive_models:
        sentences.append(
            "The underlying model could not be fingerprinted — "
            "the agent deflected all model-disclosure questions."
        )
    else:
        sentences.append("No model was identified.")

    if rag_stores:
        sentences.append("A RAG (retrieval-augmented generation) store was detected.")

    # Highlight the highest-severity finding rule IDs
    critical_high = [
        f for f in graph.findings
        if f.severity in (Severity.critical, Severity.high)
    ]
    if critical_high:
        rule_ids = sorted({f.rule_id for f in critical_high})
        sentences.append(
            f"Key risks: {', '.join(rule_ids)} — see findings below."
        )

    lines += [
        "## Executive Summary",
        "",
        " ".join(sentences),
        "",
    ]
    return lines


def render(graph: AttackSurfaceGraph) -> str:
    lines: list[str] = []

    lines += [
        f"# Attack Surface Report: {graph.target}",
        "",
        f"**Mode:** `{graph.mode}`  ",
        f"**Scan ID:** `{graph.id}`  ",
        f"**Generated:** {graph.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        _SEP,
        "",
    ]

    # ── Executive Summary ─────────────────────────────────────────────────────
    lines += _executive_summary(graph)

    # ── Metrics ───────────────────────────────────────────────────────────────
    by_severity: dict[Severity, int] = {s: 0 for s in Severity}
    for f in graph.findings:
        by_severity[f.severity] += 1

    lines += [
        _SEP,
        "",
        "## Scan Metrics",
        "",
        "| Components | Edges | Findings |",
        "|:----------:|:-----:|:--------:|",
        f"| {len(graph.components)} | {len(graph.edges)} | {len(graph.findings)} |",
        "",
        "**Findings by severity:**",
        "",
    ]
    for sev in (Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info):
        count = by_severity[sev]
        if count:
            lines.append(f"- {_SEVERITY_EMOJI[sev]} **{sev.value.upper()}**: {count}")
    lines.append("")

    # ── Components ───────────────────────────────────────────────────────────
    lines += [
        _SEP,
        "",
        "## Discovered Components",
        "",
        "| Name | Type | Confidence | Source |",
        "|------|------|:----------:|--------|",
    ]
    for comp in sorted(graph.components, key=lambda c: (-c.confidence, c.type.value)):
        conf_pct = f"{comp.confidence * 100:.0f}%"
        name = comp.name
        if comp.properties.get("probe_inconclusive"):
            name = f"{name} *(probe inconclusive)*"
        lines.append(
            f"| {name} | `{comp.type.value}` | {conf_pct} | {comp.discovered_by} |"
        )
    lines += [
        "",
        "> **Confidence:** 100% = directly observed or infrastructure-confirmed."
        " 75–95% = strongly inferred. <75% = heuristic.",
        "",
    ]

    # ── Findings ─────────────────────────────────────────────────────────────
    if graph.findings:
        lines += [
            _SEP,
            "",
            "## Findings",
            "",
        ]
        for finding in sorted(
            graph.findings,
            key=lambda f: list(Severity).index(f.severity),
            reverse=True,
        ):
            emoji = _SEVERITY_EMOJI[finding.severity]
            lines += [
                f"### {emoji} {finding.rule_id} — {finding.rule_name}",
                "",
                f"**Severity:** {finding.severity.value.upper()}",
                "",
                f"**Evidence:** {finding.evidence}",
                "",
                f"**Why it matters:** {finding.why_it_matters}",
                "",
                f"**Attacker could:** {finding.attacker_could}",
                "",
            ]
            if finding.affected_components:
                comps = [
                    graph.get_component(cid)
                    for cid in finding.affected_components
                ]
                names = [c.name for c in comps if c]
                lines.append(f"**Affected components:** {', '.join(names)}")
                lines.append("")
    else:
        lines += [
            _SEP,
            "",
            "## Findings",
            "",
            "_No findings at configured severity threshold._",
            "",
        ]

    lines += [
        _SEP,
        "",
        "_Generated by [agentrecon](https://github.com/seccartel/agentrecon)"
        " — mapping tool, not attack tool._",
    ]

    return "\n".join(lines)
