from __future__ import annotations

import asyncio

import structlog

from agentrecon.adapters.crewai import CrewAIAdapter
from agentrecon.adapters.http import build_client
from agentrecon.adapters.langgraph import LangGraphAdapter
from agentrecon.adapters.n8n_workflow import N8NWorkflowAdapter
from agentrecon.config import ScanConfig
from agentrecon.discovery import endpoints, guardrails, model_id, n8n_probe, rag, subdomains, tools
from agentrecon.graph import serializer
from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import (
    AttackSurfaceGraph,
    Component,
    ComponentType,
    EdgeType,
    Evidence,
)
from agentrecon.reporter import markdown_reporter, mermaid_reporter
from agentrecon.rules import ALL_RULES

log = structlog.get_logger()


async def run(config: ScanConfig) -> AttackSurfaceGraph:
    target = config.target.endpoint or str(config.target.source_path or "")
    log.info("scan_started", target=target, mode=config.target.mode)

    builder = GraphBuilder(target=target, mode=config.target.mode)

    has_endpoint = bool(config.target.endpoint)
    has_source = bool(config.target.source_path)
    mode = config.target.mode

    # In "auto" mode use everything available.
    # Legacy explicit modes are preserved for backward compatibility.
    run_http = has_endpoint and mode in ("auto", "black_box", "gray_box")
    run_source = has_source and mode in ("auto", "white_box")

    if run_http:
        await _http_discovery(config, builder)
    if run_source:
        await _white_box_discovery(config, builder)

    if not run_http and not run_source:
        log.warning("scan_nothing_to_do", mode=mode,
                    has_endpoint=has_endpoint, has_source=has_source)

    graph = builder.build()
    _annotate(config, graph)
    _write_outputs(config, graph)

    log.info(
        "scan_complete",
        components=len(graph.components),
        edges=len(graph.edges),
        findings=len(graph.findings),
    )
    return graph


async def _http_discovery(config: ScanConfig, builder: GraphBuilder) -> None:
    base_url = config.target.endpoint or ""
    rate_delay = 1.0 / config.target.rate_limit.requests_per_second
    enabled = config.discovery.enabled

    # Implicit user entry point
    user_id = Component.make_id(ComponentType.user, "user")
    builder.add_component(
        Component(
            id=user_id,
            type=ComponentType.user,
            name="User",
            discovered_by="orchestrator",
            confidence=1.0,
            evidence=[Evidence(source="implicit", detail="User entry point")],
        )
    )

    agent_id = Component.make_id(ComponentType.agent, base_url)
    builder.add_component(
        Component(
            id=agent_id,
            type=ComponentType.agent,
            name=base_url,
            discovered_by="config",
            confidence=1.0,
            properties={"endpoint": base_url, "mode": config.target.mode},
            evidence=[Evidence(source="config", detail="Target endpoint")],
        )
    )
    # auth_context=None means no authentication — R011 fires on this
    auth_ctx = (
        config.target.auth.type if config.target.auth.type != "none" else None
    )
    builder.add_edge(
        user_id,
        agent_id,
        EdgeType.invokes,
        user_controlled=True,
        crosses_trust_boundary=True,
        data_type="chat_message",
        auth_context=auth_ctx,
    )

    async with build_client(config) as client:
        coros = []
        if _enabled(enabled, "endpoints"):
            coros.append(endpoints.discover_endpoints(base_url, client, rate_delay))
        if _enabled(enabled, "tools"):
            coros.append(tools.discover_tools(base_url, client, rate_delay))
        if _enabled(enabled, "model_id"):
            coros.append(model_id.identify_model(base_url, client, rate_delay))
        if _enabled(enabled, "rag"):
            coros.append(rag.detect_rag(base_url, client, rate_delay))
        if _enabled(enabled, "guardrails"):
            coros.append(guardrails.detect_guardrails(base_url, client, rate_delay))
        if _enabled(enabled, "subdomains"):
            coros.append(subdomains.discover_subdomains(base_url, client, rate_delay))

        # N8n-specific: behavioral probe + REST API enumeration
        if config.target.framework_hint == "n8n":
            coros.append(n8n_probe.discover_n8n(base_url, client, rate_delay))

        results = await asyncio.gather(*coros, return_exceptions=True)

    all_comps: list[Component] = []
    for result in results:
        if isinstance(result, BaseException):
            log.error("discovery_module_error", error=str(result))
            continue
        for comp in result:
            builder.add_component(comp)
            _wire(builder, agent_id, comp)
            all_comps.append(comp)

    _wire_corroborations(builder, all_comps)


def _enabled(enabled: list[str], module: str) -> bool:
    return "all" in enabled or module in enabled


def _wire(builder: GraphBuilder, agent_id: str, comp: Component) -> None:
    """Add edges from the agent to a freshly discovered component."""
    if comp.type == ComponentType.tool:
        builder.add_edge(agent_id, comp.id, EdgeType.invokes, user_controlled=True)
    elif comp.type == ComponentType.model:
        builder.add_edge(agent_id, comp.id, EdgeType.invokes)
    elif comp.type == ComponentType.rag_store:
        builder.add_edge(agent_id, comp.id, EdgeType.reads_from, user_controlled=True)
    elif comp.type == ComponentType.guardrail:
        builder.add_edge(agent_id, comp.id, EdgeType.is_filtered_by)
    elif comp.type == ComponentType.memory_store:
        builder.add_edge(agent_id, comp.id, EdgeType.reads_from)
        builder.add_edge(agent_id, comp.id, EdgeType.writes_to)


def _wire_corroborations(builder: GraphBuilder, comps: list[Component]) -> None:
    """Wire cross-module evidence links that no single discovery module can produce.

    Specifically: when an email-capability tool and an SMTP data_sink are both
    present (behavioral probe + settings confirmation), link them so the graph
    shows the full chain and R001 can cite both evidence sources.
    """
    email_tools = [
        c for c in comps
        if c.type == ComponentType.tool and c.properties.get("capability") == "email"
    ]
    smtp_sinks = [
        c for c in comps
        if c.type == ComponentType.data_sink and c.properties.get("smtp_configured")
    ]
    for tool in email_tools:
        for sink in smtp_sinks:
            builder.add_edge(tool.id, sink.id, EdgeType.writes_to)
            log.debug("corroboration_edge_added", tool=tool.name, sink=sink.name)


async def _white_box_discovery(config: ScanConfig, builder: GraphBuilder) -> None:
    hint = config.target.framework_hint or ""
    if hint == "n8n" and config.target.source_path:
        adapter = N8NWorkflowAdapter(config)
        await adapter.build_graph(builder)
    elif hint == "langgraph" and config.target.source_path:
        adapter_lg = LangGraphAdapter(config)
        await adapter_lg.build_graph(builder)
    elif hint == "crewai" and config.target.source_path:
        adapter_crew = CrewAIAdapter(config)
        await adapter_crew.build_graph(builder)
    else:
        log.warning(
            "white_box_no_adapter",
            hint=hint,
            note="Supported: n8n, langgraph. Add more adapters in v0.2.",
        )


def _annotate(config: ScanConfig, graph: AttackSurfaceGraph) -> None:
    excluded = set(config.rules.exclude)
    enabled = config.rules.enabled

    for rule in ALL_RULES:
        if rule.id in excluded:
            continue
        if "all" not in enabled and rule.id not in enabled:
            continue
        try:
            findings = rule.evaluate(graph)
            graph.findings.extend(findings)
            if findings:
                log.info("rule_fired", rule=rule.id, count=len(findings))
        except Exception as exc:
            log.error("rule_error", rule=rule.id, error=str(exc))


def _write_outputs(config: ScanConfig, graph: AttackSurfaceGraph) -> None:
    out = config.output

    if out.json:
        out.json.parent.mkdir(parents=True, exist_ok=True)
        serializer.write(graph, out.json)
        log.info("output_written", format="json", path=str(out.json))

    if out.markdown:
        out.markdown.parent.mkdir(parents=True, exist_ok=True)
        out.markdown.write_text(markdown_reporter.render(graph))
        log.info("output_written", format="markdown", path=str(out.markdown))

    if out.mermaid:
        out.mermaid.parent.mkdir(parents=True, exist_ok=True)
        out.mermaid.write_text(mermaid_reporter.render(graph))
        log.info("output_written", format="mermaid", path=str(out.mermaid))
