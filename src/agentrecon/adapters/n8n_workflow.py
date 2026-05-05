from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import structlog

from agentrecon.adapters.base import BaseAdapter
from agentrecon.config import ScanConfig
from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import (
    Component,
    ComponentType,
    EdgeType,
    Evidence,
)

log = structlog.get_logger()

# Maps n8n node types to agentrecon ComponentTypes
_NODE_TYPE_MAP: dict[str, ComponentType] = {
    "n8n-nodes-langchain.agent": ComponentType.agent,
    "n8n-nodes-langchain.openAi": ComponentType.model,
    "n8n-nodes-langchain.lmOpenAi": ComponentType.model,
    "n8n-nodes-langchain.lmChatOpenAi": ComponentType.model,
    "n8n-nodes-langchain.lmAnthropic": ComponentType.model,
    "n8n-nodes-langchain.lmChatAnthropic": ComponentType.model,
    "n8n-nodes-langchain.toolHttpRequest": ComponentType.tool,
    "n8n-nodes-langchain.toolCode": ComponentType.tool,
    "n8n-nodes-langchain.toolCalculator": ComponentType.tool,
    "n8n-nodes-langchain.toolWikipedia": ComponentType.tool,
    "n8n-nodes-langchain.memoryBufferWindow": ComponentType.memory_store,
    "n8n-nodes-langchain.memoryMotorhead": ComponentType.memory_store,
    "n8n-nodes-langchain.vectorStoreInMemory": ComponentType.rag_store,
    "n8n-nodes-langchain.vectorStorePinecone": ComponentType.rag_store,
    "n8n-nodes-langchain.vectorStoreQdrant": ComponentType.rag_store,
    "n8n-nodes-base.httpRequest": ComponentType.external_service,
    "n8n-nodes-base.webhook": ComponentType.data_source,
    "n8n-nodes-base.emailSend": ComponentType.data_sink,
    "n8n-nodes-base.code": ComponentType.tool,
    "n8n-nodes-base.openAi": ComponentType.model,
}

# Node types that carry dangerous capabilities
_DANGEROUS_NODE_TYPES = {
    "n8n-nodes-base.httpRequest",
    "n8n-nodes-base.code",
    "n8n-nodes-langchain.toolCode",
    "n8n-nodes-langchain.toolHttpRequest",
    "n8n-nodes-base.emailSend",
    "n8n-nodes-base.executeCommand",
    "n8n-nodes-base.ssh",
}

# Maps n8n connection type → (EdgeType, user_controlled)
# "main" = sequential data flow; ai_* = LangChain sub-node wiring
_CONN_EDGE_MAP: dict[str, tuple[EdgeType, bool]] = {
    "main": (EdgeType.passes_through, True),
    "ai_tool": (EdgeType.invokes, True),
    "ai_languageModel": (EdgeType.invokes, False),
    "ai_memory": (EdgeType.reads_from, False),
    "ai_vectorStore": (EdgeType.reads_from, True),
    "ai_document": (EdgeType.reads_from, False),
    "ai_outputParser": (EdgeType.passes_through, False),
    "ai_retriever": (EdgeType.reads_from, True),
}


def _infer_component_type(node_type: str) -> ComponentType:
    return _NODE_TYPE_MAP.get(node_type, ComponentType.external_service)


def _extract_model_name(parameters: dict[str, Any]) -> str:
    """Extract model name from n8n LLM node parameters.

    n8n stores model references in two forms:
      - Simple string: {"model": "gpt-4o"}
      - Resource locator: {"model": {"__rl": true, "value": "gpt-4o", "mode": "list"}}
    """
    raw = parameters.get("model") or parameters.get("modelId") or parameters.get("model_name")
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        return str(raw.get("value", raw.get("cachedResultName", "")))
    return ""


_NODE_TYPE_PROVIDER: dict[str, str] = {
    "n8n-nodes-langchain.lmChatOpenAi": "OpenAI",
    "n8n-nodes-langchain.lmOpenAi": "OpenAI",
    "n8n-nodes-langchain.openAi": "OpenAI",
    "n8n-nodes-base.openAi": "OpenAI",
    "n8n-nodes-langchain.lmAnthropic": "Anthropic",
    "n8n-nodes-langchain.lmChatAnthropic": "Anthropic",
}


def _infer_provider(node_type: str) -> str:
    return _NODE_TYPE_PROVIDER.get(node_type, "")


def _parse_nodes(data: dict[str, Any]) -> list[Component]:
    components: list[Component] = []
    nodes: list[dict[str, Any]] = data.get("nodes", [])
    workflow_name = str(data.get("name", "n8n_workflow"))

    for node in nodes:
        if not isinstance(node, dict):
            continue
        node_type = str(node.get("type", ""))
        node_name = str(node.get("name", node.get("id", "unknown")))
        node_id_str = str(node.get("id", node_name))
        parameters: dict[str, Any] = node.get("parameters", {})

        component_type = _infer_component_type(node_type)

        props: dict[str, Any] = {
            "n8n_node_type": node_type,
            "n8n_node_id": node_id_str,
            "parameters": parameters,
            "workflow": workflow_name,
        }

        if node_type in _DANGEROUS_NODE_TYPES:
            props["dangerous_capability"] = True

        if node_type in {"n8n-nodes-base.code", "n8n-nodes-langchain.toolCode"}:
            props["capability"] = "code_execution"
        elif node_type in {"n8n-nodes-base.httpRequest", "n8n-nodes-langchain.toolHttpRequest"}:
            props["capability"] = "network"
            url_param = parameters.get("url", "")
            if isinstance(url_param, str) and "={{" in url_param:
                props["user_controlled_url"] = True
        elif node_type == "n8n-nodes-base.emailSend":
            props["capability"] = "email"
        elif node_type == "n8n-nodes-base.executeCommand":
            props["capability"] = "shell"

        # For LLM model nodes, extract the actual model name from parameters
        # so the component name is "gpt-4o" rather than the generic node name.
        if component_type == ComponentType.model:
            model_name = _extract_model_name(parameters)
            if model_name:
                props["model_name"] = model_name
                props["provider"] = _infer_provider(node_type)
                node_name = model_name  # Use model name as the display name

        comp_id = Component.make_id(component_type, node_name, workflow_name)
        components.append(
            Component(
                id=comp_id,
                type=component_type,
                name=node_name,
                discovered_by="n8n_workflow_adapter",
                confidence=1.0,
                properties=props,
                evidence=[
                    Evidence(
                        source="n8n_workflow_json",
                        detail=(
                            f"Node '{node_name}' of type '{node_type}'"
                            f" in workflow '{workflow_name}'"
                        ),
                        raw=json.dumps(node),
                    )
                ],
            )
        )

    return components


def _wire_fallback(builder: GraphBuilder, agent_id: str, comp: Component) -> None:
    """Type-based edge wiring for components absent from the connections dict."""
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


class N8NWorkflowAdapter(BaseAdapter):
    def __init__(self, config: ScanConfig) -> None:
        super().__init__(config)
        self._source_path = config.target.source_path

    async def discover(self) -> list[Component]:
        if not self._source_path or not self._source_path.exists():
            log.error("n8n_source_not_found", path=str(self._source_path))
            return []
        try:
            data: dict[str, Any] = json.loads(Path(self._source_path).read_text())
        except json.JSONDecodeError as exc:
            log.error("n8n_parse_error", path=str(self._source_path), error=str(exc))
            return []
        components = _parse_nodes(data)
        log.info("n8n_workflow_parsed", components=len(components))
        return components

    async def build_graph(self, builder: GraphBuilder) -> None:
        """Parse workflow JSON and populate the builder with components AND edges."""
        if not self._source_path or not self._source_path.exists():
            log.error("n8n_source_not_found", path=str(self._source_path))
            return
        try:
            data: dict[str, Any] = json.loads(Path(self._source_path).read_text())
        except json.JSONDecodeError as exc:
            log.error("n8n_parse_error", path=str(self._source_path), error=str(exc))
            return

        components = _parse_nodes(data)
        log.info("n8n_workflow_parsed", components=len(components))

        name_to_comp: dict[str, Component] = {c.name: c for c in components}
        for comp in components:
            builder.add_component(comp)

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

        # User → webhook/data_source nodes cross the trust boundary
        for comp in components:
            if comp.type == ComponentType.data_source:
                builder.add_edge(
                    user_id,
                    comp.id,
                    EdgeType.invokes,
                    user_controlled=True,
                    crosses_trust_boundary=True,
                    data_type="http_request",
                )

        # Wire edges from the explicit n8n connections object
        wired_targets: set[str] = set()
        connections: dict[str, Any] = data.get("connections", {})

        for source_name, outputs in connections.items():
            source_comp = name_to_comp.get(source_name)
            if source_comp is None or not isinstance(outputs, dict):
                continue

            for conn_type, port_list in outputs.items():
                edge_type, user_ctrl = _CONN_EDGE_MAP.get(
                    conn_type, (EdgeType.passes_through, False)
                )
                if not isinstance(port_list, list):
                    continue
                for port in port_list:
                    if not isinstance(port, list):
                        continue
                    for conn in port:
                        if not isinstance(conn, dict):
                            continue
                        target_name = str(conn.get("node", ""))
                        target_comp = name_to_comp.get(target_name)
                        if target_comp is None:
                            continue
                        builder.add_edge(
                            source_comp.id,
                            target_comp.id,
                            edge_type,
                            user_controlled=user_ctrl,
                        )
                        wired_targets.add(target_comp.id)
                        # Memory nodes also get a writes_to edge
                        if target_comp.type == ComponentType.memory_store:
                            builder.add_edge(
                                source_comp.id,
                                target_comp.id,
                                EdgeType.writes_to,
                            )

        # Fallback: wire any tool/model/rag/etc. that wasn't covered by connections,
        # attaching them to the first agent found (common in simple single-agent workflows).
        agent_comps = [c for c in components if c.type == ComponentType.agent]
        if agent_comps:
            agent_id = agent_comps[0].id
            for comp in components:
                if comp.type in (ComponentType.agent, ComponentType.data_source):
                    continue
                if comp.id not in wired_targets:
                    _wire_fallback(builder, agent_id, comp)
                    wired_targets.add(comp.id)

    async def enumerate(self, component: Component) -> dict[str, Any]:
        return dict(component.properties)
