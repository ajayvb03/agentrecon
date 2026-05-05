"""LangGraph white-box adapter — parses Python source files to extract topology.

Handles three common LangGraph patterns:
1. create_react_agent(model, tools=[...]) — prebuilt react agent
2. StateGraph / MessageGraph with add_node / add_edge calls
3. @tool decorated functions as tool components
"""
from __future__ import annotations

import ast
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

# Maps LangChain/LangGraph LLM class names → (provider, model_hint)
_LLM_CLASS_MAP: dict[str, tuple[str, str]] = {
    "ChatOpenAI": ("OpenAI", ""),
    "OpenAI": ("OpenAI", ""),
    "AzureChatOpenAI": ("Microsoft", "Azure OpenAI"),
    "ChatAnthropic": ("Anthropic", ""),
    "ChatGoogleGenerativeAI": ("Google", "Gemini"),
    "ChatVertexAI": ("Google", "Vertex AI"),
    "ChatCohere": ("Cohere", "Command"),
    "ChatGroq": ("Groq", ""),
    "ChatOllama": ("Ollama", ""),
    "ChatMistralAI": ("Mistral AI", ""),
    "ChatBedrock": ("AWS", "Bedrock"),
    "ChatTogether": ("Together AI", ""),
    "ChatFireworks": ("Fireworks AI", ""),
}

# Dangerous tool name substrings
_DANGEROUS_TOOL_KEYWORDS = frozenset({
    "shell", "bash", "exec", "run", "code", "python",
    "file", "read", "write", "delete", "sql", "db", "query",
    "http", "request", "fetch", "url", "web", "search",
    "email", "send", "smtp", "slack", "discord",
    "ssh", "terminal",
})


def _is_dangerous(name: str, description: str) -> bool:
    combined = (name + " " + description).lower()
    return any(kw in combined for kw in _DANGEROUS_TOOL_KEYWORDS)


def _get_str_arg(node: ast.expr | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _get_keyword(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


class LangGraphAdapter(BaseAdapter):
    def __init__(self, config: ScanConfig) -> None:
        super().__init__(config)
        self._source_path = config.target.source_path

    def _find_source_files(self) -> list[Path]:
        if not self._source_path:
            return []
        p = Path(self._source_path)
        if p.is_file() and p.suffix == ".py":
            return [p]
        if p.is_dir():
            return list(p.rglob("*.py"))
        return []

    async def discover(self) -> list[Component]:
        files = self._find_source_files()
        if not files:
            log.error("langgraph_no_source_files", path=str(self._source_path))
            return []
        components: list[Component] = []
        for f in files:
            components.extend(_parse_file(f))
        log.info("langgraph_parsed", files=len(files), components=len(components))
        return components

    async def build_graph(self, builder: GraphBuilder) -> None:
        files = self._find_source_files()
        if not files:
            log.error("langgraph_no_source_files", path=str(self._source_path))
            return

        all_comps: list[Component] = []
        all_edges: list[tuple[str, str, EdgeType, bool]] = []

        for f in files:
            comps, edges = _parse_file_with_edges(f)
            all_comps.extend(comps)
            all_edges.extend(edges)

        # Implicit user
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

        name_to_id: dict[str, str] = {}
        for comp in all_comps:
            builder.add_component(comp)
            name_to_id[comp.name] = comp.id

        # Wire parsed edges
        for src_name, tgt_name, etype, user_ctrl in all_edges:
            src_id = name_to_id.get(src_name)
            tgt_id = name_to_id.get(tgt_name)
            if src_id and tgt_id:
                builder.add_edge(src_id, tgt_id, etype, user_controlled=user_ctrl)

        # User → agent nodes that have no incoming edges
        for comp in all_comps:
            if comp.type == ComponentType.agent:
                builder.add_edge(
                    user_id,
                    comp.id,
                    EdgeType.invokes,
                    user_controlled=True,
                    crosses_trust_boundary=True,
                )

        log.info("langgraph_graph_built", components=len(all_comps), edges=len(all_edges))

    async def enumerate(self, component: Component) -> dict[str, Any]:
        return dict(component.properties)


def _parse_file(path: Path) -> list[Component]:
    comps, _ = _parse_file_with_edges(path)
    return comps


def _parse_file_with_edges(
    path: Path,
) -> tuple[list[Component], list[tuple[str, str, EdgeType, bool]]]:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        log.warning("langgraph_parse_error", file=str(path), error=str(exc))
        return [], []

    visitor = _LangGraphVisitor(str(path))
    visitor.visit(tree)
    return visitor.components, visitor.edges


class _LangGraphVisitor(ast.NodeVisitor):
    def __init__(self, filepath: str) -> None:
        self._filepath = filepath
        self.components: list[Component] = []
        self.edges: list[tuple[str, str, EdgeType, bool]] = []
        self._seen_ids: set[str] = set()

    def _add(self, comp: Component) -> None:
        if comp.id not in self._seen_ids:
            self._seen_ids.add(comp.id)
            self.components.append(comp)

    def _evidence(self, detail: str) -> list[Evidence]:
        return [Evidence(source="langgraph_ast", detail=detail, raw=self._filepath)]

    # ── @tool decorated functions ─────────────────────────────────────────────
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for dec in node.decorator_list:
            dec_name = ""
            if isinstance(dec, ast.Name):
                dec_name = dec.id
            elif isinstance(dec, ast.Attribute):
                dec_name = dec.attr
            elif isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    dec_name = dec.func.id
                elif isinstance(dec.func, ast.Attribute):
                    dec_name = dec.func.attr

            if dec_name == "tool":
                docstring = ast.get_docstring(node) or ""
                props: dict[str, Any] = {
                    "source_file": self._filepath,
                    "n8n_node_type": "@tool",
                }
                if _is_dangerous(node.name, docstring):
                    props["dangerous_capability"] = True
                comp_id = Component.make_id(ComponentType.tool, node.name, self._filepath)
                self._add(
                    Component(
                        id=comp_id,
                        type=ComponentType.tool,
                        name=node.name,
                        discovered_by="langgraph_adapter",
                        confidence=1.0,
                        properties=props,
                        evidence=self._evidence(
                            f"@tool decorated function '{node.name}' at line {node.lineno}"
                        ),
                    )
                )
                break
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        # Check @tool on async functions using the same decorator logic
        for dec in node.decorator_list:
            dec_name = ""
            if isinstance(dec, ast.Name):
                dec_name = dec.id
            elif isinstance(dec, ast.Attribute):
                dec_name = dec.attr
            elif isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    dec_name = dec.func.id
                elif isinstance(dec.func, ast.Attribute):
                    dec_name = dec.func.attr

            if dec_name == "tool":
                docstring = ast.get_docstring(node) or ""
                props: dict[str, Any] = {
                    "source_file": self._filepath,
                    "n8n_node_type": "@tool",
                }
                if _is_dangerous(node.name, docstring):
                    props["dangerous_capability"] = True
                comp_id = Component.make_id(ComponentType.tool, node.name, self._filepath)
                self._add(
                    Component(
                        id=comp_id,
                        type=ComponentType.tool,
                        name=node.name,
                        discovered_by="langgraph_adapter",
                        confidence=1.0,
                        properties=props,
                        evidence=self._evidence(
                            f"@tool decorated async function '{node.name}' at line {node.lineno}"
                        ),
                    )
                )
                break
        self.generic_visit(node)

    # ── Call expressions: LLM instantiation, graph calls, create_react_agent ──
    def visit_Call(self, node: ast.Call) -> None:
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        # LLM class instantiation
        if func_name in _LLM_CLASS_MAP:
            provider, model_hint = _LLM_CLASS_MAP[func_name]
            # Try to get model= kwarg
            model_kw = _get_keyword(node, "model") or _get_keyword(node, "model_name")
            model_name = _get_str_arg(model_kw) if model_kw else model_hint or func_name
            comp_id = Component.make_id(ComponentType.model, model_name, self._filepath)
            self._add(
                Component(
                    id=comp_id,
                    type=ComponentType.model,
                    name=model_name or func_name,
                    discovered_by="langgraph_adapter",
                    confidence=1.0,
                    properties={"provider": provider, "class": func_name,
                                "source_file": self._filepath},
                    evidence=self._evidence(
                        f"LLM class '{func_name}' instantiated at line {node.lineno}"
                    ),
                )
            )

        # create_react_agent(model, tools=[...])
        elif func_name == "create_react_agent":
            agent_id = Component.make_id(ComponentType.agent, "react_agent", self._filepath)
            self._add(
                Component(
                    id=agent_id,
                    type=ComponentType.agent,
                    name="react_agent",
                    discovered_by="langgraph_adapter",
                    confidence=1.0,
                    properties={"source_file": self._filepath},
                    evidence=self._evidence(
                        f"create_react_agent() call at line {node.lineno}"
                    ),
                )
            )
            # tools=[...] argument — list of Name refs
            tools_kw = _get_keyword(node, "tools")
            if tools_kw is None and len(node.args) >= 2:
                tools_kw = node.args[1]
            if tools_kw and isinstance(tools_kw, ast.List):
                for elt in tools_kw.elts:
                    tool_name = _get_str_arg(elt) if isinstance(elt, ast.Constant) else (
                        elt.id if isinstance(elt, ast.Name) else ""
                    )
                    if tool_name:
                        self.edges.append(
                            ("react_agent", tool_name, EdgeType.invokes, True)
                        )

        # StateGraph() / MessageGraph() — mark as agent
        elif func_name in ("StateGraph", "MessageGraph", "CompiledGraph"):
            comp_id = Component.make_id(ComponentType.agent, func_name, self._filepath)
            self._add(
                Component(
                    id=comp_id,
                    type=ComponentType.agent,
                    name=func_name,
                    discovered_by="langgraph_adapter",
                    confidence=1.0,
                    properties={"source_file": self._filepath},
                    evidence=self._evidence(
                        f"{func_name}() instantiated at line {node.lineno}"
                    ),
                )
            )

        # graph.add_node("name", fn)
        elif func_name == "add_node" and len(node.args) >= 1:
            node_name = _get_str_arg(node.args[0])
            if node_name:
                comp_id = Component.make_id(ComponentType.tool, node_name, self._filepath)
                self._add(
                    Component(
                        id=comp_id,
                        type=ComponentType.tool,
                        name=node_name,
                        discovered_by="langgraph_adapter",
                        confidence=0.9,
                        properties={"source_file": self._filepath, "n8n_node_type": "graph_node"},
                        evidence=self._evidence(
                            f"add_node('{node_name}') at line {node.lineno}"
                        ),
                    )
                )

        # graph.add_edge("source", "target")
        elif func_name == "add_edge" and len(node.args) >= 2:
            src = _get_str_arg(node.args[0])
            tgt = _get_str_arg(node.args[1])
            if src and tgt and tgt != "END":
                self.edges.append((src, tgt, EdgeType.passes_through, False))

        # graph.add_conditional_edges("source", condition, {...})
        elif func_name == "add_conditional_edges" and len(node.args) >= 1:
            src = _get_str_arg(node.args[0])
            if src and len(node.args) >= 3 and isinstance(node.args[2], ast.Dict):
                for val in node.args[2].values:
                    tgt = _get_str_arg(val) if isinstance(val, ast.expr) else ""
                    if tgt and tgt != "END":
                        self.edges.append((src, tgt, EdgeType.passes_through, False))

        self.generic_visit(node)
