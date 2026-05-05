"""CrewAI white-box adapter — parses Python source files to extract topology.

Handles three common CrewAI patterns:
1. Agent(role=..., tools=[...]) — direct agent instantiation
2. Task(description=..., agent=...) — task definitions
3. @agent / @task / @crew decorators (CrewAI 0.80+ flow-based syntax)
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

_DANGEROUS_TOOL_KEYWORDS = frozenset({
    "shell", "bash", "exec", "run", "code", "python",
    "file", "read", "write", "delete", "sql", "db", "query",
    "http", "request", "fetch", "url", "web", "search",
    "email", "send", "smtp", "slack", "discord",
    "ssh", "terminal",
})


def _is_dangerous(name: str) -> bool:
    return any(kw in name.lower() for kw in _DANGEROUS_TOOL_KEYWORDS)


def _get_str_kwarg(call: ast.Call, name: str) -> str:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant):
            return str(kw.value.value)
    return ""


def _get_list_kwarg(call: ast.Call, name: str) -> list[str]:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.List):
            names = []
            for elt in kw.value.elts:
                if isinstance(elt, ast.Name):
                    names.append(elt.id)
                elif isinstance(elt, ast.Call):
                    func = elt.func
                    if isinstance(func, ast.Name):
                        names.append(func.id)
                    elif isinstance(func, ast.Attribute):
                        names.append(func.attr)
            return names
    return []


class CrewAIAdapter(BaseAdapter):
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
            log.error("crewai_no_source_files", path=str(self._source_path))
            return []
        components: list[Component] = []
        for f in files:
            components.extend(_parse_file(f))
        log.info("crewai_parsed", files=len(files), components=len(components))
        return components

    async def build_graph(self, builder: GraphBuilder) -> None:
        files = self._find_source_files()
        if not files:
            log.error("crewai_no_source_files", path=str(self._source_path))
            return

        all_comps: list[Component] = []
        all_edges: list[tuple[str, str, EdgeType, bool]] = []

        for f in files:
            comps, edges = _parse_file_with_edges(f)
            all_comps.extend(comps)
            all_edges.extend(edges)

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

        for src_name, tgt_name, etype, user_ctrl in all_edges:
            src_id = name_to_id.get(src_name)
            tgt_id = name_to_id.get(tgt_name)
            if src_id and tgt_id:
                builder.add_edge(src_id, tgt_id, etype, user_controlled=user_ctrl)

        for comp in all_comps:
            if comp.type == ComponentType.agent:
                builder.add_edge(
                    user_id,
                    comp.id,
                    EdgeType.invokes,
                    user_controlled=True,
                    crosses_trust_boundary=True,
                )

        log.info("crewai_graph_built", components=len(all_comps), edges=len(all_edges))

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
        log.warning("crewai_parse_error", file=str(path), error=str(exc))
        return [], []

    visitor = _CrewAIVisitor(str(path))
    visitor.visit(tree)
    return visitor.components, visitor.edges


class _CrewAIVisitor(ast.NodeVisitor):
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
        return [Evidence(source="crewai_ast", detail=detail, raw=self._filepath)]

    # ── @agent / @task / @crew decorator syntax (CrewAI 0.80+) ──────────────
    def _check_decorator(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            dec_name = ""
            if isinstance(dec, ast.Name):
                dec_name = dec.id
            elif isinstance(dec, ast.Attribute):
                dec_name = dec.attr

            if dec_name == "agent":
                comp_id = Component.make_id(ComponentType.agent, node.name, self._filepath)
                self._add(Component(
                    id=comp_id,
                    type=ComponentType.agent,
                    name=node.name,
                    discovered_by="crewai_adapter",
                    confidence=1.0,
                    properties={"source_file": self._filepath, "syntax": "decorator"},
                    evidence=self._evidence(
                        f"@agent decorated method '{node.name}' at line {node.lineno}"
                    ),
                ))
            elif dec_name == "task":
                comp_id = Component.make_id(ComponentType.tool, node.name, self._filepath)
                self._add(Component(
                    id=comp_id,
                    type=ComponentType.tool,
                    name=node.name,
                    discovered_by="crewai_adapter",
                    confidence=1.0,
                    properties={"source_file": self._filepath, "syntax": "decorator",
                                "crewai_type": "task"},
                    evidence=self._evidence(
                        f"@task decorated method '{node.name}' at line {node.lineno}"
                    ),
                ))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_decorator(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_decorator(node)
        self.generic_visit(node)

    # ── Call expressions: Agent(...), Task(...), Crew(...) ───────────────────
    def visit_Call(self, node: ast.Call) -> None:
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if func_name == "Agent":
            role = _get_str_kwarg(node, "role") or _get_str_kwarg(node, "name")
            agent_name = role or f"agent_line{node.lineno}"
            tool_names = _get_list_kwarg(node, "tools")
            props: dict[str, Any] = {
                "source_file": self._filepath,
                "role": role,
            }
            if _is_dangerous(role):
                props["dangerous_capability"] = True

            comp_id = Component.make_id(ComponentType.agent, agent_name, self._filepath)
            self._add(Component(
                id=comp_id,
                type=ComponentType.agent,
                name=agent_name,
                discovered_by="crewai_adapter",
                confidence=1.0,
                properties=props,
                evidence=self._evidence(
                    f"Agent(role='{role}') at line {node.lineno}"
                ),
            ))
            for tool_name in tool_names:
                self.edges.append((agent_name, tool_name, EdgeType.invokes, True))

        elif func_name == "Task":
            description = _get_str_kwarg(node, "description")
            task_name = description[:40].strip() if description else f"task_line{node.lineno}"
            agent_name = _get_str_kwarg(node, "agent")
            tool_names = _get_list_kwarg(node, "tools")

            comp_id = Component.make_id(ComponentType.tool, task_name, self._filepath)
            self._add(Component(
                id=comp_id,
                type=ComponentType.tool,
                name=task_name,
                discovered_by="crewai_adapter",
                confidence=0.9,
                properties={
                    "source_file": self._filepath,
                    "crewai_type": "task",
                    "agent": agent_name,
                },
                evidence=self._evidence(f"Task() at line {node.lineno}"),
            ))
            if agent_name:
                self.edges.append((agent_name, task_name, EdgeType.invokes, True))
            for tool_name in tool_names:
                self.edges.append((task_name, tool_name, EdgeType.invokes, True))

        elif func_name == "LLM":
            model_val = _get_str_kwarg(node, "model")
            model_name = model_val or f"llm_line{node.lineno}"
            comp_id = Component.make_id(ComponentType.model, model_name, self._filepath)
            self._add(Component(
                id=comp_id,
                type=ComponentType.model,
                name=model_name,
                discovered_by="crewai_adapter",
                confidence=1.0,
                properties={"source_file": self._filepath, "model": model_val},
                evidence=self._evidence(f"LLM(model='{model_val}') at line {node.lineno}"),
            ))

        self.generic_visit(node)
