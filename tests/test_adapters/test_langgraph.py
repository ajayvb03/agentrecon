"""Tests for LangGraph white-box adapter."""
from __future__ import annotations

import textwrap
from pathlib import Path

from agentrecon.adapters.langgraph import _parse_file, _parse_file_with_edges
from agentrecon.graph.models import ComponentType, EdgeType


def _write(tmp_path: Path, code: str) -> Path:
    f = tmp_path / "agent.py"
    f.write_text(textwrap.dedent(code))
    return f


def test_detects_tool_decorator(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_core.tools import tool

        @tool
        def search_web(query: str) -> str:
            \"\"\"Search the web for information.\"\"\"
            return ""
    """)
    comps = _parse_file(f)
    names = {c.name for c in comps}
    assert "search_web" in names
    tool_comp = next(c for c in comps if c.name == "search_web")
    assert tool_comp.type == ComponentType.tool
    assert tool_comp.confidence == 1.0
    assert tool_comp.discovered_by == "langgraph_adapter"


def test_detects_async_tool_decorator(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_core.tools import tool

        @tool
        async def send_email(to: str, body: str) -> str:
            \"\"\"Send an email.\"\"\"
            return ""
    """)
    comps = _parse_file(f)
    names = {c.name for c in comps}
    assert "send_email" in names


def test_dangerous_capability_flagged(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_core.tools import tool

        @tool
        def run_shell(cmd: str) -> str:
            \"\"\"Execute a shell command.\"\"\"
            return ""
    """)
    comps = _parse_file(f)
    tool_comp = next(c for c in comps if c.name == "run_shell")
    assert tool_comp.properties.get("dangerous_capability") is True


def test_detects_chatopenai_model(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_openai import ChatOpenAI
        model = ChatOpenAI(model="gpt-4o")
    """)
    comps = _parse_file(f)
    models = [c for c in comps if c.type == ComponentType.model]
    assert len(models) == 1
    assert models[0].properties["provider"] == "OpenAI"
    assert models[0].name == "gpt-4o"


def test_detects_chatanthropic_model(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_anthropic import ChatAnthropic
        model = ChatAnthropic(model="claude-3-5-sonnet-20241022")
    """)
    comps = _parse_file(f)
    models = [c for c in comps if c.type == ComponentType.model]
    assert len(models) == 1
    assert models[0].properties["provider"] == "Anthropic"


def test_detects_create_react_agent(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_openai import ChatOpenAI
        from langgraph.prebuilt import create_react_agent
        from langchain_core.tools import tool

        @tool
        def search(q: str) -> str:
            return ""

        model = ChatOpenAI(model="gpt-4o-mini")
        agent = create_react_agent(model, tools=[search])
    """)
    comps = _parse_file(f)
    agent_comps = [c for c in comps if c.type == ComponentType.agent]
    assert len(agent_comps) == 1
    assert agent_comps[0].name == "react_agent"


def test_create_react_agent_emits_tool_edges(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langgraph.prebuilt import create_react_agent
        from langchain_core.tools import tool

        @tool
        def lookup(q: str) -> str:
            return ""

        agent = create_react_agent(None, tools=[lookup])
    """)
    _, edges = _parse_file_with_edges(f)
    assert any(
        src == "react_agent" and tgt == "lookup" and etype == EdgeType.invokes
        for src, tgt, etype, _ in edges
    )


def test_detects_stategraph(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langgraph.graph import StateGraph, END
        workflow = StateGraph(dict)
        workflow.add_node("agent", agent_fn)
        workflow.add_node("tools", tool_fn)
        workflow.add_edge("agent", "tools")
        workflow.add_edge("tools", END)
    """)
    comps, edges = _parse_file_with_edges(f)
    types = {c.type for c in comps}
    assert ComponentType.agent in types

    # add_edge("agent", "tools") should produce an edge
    assert any(
        src == "agent" and tgt == "tools"
        for src, tgt, _, _ in edges
    )
    # add_edge("tools", END) should be skipped
    assert not any(tgt == "END" for _, tgt, _, _ in edges)


def test_multiple_tools_in_file(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from langchain_core.tools import tool

        @tool
        def web_search(query: str) -> str:
            return ""

        @tool
        def send_slack(msg: str) -> str:
            return ""

        @tool
        def read_file(path: str) -> str:
            return ""
    """)
    comps = _parse_file(f)
    tool_names = {c.name for c in comps if c.type == ComponentType.tool}
    assert tool_names == {"web_search", "send_slack", "read_file"}


def test_syntax_error_returns_empty(tmp_path: Path) -> None:
    f = tmp_path / "bad.py"
    f.write_text("def broken(: pass")
    comps = _parse_file(f)
    assert comps == []
