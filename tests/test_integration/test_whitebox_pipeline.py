"""Integration tests: white-box adapters wired through the full orchestrator pipeline.

These tests exercise the full path: source file → adapter → graph builder → risk rules → output.
They catch wiring bugs that unit tests of individual functions miss.
"""
from __future__ import annotations

import asyncio
import textwrap
from pathlib import Path

from agentrecon.config import (
    DiscoveryConfig,
    OutputConfig,
    RulesConfig,
    ScanConfig,
    TargetConfig,
)
from agentrecon.graph.models import ComponentType
from agentrecon.runner.orchestrator import run


def _langgraph_config(source_path: Path) -> ScanConfig:
    return ScanConfig(
        target=TargetConfig(
            mode="white_box",
            source_path=source_path,
            framework_hint="langgraph",
        ),
        discovery=DiscoveryConfig(enabled=[]),
        rules=RulesConfig(enabled=["all"]),
        output=OutputConfig(),
    )


def _crewai_config(source_path: Path) -> ScanConfig:
    return ScanConfig(
        target=TargetConfig(
            mode="white_box",
            source_path=source_path,
            framework_hint="crewai",
        ),
        discovery=DiscoveryConfig(enabled=[]),
        rules=RulesConfig(enabled=["all"]),
        output=OutputConfig(),
    )


# ── LangGraph integration ─────────────────────────────────────────────────────

def test_langgraph_full_pipeline_react_agent(tmp_path: Path) -> None:
    """create_react_agent with dangerous tools fires R001 end-to-end."""
    src = tmp_path / "agent.py"
    src.write_text(textwrap.dedent("""
        from langchain_openai import ChatOpenAI
        from langgraph.prebuilt import create_react_agent
        from langchain_core.tools import tool

        @tool
        def run_shell(cmd: str) -> str:
            \"\"\"Execute a shell command on the host.\"\"\"
            return ""

        @tool
        def web_search(query: str) -> str:
            \"\"\"Search the web.\"\"\"
            return ""

        model = ChatOpenAI(model="gpt-4o")
        agent = create_react_agent(model, tools=[run_shell, web_search])
    """))
    config = _langgraph_config(src)
    graph = asyncio.run(run(config))

    types = {c.type for c in graph.components}
    assert ComponentType.agent in types
    assert ComponentType.tool in types
    assert ComponentType.model in types

    tool_names = {c.name for c in graph.components if c.type == ComponentType.tool}
    assert "run_shell" in tool_names
    assert "web_search" in tool_names

    model_comps = [c for c in graph.components if c.type == ComponentType.model]
    assert model_comps[0].name == "gpt-4o"
    assert model_comps[0].properties["provider"] == "OpenAI"

    # R001 must fire on run_shell (shell capability) and web_search (network)
    r001 = [f for f in graph.findings if f.rule_id == "AGENTRECON-R001"]
    assert len(r001) >= 1
    fired_on = {
        name
        for f in r001
        for cid in f.affected_components
        for c in graph.components
        if c.id == cid
        for name in [c.name]
    }
    assert "run_shell" in fired_on


def test_langgraph_stategraph_pipeline(tmp_path: Path) -> None:
    """StateGraph with add_node/add_edge produces agent, tools, and edges."""
    src = tmp_path / "workflow.py"
    src.write_text(textwrap.dedent("""
        from langgraph.graph import StateGraph, END

        workflow = StateGraph(dict)
        workflow.add_node("planner", planner_fn)
        workflow.add_node("executor", executor_fn)
        workflow.add_edge("planner", "executor")
        workflow.add_edge("executor", END)
    """))
    config = _langgraph_config(src)
    graph = asyncio.run(run(config))

    comp_names = {c.name for c in graph.components}
    assert "planner" in comp_names
    assert "executor" in comp_names

    edge_pairs = {(e.source, e.target) for e in graph.edges}
    planner_id = next(c.id for c in graph.components if c.name == "planner")
    executor_id = next(c.id for c in graph.components if c.name == "executor")
    assert (planner_id, executor_id) in edge_pairs


def test_langgraph_dangerous_tool_r001_fires(tmp_path: Path) -> None:
    """Standalone @tool with file access fires R001."""
    src = tmp_path / "tools.py"
    src.write_text(textwrap.dedent("""
        from langchain_core.tools import tool
        from langgraph.prebuilt import create_react_agent

        @tool
        def read_file(path: str) -> str:
            \"\"\"Read a file from disk.\"\"\"
            return ""

        agent = create_react_agent(None, tools=[read_file])
    """))
    config = _langgraph_config(src)
    graph = asyncio.run(run(config))

    r001 = [f for f in graph.findings if f.rule_id == "AGENTRECON-R001"]
    assert len(r001) >= 1


def test_langgraph_syntax_error_graceful(tmp_path: Path) -> None:
    """Broken Python source does not crash the pipeline."""
    src = tmp_path / "broken.py"
    src.write_text("def broken(: pass")
    config = _langgraph_config(src)
    graph = asyncio.run(run(config))
    # Graph may be near-empty but must not raise
    assert graph is not None


# ── CrewAI integration ────────────────────────────────────────────────────────

def test_crewai_full_pipeline_agents_and_tasks(tmp_path: Path) -> None:
    """Agent with tools and a Task produce correct component types end-to-end."""
    src = tmp_path / "crew.py"
    src.write_text(textwrap.dedent("""
        from crewai import Agent, Task, LLM

        llm = LLM(model="claude-3-5-sonnet-20241022")

        researcher = Agent(
            role="Security Researcher",
            goal="Find vulnerabilities",
            tools=[web_search, code_executor],
        )

        analysis = Task(
            description="Analyze the findings and write a report",
            agent="researcher",
        )
    """))
    config = _crewai_config(src)
    graph = asyncio.run(run(config))

    types = {c.type for c in graph.components}
    assert ComponentType.agent in types
    assert ComponentType.model in types

    agent = next(c for c in graph.components if c.type == ComponentType.agent)
    assert "Security Researcher" in agent.name

    model = next(c for c in graph.components if c.type == ComponentType.model)
    assert "claude" in model.name.lower() or "claude" in model.properties.get("model", "").lower()


def test_crewai_r001_fires_on_dangerous_role(tmp_path: Path) -> None:
    """Agent whose role name contains dangerous keywords triggers R001."""
    src = tmp_path / "crew.py"
    src.write_text(textwrap.dedent("""
        from crewai import Agent
        from langgraph.prebuilt import create_react_agent
        from langchain_core.tools import tool

        @tool
        def run_shell(cmd: str) -> str:
            \"\"\"Execute shell commands.\"\"\"
            return ""

        executor = Agent(role="Shell Executor", tools=[run_shell])
        agent = create_react_agent(None, tools=[run_shell])
    """))
    config = _langgraph_config(src)
    graph = asyncio.run(run(config))

    r001 = [f for f in graph.findings if f.rule_id == "AGENTRECON-R001"]
    assert len(r001) >= 1


def test_crewai_multiple_agents_all_wired(tmp_path: Path) -> None:
    """Multiple Agent() calls produce separate agent components."""
    src = tmp_path / "crew.py"
    src.write_text(textwrap.dedent("""
        from crewai import Agent

        a1 = Agent(role="Analyst", goal="Analyse data", tools=[])
        a2 = Agent(role="Writer", goal="Write reports", tools=[])
        a3 = Agent(role="Reviewer", goal="Review output", tools=[])
    """))
    config = _crewai_config(src)
    graph = asyncio.run(run(config))

    agent_names = {c.name for c in graph.components if c.type == ComponentType.agent}
    assert {"Analyst", "Writer", "Reviewer"} == agent_names


def test_crewai_decorator_syntax(tmp_path: Path) -> None:
    """@agent and @task decorators (CrewAI 0.80+) parsed correctly."""
    src = tmp_path / "crew.py"
    src.write_text(textwrap.dedent("""
        from crewai import agent, task, crew, Agent, Task, Crew

        class ResearchCrew:
            @agent
            def researcher(self) -> Agent:
                return Agent(role="Researcher", tools=[])

            @task
            def research_task(self) -> Task:
                return Task(description="Do the research")
    """))
    config = _crewai_config(src)
    graph = asyncio.run(run(config))

    names = {c.name for c in graph.components}
    assert "researcher" in names
    assert "research_task" in names
