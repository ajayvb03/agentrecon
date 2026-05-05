"""Tests for CrewAI white-box adapter."""
from __future__ import annotations

import textwrap
from pathlib import Path

from agentrecon.adapters.crewai import _parse_file, _parse_file_with_edges
from agentrecon.graph.models import ComponentType, EdgeType


def _write(tmp_path: Path, code: str) -> Path:
    f = tmp_path / "crew.py"
    f.write_text(textwrap.dedent(code))
    return f


def test_detects_agent_instantiation(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import Agent
        researcher = Agent(role="Researcher", goal="Find info", tools=[search_tool])
    """)
    comps = _parse_file(f)
    agent_comps = [c for c in comps if c.type == ComponentType.agent]
    assert len(agent_comps) == 1
    assert agent_comps[0].name == "Researcher"
    assert agent_comps[0].confidence == 1.0
    assert agent_comps[0].discovered_by == "crewai_adapter"


def test_agent_tool_edge(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import Agent
        researcher = Agent(role="Analyst", tools=[web_search, db_query])
    """)
    _, edges = _parse_file_with_edges(f)
    src_names = {src for src, _, _, _ in edges}
    tgt_names = {tgt for _, tgt, _, _ in edges}
    assert "Analyst" in src_names
    assert "web_search" in tgt_names
    assert "db_query" in tgt_names
    for _src, _tgt, etype, user_ctrl in edges:
        assert etype == EdgeType.invokes
        assert user_ctrl is True


def test_detects_task_instantiation(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import Task
        task = Task(description="Write a report on AI trends", agent=researcher)
    """)
    comps = _parse_file(f)
    task_comps = [c for c in comps if c.type == ComponentType.tool]
    assert len(task_comps) == 1
    assert "Write a report" in task_comps[0].name
    assert task_comps[0].properties.get("crewai_type") == "task"


def test_task_agent_edge(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import Task
        task = Task(description="Summarize findings", agent="researcher")
    """)
    _, edges = _parse_file_with_edges(f)
    assert any(src == "researcher" for src, _, _, _ in edges)


def test_detects_decorator_agent(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import agent

        class MyCrew:
            @agent
            def researcher(self):
                return Agent(role="Researcher")
    """)
    comps = _parse_file(f)
    agent_comps = [c for c in comps if c.type == ComponentType.agent]
    assert any(c.name == "researcher" for c in agent_comps)


def test_detects_decorator_task(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import task

        class MyCrew:
            @task
            def analysis_task(self):
                return Task(description="Analyze data")
    """)
    comps = _parse_file(f)
    task_comps = [c for c in comps if c.type == ComponentType.tool]
    assert any(c.name == "analysis_task" for c in task_comps)


def test_detects_llm(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import LLM
        llm = LLM(model="gpt-4o")
    """)
    comps = _parse_file(f)
    model_comps = [c for c in comps if c.type == ComponentType.model]
    assert len(model_comps) == 1
    assert model_comps[0].name == "gpt-4o"


def test_multiple_agents(tmp_path: Path) -> None:
    f = _write(tmp_path, """
        from crewai import Agent
        a1 = Agent(role="Researcher", tools=[])
        a2 = Agent(role="Writer", tools=[])
        a3 = Agent(role="Editor", tools=[])
    """)
    comps = _parse_file(f)
    roles = {c.name for c in comps if c.type == ComponentType.agent}
    assert roles == {"Researcher", "Writer", "Editor"}


def test_syntax_error_returns_empty(tmp_path: Path) -> None:
    f = tmp_path / "bad.py"
    f.write_text("def broken(: pass")
    comps = _parse_file(f)
    assert comps == []
