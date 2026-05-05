"""Tests for R007 — Expensive Tool Has No Rate Limit."""
from __future__ import annotations

from agentrecon.graph.builder import GraphBuilder
from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.rules.r007_no_rate_limit import R007NoRateLimit

rule = R007NoRateLimit()


def _tool(name: str, props: dict[str, object] | None = None) -> Component:
    return Component(
        id=Component.make_id(ComponentType.tool, name),
        type=ComponentType.tool,
        name=name,
        discovered_by="test",
        confidence=1.0,
        properties=props or {},
        evidence=[Evidence(source="test", detail="")],
    )


def _graph(*comps: Component) -> object:
    b = GraphBuilder(target="http://x", mode="gray_box")
    for c in comps:
        b.add_component(c)
    return b.build()


def test_fires_on_dalle_without_rate_limit() -> None:
    tool = _tool("dalle_image_gen", {"description": "Generate images using DALL-E"})
    findings = rule.evaluate(_graph(tool))  # type: ignore[arg-type]
    assert len(findings) == 1
    assert "AGENTRECON-R007" in findings[0].rule_id


def test_fires_on_code_interpreter_without_limit() -> None:
    tool = _tool("code_interpreter")
    findings = rule.evaluate(_graph(tool))  # type: ignore[arg-type]
    assert len(findings) == 1


def test_no_finding_when_rate_limit_present() -> None:
    tool = _tool("dalle_image_gen", {"description": "DALL-E image gen", "rate_limit": "10/min"})
    findings = rule.evaluate(_graph(tool))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_on_quota_property() -> None:
    tool = _tool("tts_tool", {"description": "text to speech", "quota": 100})
    findings = rule.evaluate(_graph(tool))  # type: ignore[arg-type]
    assert findings == []


def test_no_finding_on_safe_tool() -> None:
    tool = _tool("get_weather")
    findings = rule.evaluate(_graph(tool))  # type: ignore[arg-type]
    assert findings == []


def test_fires_on_whisper_transcription() -> None:
    tool = _tool("audio_transcribe", {"description": "Transcribe audio using Whisper"})
    findings = rule.evaluate(_graph(tool))  # type: ignore[arg-type]
    assert len(findings) == 1
