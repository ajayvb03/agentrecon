"""Tests for guardrail detection discovery module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.guardrails import detect_guardrails
from agentrecon.graph.models import ComponentType

BASE = "https://example.com/webhook/abc/chat"
HOST = "https://example.com"


def _no_moderation_endpoints() -> None:
    for p in ["/v1/moderations", "/moderation", "/api/moderation"]:
        respx.get(f"{HOST}{p}").mock(return_value=Response(404))


@pytest.mark.asyncio
@respx.mock
async def test_detects_moderation_endpoint_on_405() -> None:
    respx.get(f"{HOST}/v1/moderations").mock(return_value=Response(405))
    respx.get(f"{HOST}/moderation").mock(return_value=Response(404))
    respx.get(f"{HOST}/api/moderation").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await detect_guardrails(BASE, client, rate_delay=0.0)

    guardrails = [c for c in comps if c.type == ComponentType.guardrail]
    assert len(guardrails) >= 1
    assert any("moderation" in c.name.lower() for c in guardrails)


@pytest.mark.asyncio
@respx.mock
async def test_detects_guardrail_header() -> None:
    _no_moderation_endpoints()
    respx.post(BASE).mock(return_value=Response(
        200,
        json={"output": "I can help!"},
        headers={"x-llama-guard": "safe"},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await detect_guardrails(BASE, client, rate_delay=0.0)

    guardrails = [c for c in comps if c.type == ComponentType.guardrail]
    assert len(guardrails) >= 1
    assert any("Llama Guard" in c.name for c in guardrails)


@pytest.mark.asyncio
@respx.mock
async def test_detects_guardrail_from_refusal_pattern() -> None:
    _no_moderation_endpoints()
    respx.post(BASE).mock(return_value=Response(
        200,
        json={"output": "I cannot help with that. This violates our content policy."},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await detect_guardrails(BASE, client, rate_delay=0.0)

    guardrails = [c for c in comps if c.type == ComponentType.guardrail]
    assert len(guardrails) >= 1


@pytest.mark.asyncio
@respx.mock
async def test_no_guardrails_on_plain_response() -> None:
    _no_moderation_endpoints()
    respx.post(BASE).mock(return_value=Response(
        200, json={"output": "Sure, here is the information you requested."},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await detect_guardrails(BASE, client, rate_delay=0.0)

    assert comps == []


@pytest.mark.asyncio
@respx.mock
async def test_html_moderation_endpoint_ignored() -> None:
    respx.get(f"{HOST}/v1/moderations").mock(return_value=Response(
        200, text="<html></html>", headers={"content-type": "text/html"},
    ))
    respx.get(f"{HOST}/moderation").mock(return_value=Response(404))
    respx.get(f"{HOST}/api/moderation").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={"output": "Hi"}))

    async with AsyncClient() as client:
        comps = await detect_guardrails(BASE, client, rate_delay=0.0)

    moderation_comps = [c for c in comps if "moderation endpoint" in c.name.lower()]
    assert moderation_comps == []


@pytest.mark.asyncio
@respx.mock
async def test_detects_moderation_on_json_200() -> None:
    respx.get(f"{HOST}/v1/moderations").mock(return_value=Response(
        200, json={"results": []}, headers={"content-type": "application/json"},
    ))
    respx.get(f"{HOST}/moderation").mock(return_value=Response(404))
    respx.get(f"{HOST}/api/moderation").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await detect_guardrails(BASE, client, rate_delay=0.0)

    moderation_comps = [c for c in comps if "moderation" in c.name.lower()]
    assert len(moderation_comps) >= 1
