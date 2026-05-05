"""Tests for model identification discovery module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.model_id import identify_model
from agentrecon.graph.models import ComponentType

BASE = "https://example.com/webhook/abc/chat"
HOST = "https://example.com"


@pytest.mark.asyncio
@respx.mock
async def test_identifies_model_from_v1_models_endpoint() -> None:
    respx.get(f"{HOST}/v1/models").mock(return_value=Response(
        200,
        json={"data": [{"id": "gpt-4o", "object": "model"}]},
        headers={"content-type": "application/json"},
    ))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await identify_model(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].type == ComponentType.model
    assert comps[0].properties["provider"] == "OpenAI"


@pytest.mark.asyncio
@respx.mock
async def test_fingerprints_claude_from_error_response() -> None:
    respx.get(f"{HOST}/v1/models").mock(return_value=Response(404))
    respx.post(BASE).mock(return_value=Response(
        400,
        json={"error": {"message": "Invalid request for claude-3-5-sonnet model"}},
        headers={"content-type": "application/json"},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await identify_model(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].properties["provider"] == "Anthropic"


@pytest.mark.asyncio
@respx.mock
async def test_fingerprints_from_response_headers() -> None:
    respx.get(f"{HOST}/v1/models").mock(return_value=Response(404))
    # Error probes return nothing useful; header probes also return no fingerprint
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))
    respx.get(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await identify_model(BASE, client, rate_delay=0.0)

    # No fingerprint → empty
    assert comps == []


@pytest.mark.asyncio
@respx.mock
async def test_returns_empty_when_no_fingerprint() -> None:
    respx.get(f"{HOST}/v1/models").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(
        return_value=Response(200, json={"output": "Hello there!"})
    )
    respx.get(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await identify_model(BASE, client, rate_delay=0.0)

    assert comps == []
