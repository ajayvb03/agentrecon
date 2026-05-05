"""Tests for tool discovery module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.tools import discover_tools
from agentrecon.graph.models import ComponentType

BASE = "https://example.com/webhook/abc/chat"
HOST = "https://example.com"


@pytest.mark.asyncio
@respx.mock
async def test_discovers_tools_from_openapi_spec() -> None:
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/search": {"get": {"operationId": "search_web", "description": "Search the web"}},
            "/email": {"post": {"operationId": "send_email", "summary": "Send an email"}},
        },
    }
    respx.get(f"{HOST}/openapi.json").mock(return_value=Response(
        200, json=spec, headers={"content-type": "application/json"},
    ))
    respx.get(url__regex=rf"{HOST}/(?!openapi\.json).*").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await discover_tools(BASE, client, rate_delay=0.0)

    assert len(comps) == 2
    names = {c.name for c in comps}
    assert "search_web" in names
    assert "send_email" in names
    assert all(c.type == ComponentType.tool for c in comps)


@pytest.mark.asyncio
@respx.mock
async def test_discovers_tool_from_ai_plugin() -> None:
    plugin = {
        "name_for_model": "acme_search",
        "name_for_human": "Acme Search",
        "description_for_model": "Search Acme products",
        "api": {"url": "https://acme.com/openapi.json"},
    }
    respx.get(f"{HOST}/.well-known/ai-plugin.json").mock(return_value=Response(
        200, json=plugin, headers={"content-type": "application/json"},
    ))
    respx.get(url__regex=rf"{HOST}/(?!\\.well-known).*").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await discover_tools(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].name == "acme_search"


@pytest.mark.asyncio
@respx.mock
async def test_discovers_tool_from_error_leak() -> None:
    respx.get(url__regex=rf"{HOST}/.*").mock(return_value=Response(404))
    leaked = {"tools": [{"name": "leaked_tool", "description": "Found in error"}]}
    respx.post(f"{HOST}/v1/chat/completions").mock(return_value=Response(
        400, json=leaked, headers={"content-type": "application/json"},
    ))
    respx.post(url__regex=rf"{HOST}/(?!v1/chat/completions).*").mock(
        return_value=Response(200, json={})
    )

    async with AsyncClient() as client:
        comps = await discover_tools(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].name == "leaked_tool"
    assert comps[0].discovered_by == "tool_discovery_error_leak"


@pytest.mark.asyncio
@respx.mock
async def test_no_tools_when_all_404() -> None:
    respx.get(url__regex=rf"{HOST}/.*").mock(return_value=Response(404))
    respx.post(url__regex=rf"{HOST}/.*").mock(return_value=Response(200, json={}))

    async with AsyncClient() as client:
        comps = await discover_tools(BASE, client, rate_delay=0.0)

    assert comps == []
