"""Tests for endpoint discovery module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.endpoints import discover_endpoints
from agentrecon.graph.models import ComponentType

BASE = "https://example.com/webhook/abc/chat"
HOST = "https://example.com"

_HTML = Response(200, text="<html></html>", headers={"content-type": "text/html"})
_JSON_OK = Response(200, json={"status": "ok"}, headers={"content-type": "application/json"})


@pytest.mark.asyncio
@respx.mock
async def test_discovers_json_endpoint() -> None:
    respx.get(f"{HOST}/healthz").mock(return_value=_JSON_OK)
    respx.get(url__regex=rf"{HOST}/(?!healthz)").mock(return_value=_HTML)

    async with AsyncClient() as client:
        comps = await discover_endpoints(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].properties["path"] == "/healthz"
    assert comps[0].type == ComponentType.external_service
    assert comps[0].confidence == 0.8


@pytest.mark.asyncio
@respx.mock
async def test_skips_html_responses() -> None:
    respx.get(url__regex=r"https://example\.com/.*").mock(return_value=_HTML)

    async with AsyncClient() as client:
        comps = await discover_endpoints(BASE, client, rate_delay=0.0)

    assert comps == []


@pytest.mark.asyncio
@respx.mock
async def test_lower_confidence_on_non_200() -> None:
    respx.get(f"{HOST}/openapi.json").mock(return_value=Response(
        404, json={"error": "not found"}, headers={"content-type": "application/json"},
    ))
    respx.get(url__regex=rf"{HOST}/(?!openapi\.json)").mock(return_value=_HTML)

    async with AsyncClient() as client:
        comps = await discover_endpoints(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].confidence == 0.4


@pytest.mark.asyncio
@respx.mock
async def test_skips_server_errors() -> None:
    respx.get(url__regex=r"https://example\.com/.*").mock(return_value=Response(
        500, json={"error": "boom"}, headers={"content-type": "application/json"},
    ))

    async with AsyncClient() as client:
        comps = await discover_endpoints(BASE, client, rate_delay=0.0)

    assert comps == []


@pytest.mark.asyncio
@respx.mock
async def test_uses_host_not_full_path_for_probing() -> None:
    seen_urls: list[str] = []

    def capture(request: object) -> Response:
        seen_urls.append(str(request.url))  # type: ignore[union-attr]
        return _HTML

    respx.get(url__regex=r"https://example\.com/.*").mock(side_effect=capture)

    async with AsyncClient() as client:
        await discover_endpoints(BASE, client, rate_delay=0.0)

    assert all("/webhook/abc/chat/" not in url for url in seen_urls)
    assert any(url == f"{HOST}/healthz" for url in seen_urls)
