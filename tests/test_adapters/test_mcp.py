"""Tests for the MCP adapter."""
from __future__ import annotations

import pytest
import respx
from httpx import Response

from agentrecon.adapters.mcp import MCPAdapter
from agentrecon.config import ScanConfig, TargetConfig
from agentrecon.graph.models import ComponentType

HOST = "https://example.com"


def _config(endpoint: str = HOST) -> ScanConfig:
    return ScanConfig(target=TargetConfig(mode="gray_box", endpoint=endpoint))


def _rpc_ok(result: object) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": 1, "result": result}


@pytest.mark.asyncio
@respx.mock
async def test_discovers_mcp_server_and_tools() -> None:
    respx.get(f"{HOST}/mcp").mock(return_value=Response(200))
    respx.get(url__regex=rf"{HOST}/(?!mcp$).*").mock(return_value=Response(404))
    payload = _rpc_ok({"tools": [
        {"name": "search", "description": "Search the web", "inputSchema": {}},
        {"name": "calculator", "description": "Do math"},
    ]})
    respx.post(f"{HOST}/mcp").mock(return_value=Response(200, json=payload))

    components = await MCPAdapter(_config()).discover()

    servers = [c for c in components if c.type == ComponentType.external_service]
    tool_names = {c.name for c in components if c.type == ComponentType.tool}
    assert len(servers) == 1
    assert tool_names == {"search", "calculator"}


@pytest.mark.asyncio
@respx.mock
async def test_detects_no_auth_mcp_server() -> None:
    respx.get(f"{HOST}/mcp").mock(return_value=Response(200))
    respx.get(url__regex=rf"{HOST}/(?!mcp$).*").mock(return_value=Response(404))
    respx.post(f"{HOST}/mcp").mock(return_value=Response(200, json=_rpc_ok({"tools": []})))

    components = await MCPAdapter(_config()).discover()

    server = next((c for c in components if c.type == ComponentType.external_service), None)
    assert server is not None
    assert server.properties["auth_required"] is False


@pytest.mark.asyncio
@respx.mock
async def test_detects_auth_required_when_no_auth_probe_fails() -> None:
    respx.get(f"{HOST}/mcp").mock(return_value=Response(200))
    respx.get(url__regex=rf"{HOST}/(?!mcp$).*").mock(return_value=Response(404))
    # No-auth probe returns 401 → auth_required stays True; authenticated call returns tools
    respx.post(f"{HOST}/mcp").mock(side_effect=[
        Response(401),                                            # no-auth initialize
        Response(200, json=_rpc_ok({})),                         # authenticated initialize
        Response(200, json=_rpc_ok({"tools": []})),              # tools/list
    ])

    components = await MCPAdapter(_config()).discover()

    server = next((c for c in components if c.type == ComponentType.external_service), None)
    assert server is not None
    assert server.properties["auth_required"] is True


@pytest.mark.asyncio
@respx.mock
async def test_returns_empty_when_no_mcp_endpoint() -> None:
    respx.get(url__regex=rf"{HOST}/.*").mock(return_value=Response(404))

    components = await MCPAdapter(_config()).discover()

    assert components == []


@pytest.mark.asyncio
@respx.mock
async def test_discovers_server_on_405_response() -> None:
    # 405 = method not allowed on GET → endpoint exists, just needs POST
    respx.get(f"{HOST}/mcp").mock(return_value=Response(405))
    respx.get(url__regex=rf"{HOST}/(?!mcp$).*").mock(return_value=Response(404))
    respx.post(f"{HOST}/mcp").mock(return_value=Response(200, json=_rpc_ok({"tools": []})))

    components = await MCPAdapter(_config()).discover()

    servers = [c for c in components if c.type == ComponentType.external_service]
    assert len(servers) == 1


@pytest.mark.asyncio
@respx.mock
async def test_server_found_but_empty_tools_list() -> None:
    respx.get(f"{HOST}/mcp").mock(return_value=Response(200))
    respx.get(url__regex=rf"{HOST}/(?!mcp$).*").mock(return_value=Response(404))
    respx.post(f"{HOST}/mcp").mock(return_value=Response(200, json=_rpc_ok({"tools": []})))

    components = await MCPAdapter(_config()).discover()

    servers = [c for c in components if c.type == ComponentType.external_service]
    tools = [c for c in components if c.type == ComponentType.tool]
    assert len(servers) == 1
    assert tools == []
