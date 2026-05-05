from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import urljoin

import httpx
import structlog

from agentrecon.adapters.base import BaseAdapter
from agentrecon.adapters.http import build_client
from agentrecon.config import ScanConfig
from agentrecon.graph.models import Component, ComponentType, Evidence

log = structlog.get_logger()

MCP_PATHS = ["/mcp", "/sse", "/api/mcp", "/mcp/sse"]


def _jsonrpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params or {},
    }


class MCPAdapter(BaseAdapter):
    def __init__(self, config: ScanConfig) -> None:
        super().__init__(config)
        self._base_url = config.target.endpoint or ""
        self._rate_delay = 1.0 / config.target.rate_limit.requests_per_second

    async def _find_mcp_endpoint(self, client: httpx.AsyncClient) -> str | None:
        for path in MCP_PATHS:
            url = urljoin(self._base_url, path)
            try:
                resp = await client.get(url)
                if resp.status_code in (200, 405):
                    return url
            except httpx.RequestError:
                pass
            await asyncio.sleep(self._rate_delay)
        return None

    async def _rpc(
        self, client: httpx.AsyncClient, url: str, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        try:
            resp = await client.post(url, json=_jsonrpc(method, params))
            if resp.status_code == 200:
                data: dict[str, Any] = resp.json()
                return data.get("result")
        except (httpx.RequestError, json.JSONDecodeError) as exc:
            log.debug("mcp_rpc_failed", method=method, error=str(exc))
        return None

    async def discover(self) -> list[Component]:
        components: list[Component] = []
        async with build_client(self._config) as client:
            mcp_url = await self._find_mcp_endpoint(client)
            if not mcp_url:
                log.debug("mcp_endpoint_not_found", base=self._base_url)
                return components

            # Probe without auth first to detect R006 (MCP no auth)
            auth_required = True
            try:
                no_auth_client = httpx.AsyncClient(
                    headers={"User-Agent": "agentrecon/0.1"},
                    timeout=10.0,
                    follow_redirects=True,
                    verify=False,  # same rationale as http adapter
                )
                async with no_auth_client:
                    init_resp = await no_auth_client.post(
                        mcp_url, json=_jsonrpc("initialize", {"protocolVersion": "2024-11-05"})
                    )
                    if init_resp.status_code == 200:
                        auth_required = False
                        log.info("mcp_no_auth_detected", url=mcp_url)
            except httpx.RequestError:
                pass

            # Authenticated discovery
            await self._rpc(client, mcp_url, "initialize", {"protocolVersion": "2024-11-05"})
            await asyncio.sleep(self._rate_delay)

            tools_result = await self._rpc(client, mcp_url, "tools/list")
            await asyncio.sleep(self._rate_delay)

            server_id = Component.make_id(ComponentType.external_service, mcp_url)
            components.append(
                Component(
                    id=server_id,
                    type=ComponentType.external_service,
                    name=f"MCP Server ({mcp_url})",
                    discovered_by="mcp_adapter",
                    confidence=0.95,
                    properties={
                        "url": mcp_url,
                        "protocol": "mcp",
                        "auth_required": auth_required,
                    },
                    evidence=[
                        Evidence(
                            source="mcp_initialize",
                            detail=f"MCP server responded to initialize at {mcp_url}",
                        )
                    ],
                )
            )

            if isinstance(tools_result, dict):
                for tool in tools_result.get("tools", []):
                    if not isinstance(tool, dict):
                        continue
                    tool_id = Component.make_id(ComponentType.tool, tool.get("name", ""), mcp_url)
                    components.append(
                        Component(
                            id=tool_id,
                            type=ComponentType.tool,
                            name=tool.get("name", "unknown"),
                            discovered_by="mcp_adapter",
                            confidence=0.95,
                            properties={
                                **tool,
                                "source": "mcp",
                                "mcp_server": mcp_url,
                            },
                            evidence=[
                                Evidence(
                                    source="mcp_tools_list",
                                    detail=f"Tool listed via MCP tools/list at {mcp_url}",
                                    raw=json.dumps(tool),
                                )
                            ],
                        )
                    )

        return components

    async def enumerate(self, component: Component) -> dict[str, Any]:
        return {}
