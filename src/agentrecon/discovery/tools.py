from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.utils.rate_limiter import RateLimiter

log = structlog.get_logger()

SPEC_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/v1/openapi.json",
    "/docs/openapi.json",
    "/.well-known/ai-plugin.json",
]

CHAT_PATHS = [
    "/v1/chat/completions",
    "/v1/messages",
    "/chat",
    "/api/chat",
    "/completions",
]


def _tools_from_openapi(spec: dict[str, Any]) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    for path, methods in spec.get("paths", {}).items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            if not isinstance(op, dict):
                continue
            tools.append(
                {
                    "name": op.get("operationId", f"{method}_{path}"),
                    "description": op.get("description", op.get("summary", "")),
                    "path": path,
                    "method": method.upper(),
                    "parameters": op.get("parameters", []),
                }
            )
    return tools


def _tools_from_ai_plugin(plugin: dict[str, Any]) -> list[dict[str, Any]]:
    api = plugin.get("api", {})
    return [
        {
            "name": plugin.get("name_for_model", plugin.get("name_for_human", "plugin")),
            "description": plugin.get("description_for_model", ""),
            "api_url": api.get("url", ""),
            "auth": plugin.get("auth", {}),
        }
    ]


def _probe_base(base_url: str) -> str:
    parsed = urlparse(base_url)
    return f"{parsed.scheme}://{parsed.netloc}"


async def _get_spec(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> tuple[str, dict[str, Any] | None]:
    await limiter.acquire()
    try:
        resp = await client.get(url)
        if resp.status_code == 200:
            try:
                return url, resp.json()
            except Exception:
                pass
    except httpx.RequestError as exc:
        log.debug("tool_spec_probe_failed", url=url, error=str(exc))
    return url, None


async def _post_error_probe(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> tuple[str, dict[str, Any] | None]:
    await limiter.acquire()
    try:
        resp = await client.post(url, content=b"{invalid json}")
        if resp.status_code in (400, 422):
            try:
                return url, resp.json()
            except Exception:
                pass
    except httpx.RequestError as exc:
        log.debug("tool_error_probe_failed", url=url, error=str(exc))
    return url, None


async def discover_tools(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    probe_base = _probe_base(base_url)
    limiter = RateLimiter(rate_delay)
    components: list[Component] = []

    # Probe all spec paths and error-leak paths concurrently
    spec_urls = [f"{probe_base}{p}" for p in SPEC_PATHS]
    chat_urls = [f"{probe_base}{p}" for p in CHAT_PATHS]

    spec_results, error_results = await asyncio.gather(
        asyncio.gather(*[_get_spec(client, u, limiter) for u in spec_urls]),
        asyncio.gather(*[_post_error_probe(client, u, limiter) for u in chat_urls]),
    )

    for url, data in spec_results:
        if data is None:
            continue
        path = url.replace(probe_base, "")
        if path == "/.well-known/ai-plugin.json":
            raw_tools = _tools_from_ai_plugin(data)
            source = "ai_plugin_json"
        else:
            raw_tools = _tools_from_openapi(data)
            source = "openapi_spec"
        for tool in raw_tools:
            tid = Component.make_id(ComponentType.tool, str(tool.get("name", "")), base_url)
            components.append(
                Component(
                    id=tid,
                    type=ComponentType.tool,
                    name=str(tool.get("name", "unknown")),
                    discovered_by="tool_discovery",
                    confidence=0.9,
                    properties=tool,
                    evidence=[
                        Evidence(
                            source=source,
                            detail=f"Discovered from {url}",
                            raw=json.dumps(tool),
                        )
                    ],
                )
            )
            log.info("tool_found", name=tool.get("name"), source=source)

    for url, err in error_results:
        if err is None:
            continue
        leaked = err.get("functions") or err.get("tools") or []
        for item in leaked:
            if not isinstance(item, dict):
                continue
            tid = Component.make_id(ComponentType.tool, str(item.get("name", "")), base_url)
            if any(c.id == tid for c in components):
                continue
            components.append(
                Component(
                    id=tid,
                    type=ComponentType.tool,
                    name=str(item.get("name", "unknown")),
                    discovered_by="tool_discovery_error_leak",
                    confidence=0.7,
                    properties=item,
                    evidence=[
                        Evidence(
                            source="error_response_leak",
                            detail=f"Tool schema in error response from {url}",
                            raw=json.dumps(item),
                        )
                    ],
                )
            )
            log.info("tool_found_via_error_leak", name=item.get("name"), url=url)

    return components
