from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.adapters.base import BaseAdapter
from agentrecon.config import AuthConfig, ScanConfig
from agentrecon.graph.models import Component, ComponentType, Evidence

log = structlog.get_logger()


def _build_headers(auth: AuthConfig) -> dict[str, str]:
    headers: dict[str, str] = {"User-Agent": "agentrecon/0.1"}
    if auth.type == "bearer" and auth.token:
        headers["Authorization"] = f"Bearer {auth.token}"
    elif auth.type == "api_key" and auth.token:
        headers[auth.header or "X-API-Key"] = auth.token
    elif auth.type == "basic" and auth.username and auth.password:
        import base64

        creds = base64.b64encode(f"{auth.username}:{auth.password}".encode()).decode()
        headers["Authorization"] = f"Basic {creds}"
    return headers


def build_client(config: ScanConfig) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers=_build_headers(config.target.auth),
        timeout=15.0,
        follow_redirects=True,
        verify=False,  # targets in engagements often use self-signed certs
    )


class HTTPAdapter(BaseAdapter):
    def __init__(self, config: ScanConfig) -> None:
        super().__init__(config)
        self._base_url = config.target.endpoint or ""
        self._rate_delay = 1.0 / config.target.rate_limit.requests_per_second

    async def discover(self) -> list[Component]:
        agent_id = Component.make_id(ComponentType.agent, self._base_url)
        return [
            Component(
                id=agent_id,
                type=ComponentType.agent,
                name=urlparse(self._base_url).netloc or self._base_url,
                discovered_by="http_adapter",
                confidence=1.0,
                properties={"endpoint": self._base_url, "mode": self._config.target.mode},
                evidence=[Evidence(source="config", detail="Provided as target endpoint")],
            )
        ]

    async def enumerate(self, component: Component) -> dict[str, Any]:
        details: dict[str, Any] = {}
        base = str(component.properties.get("endpoint", self._base_url))
        async with build_client(self._config) as client:
            for path in ["/", "/health", "/openapi.json"]:
                url = f"{base.rstrip('/')}{path}"
                try:
                    resp = await client.get(url)
                    details[path] = {
                        "status": resp.status_code,
                        "server": resp.headers.get("server", ""),
                        "content_type": resp.headers.get("content-type", ""),
                    }
                    log.debug("enumerated", url=url, status=resp.status_code)
                except httpx.RequestError as exc:
                    log.debug("enumerate_failed", url=url, error=str(exc))
                await asyncio.sleep(self._rate_delay)
        return details
