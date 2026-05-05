from __future__ import annotations

from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.utils.rate_limiter import RateLimiter

log = structlog.get_logger()

AGENT_PATHS = [
    "/",
    "/chat",
    "/agent",
    "/api/chat",
    "/api/agent",
    "/v1/chat/completions",
    "/v1/messages",
    "/v1/completions",
    "/openai/v1/chat/completions",
    "/completions",
    "/messages",
    "/invoke",
    "/api/invoke",
    "/run",
    "/.well-known/ai-plugin.json",
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/v1/models",
    "/models",
    "/mcp",
    "/sse",
    "/health",
    "/healthz",
    "/robots.txt",
    "/sitemap.xml",
]


def _probe_base(base_url: str) -> str:
    parsed = urlparse(base_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _is_html(resp: httpx.Response) -> bool:
    return "text/html" in resp.headers.get("content-type", "")


async def _get(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> httpx.Response | None:
    await limiter.acquire()
    try:
        return await client.get(url)
    except httpx.RequestError as exc:
        log.debug("endpoint_probe_failed", url=url, error=str(exc))
        return None


async def discover_endpoints(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    host = urlparse(base_url).netloc
    probe_base = _probe_base(base_url)
    limiter = RateLimiter(rate_delay)

    # Fire all path probes concurrently — limiter keeps total rate ≤ 1/rate_delay rps
    urls = [f"{probe_base}{path}" for path in AGENT_PATHS]
    import asyncio
    responses = await asyncio.gather(*[_get(client, url, limiter) for url in urls])

    components: list[Component] = []
    for path, resp in zip(AGENT_PATHS, responses, strict=True):
        if resp is None:
            continue
        url = f"{probe_base}{path}"
        ct = resp.headers.get("content-type", "")

        if _is_html(resp):
            log.debug("endpoint_skipped_html", url=url, status=resp.status_code)
            continue

        if resp.status_code >= 500:
            continue

        comp_id = Component.make_id(ComponentType.external_service, url)
        confidence = 0.8 if resp.status_code == 200 else 0.4
        components.append(
            Component(
                id=comp_id,
                type=ComponentType.external_service,
                name=f"{host}{path}",
                discovered_by="endpoint_discovery",
                confidence=confidence,
                properties={
                    "url": url,
                    "path": path,
                    "status_code": resp.status_code,
                    "content_type": ct,
                    "server": resp.headers.get("server", ""),
                    "length": len(resp.content),
                },
                evidence=[
                    Evidence(
                        source="http_probe",
                        detail=f"GET {url} → {resp.status_code}",
                        raw=ct,
                    )
                ],
            )
        )
        log.debug("endpoint_found", url=url, status=resp.status_code)

    return components
