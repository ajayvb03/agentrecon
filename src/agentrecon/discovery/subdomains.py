"""Subdomain enumeration for AI agent deployments.

For a target like https://api.acme.com/chat, enumerate AI-pattern subdomains
under acme.com using async DNS resolution + HTTP validation.
"""
from __future__ import annotations

import asyncio
import socket
from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.utils.rate_limiter import RateLimiter

log = structlog.get_logger()

_AI_SUBDOMAINS = [
    "api", "chat", "agent", "ai", "bot", "assistant", "llm",
    "gpt", "claude", "copilot", "inference", "model", "serve",
    "webhook", "n8n", "agents", "chatbot", "automate", "workflow",
    "openai", "anthropic", "langchain", "mcp", "tools",
    "api.chat", "api.agent", "api.ai",
]


async def _resolve(hostname: str) -> bool:
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(None, socket.gethostbyname, hostname)
        return True
    except OSError:
        return False


async def _probe_subdomain(
    client: httpx.AsyncClient,
    hostname: str,
    limiter: RateLimiter,
    base_url: str,
) -> Component | None:
    resolves = await _resolve(hostname)
    if not resolves:
        return None

    await limiter.acquire()
    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}"
        try:
            resp = await client.get(url, follow_redirects=True)
            ct = resp.headers.get("content-type", "")
            server = resp.headers.get("server", "")
            log.info("subdomain_found", hostname=hostname, status=resp.status_code, server=server)
            comp_id = Component.make_id(ComponentType.external_service, hostname, base_url)
            return Component(
                id=comp_id,
                type=ComponentType.external_service,
                name=hostname,
                discovered_by="subdomain_discovery",
                confidence=0.85,
                properties={
                    "url": url,
                    "status_code": resp.status_code,
                    "content_type": ct,
                    "server": server,
                },
                evidence=[
                    Evidence(
                        source="dns_and_http_probe",
                        detail=(
                            f"Subdomain {hostname} resolves and returned"
                            f" HTTP {resp.status_code}"
                        ),
                    )
                ],
            )
        except Exception:
            continue  # Try next scheme; network / TLS errors are expected
    return None


async def discover_subdomains(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    parsed = urlparse(base_url)
    host = parsed.netloc

    # Strip port and any existing subdomain to get the registrable domain.
    # For "api.acme.com" we want to probe "*.acme.com".
    # Simple heuristic: take the last two labels.
    parts = host.split(".")
    base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host

    # Don't re-probe the target's own host
    candidates = [
        f"{sub}.{base_domain}"
        for sub in _AI_SUBDOMAINS
        if f"{sub}.{base_domain}" != host
    ]

    limiter = RateLimiter(rate_delay)
    tasks = [_probe_subdomain(client, h, limiter, base_url) for h in candidates]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    components: list[Component] = []
    for r in results:
        if isinstance(r, Component):
            components.append(r)
        elif isinstance(r, BaseException):
            log.debug("subdomain_probe_error", error=str(r))

    return components
