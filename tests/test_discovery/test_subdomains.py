"""Tests for subdomain enumeration module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.subdomains import discover_subdomains
from agentrecon.graph.models import ComponentType

TARGET = "https://api.acme.com/chat"
BASE_DOMAIN = "acme.com"


@pytest.mark.asyncio
@respx.mock
async def test_finds_live_ai_subdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    """A resolving subdomain that returns HTTP 200 becomes a component."""
    import socket

    def fake_resolve(host: str) -> str:
        if host == f"chat.{BASE_DOMAIN}":
            return "1.2.3.4"
        raise socket.gaierror("not found")

    monkeypatch.setattr(socket, "gethostbyname", fake_resolve)

    respx.get(f"https://chat.{BASE_DOMAIN}").mock(
        return_value=Response(200, text="ok", headers={"server": "nginx"})
    )

    async with AsyncClient() as client:
        comps = await discover_subdomains(TARGET, client, rate_delay=0.0)

    names = {c.name for c in comps}
    assert f"chat.{BASE_DOMAIN}" in names
    comp = next(c for c in comps if c.name == f"chat.{BASE_DOMAIN}")
    assert comp.type == ComponentType.external_service
    assert comp.confidence == 0.85
    assert comp.discovered_by == "subdomain_discovery"


@pytest.mark.asyncio
@respx.mock
async def test_skips_non_resolving_subdomains(monkeypatch: pytest.MonkeyPatch) -> None:
    """Subdomains that fail DNS resolution produce no components."""
    import socket

    monkeypatch.setattr(socket, "gethostbyname", lambda _h: (_ for _ in ()).throw(
        socket.gaierror("nxdomain")
    ))

    async with AsyncClient() as client:
        comps = await discover_subdomains(TARGET, client, rate_delay=0.0)

    assert comps == []


@pytest.mark.asyncio
@respx.mock
async def test_does_not_reprobe_original_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """The target host itself is never re-probed as a subdomain candidate."""
    import socket

    called_hosts: list[str] = []

    def fake_resolve(host: str) -> str:
        called_hosts.append(host)
        raise socket.gaierror("nxdomain")

    monkeypatch.setattr(socket, "gethostbyname", fake_resolve)

    async with AsyncClient() as client:
        await discover_subdomains("https://chat.acme.com/agent", client, rate_delay=0.0)

    assert "chat.acme.com" not in called_hosts


@pytest.mark.asyncio
@respx.mock
async def test_http_fallback_when_https_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Falls back to http:// when https:// raises a connection error."""
    import socket

    # Use a different target host so api.acme.com is not filtered out
    target = f"https://main.{BASE_DOMAIN}/chat"

    def fake_resolve(host: str) -> str:
        if host == f"api.{BASE_DOMAIN}":
            return "1.2.3.4"
        raise socket.gaierror("nxdomain")

    monkeypatch.setattr(socket, "gethostbyname", fake_resolve)

    respx.get(url__regex=rf"https://api\.{BASE_DOMAIN}").mock(
        side_effect=Exception("connection refused")
    )
    respx.get(url__regex=rf"http://api\.{BASE_DOMAIN}").mock(
        return_value=Response(200, text="ok")
    )

    async with AsyncClient() as client:
        comps = await discover_subdomains(target, client, rate_delay=0.0)

    names = {c.name for c in comps}
    assert f"api.{BASE_DOMAIN}" in names
