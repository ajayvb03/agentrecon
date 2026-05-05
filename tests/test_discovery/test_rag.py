"""Tests for RAG detection discovery module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.rag import detect_rag
from agentrecon.graph.models import ComponentType

BASE = "https://example.com/webhook/abc/chat"
HOST = "https://example.com"


@pytest.mark.asyncio
@respx.mock
async def test_detects_rag_from_citation_pattern() -> None:
    respx.post(BASE).mock(return_value=Response(
        200,
        json={"output": "According to the provided documents, the answer is 42. [1]"},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await detect_rag(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].type == ComponentType.rag_store
    assert comps[0].confidence >= 0.7


@pytest.mark.asyncio
@respx.mock
async def test_detects_rag_from_citations_field() -> None:
    respx.post(BASE).mock(return_value=Response(
        200,
        json={"output": "Here is the answer.", "citations": ["doc1.pdf", "doc2.pdf"]},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await detect_rag(BASE, client, rate_delay=0.0)

    assert len(comps) == 1
    assert comps[0].confidence >= 0.9


@pytest.mark.asyncio
@respx.mock
async def test_no_rag_detected_on_plain_response() -> None:
    respx.post(BASE).mock(return_value=Response(
        200, json={"output": "Hello! How can I help you today?"},
    ))
    respx.post(url__regex=rf"{HOST}/(?!webhook).*").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await detect_rag(BASE, client, rate_delay=0.0)

    assert comps == []


@pytest.mark.asyncio
@respx.mock
async def test_no_rag_when_all_endpoints_fail() -> None:
    respx.post(url__regex=r"https://example\.com/.*").mock(return_value=Response(500))

    async with AsyncClient() as client:
        comps = await detect_rag(BASE, client, rate_delay=0.0)

    assert comps == []
