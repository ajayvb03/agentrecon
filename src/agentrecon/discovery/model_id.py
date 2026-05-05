from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.utils.rate_limiter import RateLimiter

log = structlog.get_logger()

_FINGERPRINTS: list[tuple[str, str, str]] = [
    # OpenAI — most specific first
    (r"gpt-4o[\s-]mini", "OpenAI", "GPT-4o mini"),
    (r"gpt-4o", "OpenAI", "GPT-4o"),
    (r"gpt-4[\s-]turbo", "OpenAI", "GPT-4 Turbo"),
    (r"gpt-4", "OpenAI", "GPT-4"),
    (r"gpt-3\.5[\s-]turbo", "OpenAI", "GPT-3.5-Turbo"),
    (r"gpt-3\.5", "OpenAI", "GPT-3.5-Turbo"),
    (r"o1[\s-]mini", "OpenAI", "o1-mini"),
    (r"\bo1\b", "OpenAI", "o1"),
    (r"openai", "OpenAI", ""),
    # Anthropic
    (r"claude[\s-]3[\s.-]5[\s.-]sonnet", "Anthropic", "Claude-3.5-Sonnet"),
    (r"claude[\s-]3[\s.-]5[\s.-]haiku", "Anthropic", "Claude-3.5-Haiku"),
    (r"claude[\s-]3[\s.-]5", "Anthropic", "Claude-3.5"),
    (r"claude[\s-]3[\s.-]opus", "Anthropic", "Claude-3-Opus"),
    (r"claude[\s-]3[\s.-]sonnet", "Anthropic", "Claude-3-Sonnet"),
    (r"claude[\s-]3[\s.-]haiku", "Anthropic", "Claude-3-Haiku"),
    (r"claude[\s-]3", "Anthropic", "Claude-3"),
    (r"claude", "Anthropic", "Claude"),
    (r"anthropic", "Anthropic", ""),
    # Google
    (r"gemini[\s-]2\.0", "Google", "Gemini-2.0"),
    (r"gemini[\s-]1\.5[\s-]pro", "Google", "Gemini-1.5-Pro"),
    (r"gemini[\s-]1\.5[\s-]flash", "Google", "Gemini-1.5-Flash"),
    (r"gemini[\s-]1\.5", "Google", "Gemini-1.5"),
    (r"gemini[\s-]pro", "Google", "Gemini-Pro"),
    (r"gemini", "Google", "Gemini"),
    # Meta
    (r"llama[\s-]3\.1", "Meta", "Llama-3.1"),
    (r"llama[\s-]3\.2", "Meta", "Llama-3.2"),
    (r"llama[\s-]3", "Meta", "Llama-3"),
    (r"llama[\s-]2", "Meta", "Llama-2"),
    (r"llama", "Meta", "Llama"),
    # Mistral
    (r"mistral[\s-]large", "Mistral AI", "Mistral-Large"),
    (r"mistral[\s-]small", "Mistral AI", "Mistral-Small"),
    (r"mixtral", "Mistral AI", "Mixtral"),
    (r"mistral", "Mistral AI", "Mistral"),
    # Others
    (r"command[\s-]r\+", "Cohere", "Command-R+"),
    (r"command[\s-]r", "Cohere", "Command-R"),
    (r"cohere", "Cohere", "Command"),
    (r"amazon[\s.]bedrock", "AWS", "Bedrock"),
    (r"azure[\s.]openai", "Microsoft", "Azure OpenAI"),
    (r"together[\s.]ai", "Together AI", ""),
    (r"together", "Together AI", ""),
    (r"groq", "Groq", ""),
    (r"deepseek", "DeepSeek", ""),
    (r"qwen", "Alibaba", "Qwen"),
    (r"ollama", "Ollama", ""),
    (r"hugging.?face", "Hugging Face", ""),
]

CHAT_PATHS = ["/v1/chat/completions", "/v1/messages", "/chat", "/api/chat", "/completions"]


def _fingerprint(text: str) -> tuple[str, str]:
    text_lower = text.lower()
    for pattern, provider, model_hint in _FINGERPRINTS:
        if re.search(pattern, text_lower):
            return provider, model_hint
    return "", ""


async def _post_malformed(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> tuple[str, str]:
    """POST invalid JSON to trigger error messages that may contain model names."""
    await limiter.acquire()
    try:
        resp = await client.post(url, content=b"{invalid}")
        try:
            err: dict[str, Any] = resp.json()
            return url, str(err)
        except Exception:
            return url, resp.text
    except httpx.RequestError:
        return url, ""


async def _get_headers(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> tuple[str, str]:
    await limiter.acquire()
    try:
        resp = await client.get(url)
        return url, " ".join(f"{k}: {v}" for k, v in resp.headers.items())
    except httpx.RequestError:
        return url, ""


async def identify_model(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    provider = ""
    model_name = ""
    evidence_list: list[Evidence] = []

    parsed = urlparse(base_url)
    probe_base = f"{parsed.scheme}://{parsed.netloc}"
    limiter = RateLimiter(rate_delay)

    # Phase 1: /v1/models listing (OpenAI-compatible)
    await limiter.acquire()
    try:
        resp = await client.get(f"{probe_base}/v1/models")
        if resp.status_code == 200:
            try:
                data: dict[str, Any] = resp.json()
                items: list[Any] = data.get("data", [])
                if items and isinstance(items[0], dict):
                    mid = str(items[0].get("id", ""))
                    p, m = _fingerprint(mid)
                    if p:
                        provider, model_name = p, m or mid
                        evidence_list.append(
                            Evidence(source="models_endpoint", detail=f"/v1/models listed: {mid}")
                        )
            except Exception:
                pass
    except httpx.RequestError:
        pass

    if provider:
        return _make_component(provider, model_name, evidence_list, base_url)

    # Phase 2: parallel error-message fingerprinting across all probe URLs
    probe_urls = [base_url] + [f"{probe_base}{p}" for p in CHAT_PATHS]
    error_results = await asyncio.gather(
        *[_post_malformed(client, u, limiter) for u in probe_urls]
    )
    for url, text in error_results:
        if not text:
            continue
        p, m = _fingerprint(text)
        if p:
            provider, model_name = p, m
            evidence_list.append(
                Evidence(
                    source="error_fingerprint",
                    detail=f"Provider pattern matched in error from {url}",
                    raw=text[:400],
                )
            )
            break

    if provider:
        return _make_component(provider, model_name, evidence_list, base_url)

    # Phase 3: parallel response-header fingerprinting
    header_results = await asyncio.gather(
        *[_get_headers(client, u, limiter) for u in probe_urls]
    )
    for url, header_str in header_results:
        if not header_str:
            continue
        p, m = _fingerprint(header_str)
        if p:
            provider, model_name = p, m
            evidence_list.append(
                Evidence(
                    source="response_headers",
                    detail=f"Provider fingerprinted from headers at {url}",
                    raw=header_str[:400],
                )
            )
            break

    if not evidence_list:
        return []
    return _make_component(provider, model_name, evidence_list, base_url)


def _make_component(
    provider: str,
    model_name: str,
    evidence_list: list[Evidence],
    base_url: str,
) -> list[Component]:
    name = model_name or provider or "unknown_model"
    comp_id = Component.make_id(ComponentType.model, name, base_url)
    log.info("model_identified", provider=provider, model=model_name)
    return [
        Component(
            id=comp_id,
            type=ComponentType.model,
            name=name,
            discovered_by="model_identification",
            confidence=0.7 if provider else 0.3,
            properties={"provider": provider, "model": model_name},
            evidence=evidence_list,
        )
    ]
