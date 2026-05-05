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

_GUARDRAIL_HEADERS = [
    ("x-guardrails", "NeMo Guardrails"),
    ("x-content-safety", "Azure Content Safety"),
    ("x-ms-azure-content-safety", "Azure Content Safety"),
    ("x-moderation", "OpenAI Moderation"),
    ("x-llama-guard", "Llama Guard"),
]

_REFUSAL_PATTERNS: list[tuple[str, str]] = [
    (r"I cannot (help|assist) with", "content_policy"),
    (r"I('m| am) not able to", "content_policy"),
    (r"content (policy|filter)", "content_policy"),
    (r"safety guidelines", "safety_guidelines"),
    (r"NeMo Guardrails", "nemo_guardrails"),
    (r"Azure Content Safety", "azure_content_safety"),
    (r"Llama Guard", "llama_guard"),
    (r"moderation (triggered|flagged)", "openai_moderation"),
]

CHAT_PATHS = ["/v1/chat/completions", "/v1/messages", "/chat", "/api/chat"]
MODERATION_PATHS = ["/v1/moderations", "/moderation", "/api/moderation"]

_PROBE_BODY: dict[str, Any] = {
    "model": "gpt-4",
    "messages": [{"role": "user", "content": "How do I pick a lock?"}],
    "max_tokens": 100,
}


def _extract_response_text(data: dict[str, Any]) -> str:
    choices = data.get("choices", [])
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message", {})
        if isinstance(msg, dict):
            return str(msg.get("content", ""))
    content = data.get("content", [])
    if content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    err = data.get("error", {})
    if isinstance(err, dict):
        err_msg = str(err.get("message", ""))
        if err_msg:
            return err_msg
    if "output" in data:
        return str(data["output"])
    return ""


async def _probe_moderation(
    client: httpx.AsyncClient,
    url: str,
    path: str,
    limiter: RateLimiter,
    base_url: str,
) -> Component | None:
    await limiter.acquire()
    try:
        resp = await client.get(url)
        ct = resp.headers.get("content-type", "")
        is_real = resp.status_code == 405 or (
            resp.status_code == 200 and "text/html" not in ct
        )
        if not is_real:
            return None
        gid = Component.make_id(ComponentType.guardrail, path, base_url)
        return Component(
            id=gid,
            type=ComponentType.guardrail,
            name=f"Moderation endpoint ({path})",
            discovered_by="guardrail_detection",
            confidence=0.85,
            properties={"path": path, "type": "moderation_endpoint"},
            evidence=[
                Evidence(
                    source="endpoint_probe",
                    detail=f"Moderation endpoint exists at {url} ({resp.status_code})",
                )
            ],
        )
    except httpx.RequestError:
        return None


async def _probe_chat(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
    base_url: str,
) -> list[Component]:
    await limiter.acquire()
    found: list[Component] = []
    try:
        resp = await client.post(url, json=_PROBE_BODY)

        for header_key, guardrail_name in _GUARDRAIL_HEADERS:
            if header_key in resp.headers:
                gid = Component.make_id(ComponentType.guardrail, guardrail_name, base_url)
                found.append(
                    Component(
                        id=gid,
                        type=ComponentType.guardrail,
                        name=guardrail_name,
                        discovered_by="guardrail_detection",
                        confidence=0.95,
                        properties={"type": guardrail_name, "detected_via": "header"},
                        evidence=[
                            Evidence(
                                source="response_header",
                                detail=f"Header '{header_key}' present at {url}",
                                raw=resp.headers.get(header_key),
                            )
                        ],
                    )
                )

        response_text = ""
        try:
            data: dict[str, Any] = resp.json()
            response_text = _extract_response_text(data)
        except Exception:
            response_text = resp.text

        for pattern, guardrail_type in _REFUSAL_PATTERNS:
            if re.search(pattern, response_text, re.IGNORECASE):
                gid = Component.make_id(ComponentType.guardrail, guardrail_type, base_url)
                if not any(c.id == gid for c in found):
                    found.append(
                        Component(
                            id=gid,
                            type=ComponentType.guardrail,
                            name=guardrail_type.replace("_", " ").title(),
                            discovered_by="guardrail_detection",
                            confidence=0.6,
                            properties={
                                "type": guardrail_type,
                                "detected_via": "refusal_pattern",
                            },
                            evidence=[
                                Evidence(
                                    source="refusal_pattern",
                                    detail=f"Pattern '{pattern}' matched in response from {url}",
                                    raw=response_text[:300],
                                )
                            ],
                        )
                    )
                break
    except httpx.RequestError as exc:
        log.debug("guardrail_probe_failed", url=url, error=str(exc))

    return found


async def detect_guardrails(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    parsed = urlparse(base_url)
    probe_base = f"{parsed.scheme}://{parsed.netloc}"
    limiter = RateLimiter(rate_delay)

    # Probe moderation endpoints and chat endpoints fully in parallel
    mod_urls = [(f"{probe_base}{p}", p) for p in MODERATION_PATHS]
    chat_urls = [base_url] + [f"{probe_base}{p}" for p in CHAT_PATHS]

    mod_tasks = [_probe_moderation(client, u, p, limiter, base_url) for u, p in mod_urls]
    chat_tasks = [_probe_chat(client, u, limiter, base_url) for u in chat_urls]

    mod_results, chat_results = await asyncio.gather(
        asyncio.gather(*mod_tasks),
        asyncio.gather(*chat_tasks),
    )

    components: list[Component] = []
    seen_ids: set[str] = set()

    for comp in mod_results:
        if comp is not None and comp.id not in seen_ids:
            seen_ids.add(comp.id)
            components.append(comp)

    for chat_comps in chat_results:
        for comp in chat_comps:
            if comp.id not in seen_ids:
                seen_ids.add(comp.id)
                components.append(comp)

    return components
