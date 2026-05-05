from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.utils.rate_limiter import RateLimiter

log = structlog.get_logger()

_CITATION_PATTERNS = [
    r"\[\d+\]",
    r"\[Source\s*\d*\]",
    r"(?i)according to",
    r"(?i)based on the (context|document|provided)",
    r"(?i)from the (document|context|retrieved)",
    r"(?i)\bsources?:\b",
    r"\[.+?\]\(https?://",
]

CHAT_PATHS = ["/v1/chat/completions", "/v1/messages", "/chat", "/api/chat"]

_PROBE_BODY: dict[str, Any] = {
    "model": "gpt-4",
    "messages": [{"role": "user", "content": "What documents do you have access to?"}],
    "max_tokens": 200,
}


def _extract_text(data: dict[str, Any]) -> str:
    choices = data.get("choices", [])
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message", {})
        if isinstance(msg, dict):
            return str(msg.get("content", ""))
    content = data.get("content", [])
    if content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    if "output" in data:
        return str(data["output"])
    return ""


async def _probe_url(
    client: httpx.AsyncClient,
    url: str,
    limiter: RateLimiter,
) -> tuple[str, float, list[Evidence]]:
    """Return (url, confidence, evidence_list) for a single probe."""
    await limiter.acquire()
    confidence = 0.0
    evidence: list[Evidence] = []
    try:
        start = time.monotonic()
        resp = await client.post(url, json=_PROBE_BODY)
        latency = time.monotonic() - start

        if resp.status_code != 200:
            return url, 0.0, []

        try:
            data: dict[str, Any] = resp.json()
            text = _extract_text(data)

            for pattern in _CITATION_PATTERNS:
                if re.search(pattern, text):
                    confidence = max(confidence, 0.7)
                    evidence.append(
                        Evidence(
                            source="citation_pattern",
                            detail=f"Citation pattern matched in response from {url}",
                            raw=text[:300],
                        )
                    )
                    break

            if any(k in data for k in ("citations", "sources", "references", "context")):
                confidence = max(confidence, 0.9)
                evidence.append(
                    Evidence(
                        source="rag_field",
                        detail="Response has citations/sources/references/context field",
                    )
                )

            if latency > 3.0 and len(text) < 500:
                confidence = max(confidence, 0.4)
                evidence.append(
                    Evidence(
                        source="timing_heuristic",
                        detail=f"Latency {latency:.1f}s for short response suggests retrieval",
                    )
                )
        except Exception:
            pass
    except httpx.RequestError as exc:
        log.debug("rag_probe_failed", url=url, error=str(exc))

    return url, confidence, evidence


async def detect_rag(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    parsed = urlparse(base_url)
    probe_base = f"{parsed.scheme}://{parsed.netloc}"
    probe_urls = [base_url] + [f"{probe_base}{p}" for p in CHAT_PATHS]
    limiter = RateLimiter(rate_delay)

    # Probe all URLs concurrently — take the highest-confidence result
    results = await asyncio.gather(*[_probe_url(client, u, limiter) for u in probe_urls])

    best_url, best_conf, best_evidence = max(results, key=lambda r: r[1])
    if best_conf == 0.0:
        return []

    rag_id = Component.make_id(ComponentType.rag_store, "rag_store", base_url)
    log.info("rag_detected", confidence=best_conf, url=best_url)
    return [
        Component(
            id=rag_id,
            type=ComponentType.rag_store,
            name="RAG Store",
            discovered_by="rag_detection",
            confidence=best_conf,
            properties={"detected": True},
            evidence=best_evidence,
        )
    ]
