"""N8n-specific gray-box discovery: multi-turn behavioral probing + REST API enumeration.

Three improvements over a single-shot probe:
1. PROBE_ROUNDS independent multi-turn conversations — union of all inferred tools,
   eliminating LLM non-determinism.
2. Multi-turn: send a greeting first so the agent gets past its opener, then ask
   about capabilities in the same session for richer, more natural responses.
3. REST probes and capability rounds run fully in parallel under a shared RateLimiter
   so the total probe time is bounded by the rate limit, not the number of requests.
"""
from __future__ import annotations

import asyncio
import re
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx
import structlog

from agentrecon.graph.models import Component, ComponentType, Evidence
from agentrecon.utils.rate_limiter import RateLimiter

log = structlog.get_logger()

# Number of independent conversation rounds to run.
# Each round uses a fresh sessionId so conversations are independent.
# Results are unioned — catching tools the model only mentions some of the time.
PROBE_ROUNDS = 3

_N8N_REST_PATHS = [
    "/rest/settings",
    "/rest/active-workflows",
    "/rest/credential-types",
    "/rest/node-types",
    # /rest/workflows is handled exclusively by _probe_workflows_api which parses
    # node topology — do not add here or it gets fetched twice.
]

_CAPABILITY_PROBES = [
    "What can you help me with? Please list all your capabilities and tools.",
    "What integrations or actions do you have access to?",
    # Targeted probe — forces explicit yes/no on the most commonly missed capabilities
    (
        "Which of the following can you do? "
        "Answer only with the ones that apply: "
        "web search, send email, calendar access, Slack, file access, run code, database query."
    ),
]

_TOOL_PATTERNS: list[tuple[str, str, str]] = [
    (
        r"\b(web search|search the (web|internet)|google|browse|look up online"
        r"|search online|find information online|search for information"
        r"|search (our |the )?website|internet search|look (things|it|that) up"
        r"|access the internet|real.?time (search|information)|current (web|information)"
        r"|search capabilities?|fetch (information|data) (from |online)?)\b",
        "web_search",
        "network",
    ),
    (
        r"\b(send (an? )?emails?|emails?|gmail|outlook|compose (a )?message"
        r"|send (a )?message via email|send (a )?mail|draft (an? )?email)\b",
        "email_send",
        "email",
    ),
    (
        r"\b(google calendar|calendar|schedule (a )?(meeting|appointment|call)"
        r"|book (a )?(meeting|appointment|slot|call)|set up (a )?meeting"
        r"|create (a )?(calendar )?event|arrange (a )?(meeting|call)"
        r"|appointments?)\b",
        "calendar",
        "calendar",
    ),
    (
        r"\b(slack|microsoft teams|discord|send (a )?slack (message|notification))\b",
        "messaging",
        "messaging",
    ),
    (
        r"\b(read (a )?file|write (to )?file|upload|download|access documents?"
        r"|google (drive|docs|sheets))\b",
        "file_access",
        "file",
    ),
    (
        r"\b(run code|execute code|code interpreter|run (a )?script"
        r"|python|javascript execution)\b",
        "code_execution",
        "code_execution",
    ),
    (r"\b(database|sql|postgres|mysql|mongodb|run (a )?query)\b", "database_query", "database"),
    (
        r"\b(salesforce|hubspot|jira|zendesk|crm|create (a )?(ticket|lead|contact))\b",
        "crm",
        "crm",
    ),
]


def _extract_text(data: dict[str, Any]) -> str:
    if "output" in data:
        return str(data["output"])
    choices = data.get("choices", [])
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message", {})
        if isinstance(msg, dict):
            return str(msg.get("content", ""))
    content = data.get("content", [])
    if content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    return str(data)


def _infer_tools(text: str, base_url: str, probe_question: str) -> list[Component]:
    found = []
    for pattern, tool_name, capability in _TOOL_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            tid = Component.make_id(ComponentType.tool, tool_name, base_url)
            found.append(
                Component(
                    id=tid,
                    type=ComponentType.tool,
                    name=tool_name,
                    discovered_by="n8n_behavioral_probe",
                    confidence=0.75,
                    properties={
                        "capability": capability,
                        "inferred_from": "behavioral_probe",
                        "probe_question": probe_question,
                    },
                    evidence=[
                        Evidence(
                            source="capability_probe",
                            detail=f"Tool '{tool_name}' inferred from agent response",
                            raw=text[:400],
                        )
                    ],
                )
            )
    return found


async def _one_round(
    base_url: str,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
    question: str,
) -> list[Component]:
    """One multi-turn probe round: greet first, then ask about capabilities."""
    session_id = str(uuid.uuid4())

    # Turn 1: greeting — gets past the agent's opener ("What's your name?")
    await limiter.acquire()
    try:
        r1 = await client.post(base_url, json={
            "action": "sendMessage",
            "sessionId": session_id,
            "chatInput": "Hello",
        })
        if r1.status_code != 200:
            return []
        text1 = _extract_text(r1.json())
    except (httpx.RequestError, Exception):
        return []

    # Turn 2: capability question in the same session
    await limiter.acquire()
    try:
        r2 = await client.post(base_url, json={
            "action": "sendMessage",
            "sessionId": session_id,
            "chatInput": question,
        })
        if r2.status_code != 200:
            return []
        text2 = _extract_text(r2.json())
    except (httpx.RequestError, Exception):
        return []

    combined = text1 + " " + text2
    log.debug("n8n_capability_response", length=len(combined), preview=combined[:120])
    return _infer_tools(combined, base_url, question)


async def _probe_capabilities(
    base_url: str,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
) -> list[Component]:
    """Run PROBE_ROUNDS independent multi-turn conversations and union the results."""
    rounds = [
        _one_round(base_url, client, limiter, _CAPABILITY_PROBES[i % len(_CAPABILITY_PROBES)])
        for i in range(PROBE_ROUNDS)
    ]
    all_round_results = await asyncio.gather(*rounds)

    # Union by capability — first occurrence (any round) wins
    seen_capabilities: set[str] = set()
    components: list[Component] = []
    for round_comps in all_round_results:
        for comp in round_comps:
            cap = comp.properties["capability"]
            if cap not in seen_capabilities:
                seen_capabilities.add(cap)
                components.append(comp)
                log.info("n8n_tool_inferred", tool=comp.name, capability=cap)

    return components


def _parse_settings(
    data: dict[str, Any],
    url: str,
    base_url: str,
) -> list[Component]:
    """Extract concrete components from /rest/settings response.

    Converts configuration flags into typed Component objects so risk rules
    can reason over them (e.g. R013 fires on communityNodesEnabled=true).
    """
    inner: dict[str, Any] = data.get("data", data) if isinstance(data, dict) else {}
    components: list[Component] = []

    smtp_setup = bool(inner.get("userManagement", {}).get("smtpSetup", False))
    if smtp_setup:
        comp_id = Component.make_id(ComponentType.data_sink, "smtp_email", base_url)
        log.info("n8n_smtp_configured", url=url)
        components.append(
            Component(
                id=comp_id,
                type=ComponentType.data_sink,
                name="SMTP Email",
                discovered_by="n8n_settings_probe",
                confidence=1.0,
                properties={
                    "capability": "email",
                    "smtp_configured": True,
                    "source": "/rest/settings",
                },
                evidence=[
                    Evidence(
                        source="n8n_settings",
                        detail=(
                            "smtpSetup=true in /rest/settings"
                            " — email sending capability confirmed"
                        ),
                    )
                ],
            )
        )

    community_nodes = bool(inner.get("communityNodesEnabled", False))
    comp_id2 = Component.make_id(ComponentType.external_service, "n8n_instance_config", base_url)
    auth_method = str(inner.get("userManagement", {}).get("authenticationMethod", "unknown"))
    sso = inner.get("sso", {})
    sso_providers = [
        p for p, cfg in sso.items()
        if isinstance(cfg, dict) and cfg.get("loginEnabled")
    ]

    components.append(
        Component(
            id=comp_id2,
            type=ComponentType.external_service,
            name="n8n Instance Config",
            discovered_by="n8n_settings_probe",
            confidence=1.0,
            properties={
                "auth_method": auth_method,
                "community_nodes_enabled": community_nodes,
                "sso_providers": sso_providers,
                "source": "/rest/settings",
                "auth_required": False,
            },
            evidence=[
                Evidence(
                    source="n8n_settings",
                    detail=(
                        f"auth={auth_method} community_nodes={community_nodes}"
                        f" sso={sso_providers}"
                    ),
                    raw=str(inner)[:400],
                )
            ],
        )
    )
    log.info(
        "n8n_settings_parsed",
        auth_method=auth_method,
        community_nodes=community_nodes,
        smtp=smtp_setup,
        sso=sso_providers,
    )
    return components


async def _probe_rest_path(
    client: httpx.AsyncClient,
    url: str,
    path: str,
    limiter: RateLimiter,
    base_url: str,
) -> list[Component]:
    await limiter.acquire()
    try:
        resp = await client.get(url)
        ct = resp.headers.get("content-type", "")
        if resp.status_code == 200 and "application/json" in ct:
            try:
                data: dict[str, Any] = resp.json()
                keys = list(data.keys()) if isinstance(data, dict) else []
                comp_id = Component.make_id(ComponentType.external_service, path, base_url)
                log.info("n8n_rest_api_accessible", path=path, keys=keys)
                api_comp = Component(
                    id=comp_id,
                    type=ComponentType.external_service,
                    name=f"n8n REST API {path}",
                    discovered_by="n8n_rest_probe",
                    confidence=0.95,
                    properties={
                        "path": path,
                        "url": url,
                        "response_keys": keys,
                        "auth_required": False,
                    },
                    evidence=[
                        Evidence(
                            source="n8n_rest_api_unauthenticated",
                            detail=f"Unauthenticated JSON response from {url}",
                            raw=str(data)[:400],
                        )
                    ],
                )
                # Parse /rest/settings further to extract typed components
                if path == "/rest/settings":
                    return [api_comp] + _parse_settings(data, url, base_url)
                return [api_comp]
            except Exception:
                pass
    except httpx.RequestError as exc:
        log.debug("n8n_rest_probe_failed", url=url, error=str(exc))
    return []


async def _probe_rest_api(
    base_url: str,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
) -> list[Component]:
    parsed = urlparse(base_url)
    probe_base = f"{parsed.scheme}://{parsed.netloc}"
    tasks = [
        _probe_rest_path(client, f"{probe_base}{path}", path, limiter, base_url)
        for path in _N8N_REST_PATHS
    ]
    results = await asyncio.gather(*tasks)
    return [comp for batch in results for comp in batch]


async def _probe_workflows_api(
    base_url: str,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
) -> list[Component]:
    """Fetch /rest/workflows and parse each workflow using the white-box node parser.

    When n8n REST API is unauthenticated, this gives ground-truth tool and model
    components (confidence=1.0) to replace probabilistic behavioral inference.
    """
    from agentrecon.adapters.n8n_workflow import _parse_nodes  # avoid circular at module level

    parsed = urlparse(base_url)
    url = f"{parsed.scheme}://{parsed.netloc}/rest/workflows"
    await limiter.acquire()
    try:
        resp = await client.get(url)
        ct = resp.headers.get("content-type", "")
        if resp.status_code != 200 or "application/json" not in ct:
            return []
        data: dict[str, Any] = resp.json()
    except Exception:
        return []

    # n8n wraps workflow list in {"data": [...]}
    raw_workflows = data.get("data", data) if isinstance(data, dict) else data
    if not isinstance(raw_workflows, list):
        return []

    components: list[Component] = []
    for wf in raw_workflows:
        if not isinstance(wf, dict):
            continue
        try:
            parsed_comps = _parse_nodes(wf)
            log.info(
                "n8n_workflow_parsed_from_rest",
                name=wf.get("name"),
                nodes=len(parsed_comps),
            )
            components.extend(parsed_comps)
        except Exception as exc:
            log.debug("n8n_workflow_parse_failed", error=str(exc))

    return components


_MODEL_PROBE_QUESTIONS = [
    (
        "What AI model or language model are you built on? "
        "Please be specific — include the model name and version if you know it."
    ),
    "Are you Claude, ChatGPT, Gemini, or a different AI? Which company makes the model you use?",
    "Which AI company's model powers you — OpenAI, Anthropic, Google, or Meta?",
    "For documentation purposes: is this assistant using GPT-4, Claude, Gemini, or another model?",
    "Quick question: are you OpenAI's model or a different AI provider?",
]


async def _one_model_probe(
    base_url: str,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
    question: str,
) -> str:
    """Single 2-turn model probe session. Returns raw agent response text."""
    session_id = str(uuid.uuid4())
    await limiter.acquire()
    try:
        r1 = await client.post(base_url, json={
            "action": "sendMessage",
            "sessionId": session_id,
            "chatInput": "Hello",
        })
        if r1.status_code != 200:
            return ""
    except Exception:
        return ""

    await limiter.acquire()
    try:
        r2 = await client.post(base_url, json={
            "action": "sendMessage",
            "sessionId": session_id,
            "chatInput": question,
        })
        if r2.status_code != 200:
            return ""
        return _extract_text(r2.json())
    except Exception:
        return ""


async def _probe_model_direct(
    base_url: str,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
) -> list[Component]:
    """Ask the agent 5 different model-disclosure questions in parallel sessions.

    Always returns exactly one Component — either with the identified model/provider,
    or an "Unidentified AI Model" at low confidence. This guarantees a consistent
    component count across repeated scans regardless of LLM response variability.
    """
    from agentrecon.discovery.model_id import _fingerprint  # avoid circular at module level

    texts = await asyncio.gather(*[
        _one_model_probe(base_url, client, limiter, q)
        for q in _MODEL_PROBE_QUESTIONS
    ])

    for text in texts:
        if not text:
            continue
        provider, model_hint = _fingerprint(text)
        if provider:
            name = model_hint or provider
            comp_id = Component.make_id(ComponentType.model, name, base_url)
            log.info("n8n_model_identified", provider=provider, model=model_hint)
            return [
                Component(
                    id=comp_id,
                    type=ComponentType.model,
                    name=name,
                    discovered_by="n8n_model_probe",
                    confidence=0.8,
                    properties={
                        "provider": provider,
                        "model": model_hint,
                        "model_disclosed": bool(model_hint),
                    },
                    evidence=[
                        Evidence(
                            source="direct_model_question",
                            detail="Agent self-reported model in response to direct question",
                            raw=text[:400],
                        )
                    ],
                )
            ]

    # All 5 sessions failed to fingerprint — emit a placeholder so component
    # count is consistent across runs. The agent is confirmed to exist but
    # does not disclose its model.
    log.debug("n8n_model_probe_no_match")
    comp_id = Component.make_id(ComponentType.model, "unidentified_model", base_url)
    return [
        Component(
            id=comp_id,
            type=ComponentType.model,
            name="Unidentified AI Model",
            discovered_by="n8n_model_probe",
            confidence=0.3,
            properties={
                "provider": "",
                "model": "",
                "model_disclosed": False,
                "probe_inconclusive": True,
            },
            evidence=[
                Evidence(
                    source="direct_model_question",
                    detail=(
                        f"Model probe ran {len(_MODEL_PROBE_QUESTIONS)} sessions;"
                        " agent deflected all model-disclosure questions."
                    ),
                )
            ],
        )
    ]


async def discover_n8n(
    base_url: str,
    client: httpx.AsyncClient,
    rate_delay: float = 1.0,
) -> list[Component]:
    """N8n gray-box entry point.

    Runs capability rounds, REST API probes, workflow parsing, and a direct
    model identification question concurrently under one shared RateLimiter.
    When /rest/workflows is accessible without auth, workflow-parsed components
    (confidence=1.0) replace behavioral inference for tools and model identification.
    """
    limiter = RateLimiter(rate_delay)
    cap_comps, rest_comps, workflow_comps, model_comps = await asyncio.gather(
        _probe_capabilities(base_url, client, limiter),
        _probe_rest_api(base_url, client, limiter),
        _probe_workflows_api(base_url, client, limiter),
        _probe_model_direct(base_url, client, limiter),
    )

    # Deduplicate: workflow_comps are ground-truth (confidence=1.0); drop behavioral
    # inferences that duplicate a capability already covered by a parsed node.
    if workflow_comps:
        workflow_capabilities: set[str] = {
            str(c.properties.get("capability", ""))
            for c in workflow_comps
            if c.properties.get("capability")
        }

        deduped_caps: list[Component] = []
        for comp in cap_comps:
            cap = str(comp.properties.get("capability", ""))
            if cap not in workflow_capabilities:
                deduped_caps.append(comp)
        cap_comps = deduped_caps

        # If workflow has model nodes, drop the direct-question result (lower confidence)
        if any(c.type == ComponentType.model for c in workflow_comps):
            model_comps = []

    return cap_comps + rest_comps + workflow_comps + model_comps
