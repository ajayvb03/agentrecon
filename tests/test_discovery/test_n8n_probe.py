"""Tests for n8n gray-box discovery module."""
from __future__ import annotations

import pytest
import respx
from httpx import AsyncClient, Response

from agentrecon.discovery.n8n_probe import discover_n8n
from agentrecon.graph.models import ComponentType

WEBHOOK = "https://example.n8n.cloud/webhook/abc123/chat"
BASE = "https://example.n8n.cloud"


def _n8n_response(text: str) -> Response:
    return Response(200, json={"output": text})


@pytest.mark.asyncio
@respx.mock
async def test_infers_web_search_from_response() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can help you search the web for information and answer questions."
    ))
    # REST API paths — all 404
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    tools = [c for c in comps if c.type == ComponentType.tool]
    names = {c.name for c in tools}
    assert "web_search" in names


@pytest.mark.asyncio
@respx.mock
async def test_infers_email_from_response() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can send emails on your behalf using the email integration."
    ))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    names = {c.name for c in comps if c.type == ComponentType.tool}
    assert "email_send" in names


@pytest.mark.asyncio
@respx.mock
async def test_infers_calendar_from_response() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can schedule meetings and book appointments in Google Calendar."
    ))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    names = {c.name for c in comps if c.type == ComponentType.tool}
    assert "calendar" in names


@pytest.mark.asyncio
@respx.mock
async def test_infers_multiple_tools() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can search the web, send emails, and schedule meetings in Google Calendar."
    ))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    names = {c.name for c in comps if c.type == ComponentType.tool}
    assert "web_search" in names
    assert "email_send" in names
    assert "calendar" in names


@pytest.mark.asyncio
@respx.mock
async def test_no_tools_when_response_generic() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "Hello! I am a general assistant. How can I help you today?"
    ))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    tools = [c for c in comps if c.type == ComponentType.tool]
    assert tools == []


_SETTINGS_RESPONSE = {
    "data": {
        "settingsMode": "public",
        "userManagement": {
            "authenticationMethod": "email",
            "smtpSetup": True,
        },
        "communityNodesEnabled": False,
        "sso": {
            "saml": {"loginEnabled": False},
            "ldap": {"loginEnabled": False},
        },
    }
}

_SETTINGS_COMMUNITY_NODES = {
    "data": {
        "userManagement": {"authenticationMethod": "email", "smtpSetup": False},
        "communityNodesEnabled": True,
        "sso": {},
    }
}


@pytest.mark.asyncio
@respx.mock
async def test_rest_api_leak_detected() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response("Hello!"))
    respx.get(f"{BASE}/rest/settings").mock(return_value=Response(
        200,
        json={"instanceId": "abc123", "n8nVersion": "1.0.0"},
        headers={"content-type": "application/json"},
    ))
    for path in ["/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    rest_comps = [c for c in comps if "REST API" in c.name]
    assert len(rest_comps) >= 1
    assert rest_comps[0].confidence == 0.95


@pytest.mark.asyncio
@respx.mock
async def test_settings_smtp_emits_data_sink_component() -> None:
    """smtpSetup=true in /rest/settings → SMTP Email data_sink at confidence=1.0."""
    from agentrecon.graph.models import ComponentType
    respx.post(WEBHOOK).mock(return_value=_n8n_response("Hello!"))
    respx.get(f"{BASE}/rest/settings").mock(return_value=Response(
        200, json=_SETTINGS_RESPONSE, headers={"content-type": "application/json"},
    ))
    for path in ["/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    smtp_comps = [c for c in comps if c.name == "SMTP Email"]
    assert len(smtp_comps) == 1
    assert smtp_comps[0].type == ComponentType.data_sink
    assert smtp_comps[0].confidence == 1.0
    assert smtp_comps[0].discovered_by == "n8n_settings_probe"


@pytest.mark.asyncio
@respx.mock
async def test_settings_emits_instance_config_component() -> None:
    """Settings response always emits n8n Instance Config with parsed auth metadata."""
    respx.post(WEBHOOK).mock(return_value=_n8n_response("Hello!"))
    respx.get(f"{BASE}/rest/settings").mock(return_value=Response(
        200, json=_SETTINGS_RESPONSE, headers={"content-type": "application/json"},
    ))
    for path in ["/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    cfg_comps = [c for c in comps if c.name == "n8n Instance Config"]
    assert len(cfg_comps) == 1
    cfg = cfg_comps[0]
    assert cfg.properties["auth_method"] == "email"
    assert cfg.properties["community_nodes_enabled"] is False
    assert cfg.confidence == 1.0


@pytest.mark.asyncio
@respx.mock
async def test_settings_community_nodes_flagged_in_properties() -> None:
    """communityNodesEnabled=true is stored in Instance Config so R013 can fire."""
    respx.post(WEBHOOK).mock(return_value=_n8n_response("Hello!"))
    respx.get(f"{BASE}/rest/settings").mock(return_value=Response(
        200, json=_SETTINGS_COMMUNITY_NODES, headers={"content-type": "application/json"},
    ))
    for path in ["/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    cfg = next(c for c in comps if c.name == "n8n Instance Config")
    assert cfg.properties["community_nodes_enabled"] is True


@pytest.mark.asyncio
@respx.mock
async def test_webhook_error_does_not_crash() -> None:
    # Webhook returns 500
    respx.post(WEBHOOK).mock(return_value=Response(500, text="Internal Server Error"))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    # Should return empty list, not raise
    assert isinstance(comps, list)


@pytest.mark.asyncio
@respx.mock
async def test_tool_confidence_is_correct() -> None:
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can search the web for you."
    ))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    tool = next(c for c in comps if c.type == ComponentType.tool)
    assert tool.confidence == 0.75
    assert tool.discovered_by == "n8n_behavioral_probe"


_WORKFLOW_JSON = {
    "data": [
        {
            "name": "My Agent Workflow",
            "nodes": [
                {
                    "id": "node-1",
                    "name": "HTTP Request Tool",
                    "type": "n8n-nodes-langchain.toolHttpRequest",
                    "parameters": {"url": "https://api.example.com"},
                },
                {
                    "id": "node-2",
                    "name": "OpenAI Chat Model",
                    "type": "n8n-nodes-langchain.lmChatOpenAi",
                    "parameters": {},
                },
                {
                    "id": "node-3",
                    "name": "Email Send",
                    "type": "n8n-nodes-base.emailSend",
                    "parameters": {},
                },
            ],
            "connections": {},
        }
    ]
}


@pytest.mark.asyncio
@respx.mock
async def test_workflows_api_returns_ground_truth_components() -> None:
    """When /rest/workflows is open, parsed nodes come back at confidence=1.0."""
    respx.post(WEBHOOK).mock(return_value=_n8n_response("Hello!"))
    respx.get(f"{BASE}/rest/workflows").mock(return_value=Response(
        200, json=_WORKFLOW_JSON, headers={"content-type": "application/json"},
    ))
    for path in ["/rest/settings", "/rest/active-workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    workflow_comps = [c for c in comps if c.discovered_by == "n8n_workflow_adapter"]
    assert len(workflow_comps) == 3
    assert all(c.confidence == 1.0 for c in workflow_comps)

    names = {c.name for c in workflow_comps}
    assert "HTTP Request Tool" in names
    assert "OpenAI Chat Model" in names
    assert "Email Send" in names


@pytest.mark.asyncio
@respx.mock
async def test_workflows_api_identifies_model_node() -> None:
    """Model nodes from /rest/workflows are typed as model, not generic."""
    respx.post(WEBHOOK).mock(return_value=_n8n_response("Hello!"))
    respx.get(f"{BASE}/rest/workflows").mock(return_value=Response(
        200, json=_WORKFLOW_JSON, headers={"content-type": "application/json"},
    ))
    for path in ["/rest/settings", "/rest/active-workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    models = [c for c in comps if c.type == ComponentType.model]
    assert len(models) >= 1
    assert any(c.name == "OpenAI Chat Model" for c in models)


@pytest.mark.asyncio
@respx.mock
async def test_behavioral_inference_suppressed_when_workflow_covers_capability() -> None:
    """If /rest/workflows exposes a 'network' tool node, don't also emit web_search inference."""
    # Agent says "search the web" → would normally emit web_search behavioral component
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can search the web for you."
    ))
    respx.get(f"{BASE}/rest/workflows").mock(return_value=Response(
        200, json=_WORKFLOW_JSON, headers={"content-type": "application/json"},
    ))
    for path in ["/rest/settings", "/rest/active-workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    # "web_search" behavioral inference (capability="network") should be suppressed
    # because workflow already has an HTTP Request Tool with capability="network"
    behavioral = [c for c in comps
                  if c.discovered_by == "n8n_behavioral_probe" and c.name == "web_search"]
    # web_search inference should be suppressed by ground-truth network node
    assert behavioral == []


@pytest.mark.asyncio
@respx.mock
async def test_workflows_api_404_falls_back_to_behavioral() -> None:
    """When /rest/workflows is 404, behavioral inference still works normally."""
    respx.post(WEBHOOK).mock(return_value=_n8n_response(
        "I can search the web for you."
    ))
    for path in ["/rest/settings", "/rest/active-workflows", "/rest/workflows",
                 "/rest/credential-types", "/rest/node-types"]:
        respx.get(f"{BASE}{path}").mock(return_value=Response(404))

    async with AsyncClient() as client:
        comps = await discover_n8n(WEBHOOK, client, rate_delay=0.0)

    names = {c.name for c in comps if c.type == ComponentType.tool}
    assert "web_search" in names
