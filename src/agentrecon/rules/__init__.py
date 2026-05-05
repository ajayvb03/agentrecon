from agentrecon.rules.base import RiskRule
from agentrecon.rules.r001_overprivileged_tool import R001OverprivilegedTool
from agentrecon.rules.r002_tool_description_injection import R002ToolDescriptionInjection
from agentrecon.rules.r003_system_prompt_secrets import R003SystemPromptSecrets
from agentrecon.rules.r004_unsanitized_output import R004UnsanitizedOutput
from agentrecon.rules.r005_shared_memory import R005SharedMemory
from agentrecon.rules.r006_mcp_no_auth import R006MCPNoAuth
from agentrecon.rules.r007_no_rate_limit import R007NoRateLimit
from agentrecon.rules.r008_ssrf_vector import R008SSRFVector
from agentrecon.rules.r009_untrusted_rag_source import R009UntrustedRAGSource
from agentrecon.rules.r010_auth_context_confusion import R010AuthContextConfusion
from agentrecon.rules.r011_no_auth_endpoint import R011NoAuthEndpoint
from agentrecon.rules.r012_admin_api_no_auth import R012AdminApiNoAuth
from agentrecon.rules.r013_community_nodes_enabled import R013CommunityNodesEnabled
from agentrecon.rules.r014_adjacent_subdomain import R014AdjacentSubdomain

ALL_RULES: list[RiskRule] = [
    R001OverprivilegedTool(),
    R002ToolDescriptionInjection(),
    R003SystemPromptSecrets(),
    R004UnsanitizedOutput(),
    R005SharedMemory(),
    R006MCPNoAuth(),
    R007NoRateLimit(),
    R008SSRFVector(),
    R009UntrustedRAGSource(),
    R010AuthContextConfusion(),
    R011NoAuthEndpoint(),
    R012AdminApiNoAuth(),
    R013CommunityNodesEnabled(),
    R014AdjacentSubdomain(),
]

__all__ = [
    "RiskRule",
    "ALL_RULES",
    "R001OverprivilegedTool",
    "R002ToolDescriptionInjection",
    "R003SystemPromptSecrets",
    "R004UnsanitizedOutput",
    "R005SharedMemory",
    "R006MCPNoAuth",
    "R007NoRateLimit",
    "R008SSRFVector",
    "R009UntrustedRAGSource",
    "R010AuthContextConfusion",
    "R011NoAuthEndpoint",
    "R012AdminApiNoAuth",
    "R013CommunityNodesEnabled",
    "R014AdjacentSubdomain",
]
