from __future__ import annotations

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule

_EXPENSIVE_KEYWORDS = frozenset(
    {
        "image",
        "dalle",
        "dall-e",
        "image_gen",
        "generate_image",
        "speech",
        "tts",
        "text_to_speech",
        "audio",
        "video",
        "transcribe",
        "whisper",
        "embedding",
        "run_code",
        "code_interpreter",
        "code_execution",
        "browser",
        "screenshot",
    }
)

_RATE_LIMIT_PROPS = {"rate_limit", "max_calls", "quota", "calls_per_minute", "calls_per_hour"}


class R007NoRateLimit(RiskRule):
    id = "AGENTRECON-R007"
    name = "Expensive Tool Has No Rate Limit"
    severity = Severity.medium
    description = (
        "A tool that consumes significant resources (image generation, audio synthesis, "
        "code execution) has no rate limiting configured."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for tool in graph.get_components_by_type(ComponentType.tool):
            combined = f"{tool.name} {tool.properties.get('description', '')}".lower()
            matched = [kw for kw in _EXPENSIVE_KEYWORDS if kw in combined]
            if not matched:
                continue

            has_rate_limit = any(tool.properties.get(p) for p in _RATE_LIMIT_PROPS)
            if has_rate_limit:
                continue

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[tool.id],
                    evidence=(
                        f"Tool '{tool.name}' matches expensive keywords {matched}"
                        f" with no rate limit properties ({_RATE_LIMIT_PROPS})."
                    ),
                    why_it_matters=(
                        "Without rate limiting, a prompt injection or runaway agent loop can"
                        " trigger many calls to expensive operations, leading to significant"
                        " cost amplification or service degradation."
                    ),
                    attacker_could=(
                        "Craft a prompt that causes the agent to call the image generation"
                        " tool in a loop ('generate 100 variations…'), exhausting account"
                        " credits or triggering provider-side throttling."
                    ),
                )
            )

        return findings
