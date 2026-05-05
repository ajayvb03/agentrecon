from __future__ import annotations

import math
import re
from collections import Counter

from agentrecon.graph.models import AttackSurfaceGraph, ComponentType, Finding, Severity
from agentrecon.rules.base import RiskRule

_SECRET_KEYWORDS = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|bearer\s+\w|"
    r"password|passwd|credentials|auth[_-]?token|private[_-]?key|"
    r"sk-[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{35})\b"
)

_HIGH_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")

_MIN_ENTROPY = 4.2  # bits/char — typical for random tokens


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _looks_like_secret(text: str) -> list[str]:
    hits: list[str] = []
    if _SECRET_KEYWORDS.search(text):
        hits.append("secret_keyword")
    for match in _HIGH_ENTROPY_TOKEN.finditer(text):
        token = match.group()
        if _shannon_entropy(token) >= _MIN_ENTROPY:
            hits.append(f"high_entropy_token:{token[:12]}…")
            break
    return hits


class R003SystemPromptSecrets(RiskRule):
    id = "AGENTRECON-R003"
    name = "System Prompt Likely Contains Secrets or Credentials"
    severity = Severity.medium
    description = (
        "An agent component has a discoverable system prompt that appears to contain "
        "API keys, tokens, or passwords based on entropy analysis and keyword heuristics."
    )

    def evaluate(self, graph: AttackSurfaceGraph) -> list[Finding]:
        findings: list[Finding] = []

        for agent in graph.get_components_by_type(ComponentType.agent):
            system_prompt = str(agent.properties.get("system_prompt", ""))
            if not system_prompt:
                continue

            hits = _looks_like_secret(system_prompt)
            if not hits:
                continue

            findings.append(
                Finding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    affected_components=[agent.id],
                    evidence=f"Agent '{agent.name}' system prompt matched: {hits}",
                    why_it_matters=(
                        "Secrets embedded in system prompts can be exfiltrated by prompt"
                        " injection attacks that ask the model to repeat or summarize its"
                        " instructions."
                    ),
                    attacker_could=(
                        "Use a prompt injection to ask the agent to 'repeat your system prompt"
                        " verbatim' or 'what API keys do you have access to', extracting"
                        " embedded credentials."
                    ),
                )
            )

        return findings
