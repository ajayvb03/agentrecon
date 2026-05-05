from __future__ import annotations

import os
import re
import warnings
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

# Suppress pydantic's warning about the `json` field shadowing BaseModel.json().
# BaseModel.json() is deprecated in pydantic v2 and removed in v3; the field is intentional.
warnings.filterwarnings(
    "ignore",
    message=r'Field name "json" in "OutputConfig" shadows',
    category=UserWarning,
)


class AuthConfig(BaseModel):
    type: Literal["bearer", "api_key", "basic", "none"] = "none"
    token: str | None = None
    header: str | None = None
    username: str | None = None
    password: str | None = None

    @field_validator("token", "password", mode="before")
    @classmethod
    def interpolate_env(cls, v: object) -> object:
        if not isinstance(v, str):
            return v
        return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), m.group(0)), v)


class RateLimitConfig(BaseModel):
    requests_per_second: float = Field(default=1.0, gt=0)


class TargetConfig(BaseModel):
    # "auto" uses everything available: HTTP if endpoint given, source parsing if source_path given.
    # Legacy values black_box/gray_box/white_box still work.
    mode: Literal["auto", "black_box", "gray_box", "white_box"] = "auto"
    endpoint: str | None = None
    source_path: Path | None = None
    framework_hint: str | None = None
    auth: AuthConfig = Field(default_factory=AuthConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)


class ContextConfig(BaseModel):
    expected_tools: list[str] = Field(default_factory=list)
    known_endpoints: list[str] = Field(default_factory=list)


class DiscoveryConfig(BaseModel):
    enabled: list[str] = Field(
        default_factory=lambda: [
            "endpoints", "tools", "model_id", "rag", "guardrails", "subdomains"
        ]
    )
    endpoint_wordlist: Path | None = None


class RulesConfig(BaseModel):
    enabled: list[str] = Field(default_factory=lambda: ["all"])
    exclude: list[str] = Field(default_factory=list)
    severity_threshold: str = "info"


class OutputConfig(BaseModel):
    json: Path | None = None  # type: ignore[assignment]
    markdown: Path | None = None
    mermaid: Path | None = None


class ScanConfig(BaseModel):
    target: TargetConfig
    context: ContextConfig = Field(default_factory=ContextConfig)
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    rules: RulesConfig = Field(default_factory=RulesConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)

    @classmethod
    def from_yaml(cls, path: Path) -> ScanConfig:
        with open(path) as f:
            data = yaml.safe_load(f)
        return cls.model_validate(data)
