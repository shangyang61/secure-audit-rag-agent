"""Runtime configuration for the Secure Audit RAG Agent.

The project intentionally uses OpenAI-compatible HTTP endpoints so it can work
with Zhipu GLM as the primary function-calling model and DeepSeek as the
monitoring/review model without adding heavy SDK dependencies.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from dotenv import load_dotenv

load_dotenv()


PROVIDER_DEFAULTS = {
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-v4-flash",
        "api_key_env": "DEEPSEEK_API_KEY",
    },
    "glm": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-5.2",
        "api_key_env": "GLM_API_KEY",
    },
    "local": {
        "base_url": "",
        "model": "local-rule-agent",
        "api_key_env": "",
    },
}


@dataclass(frozen=True)
class LLMSettings:
    provider: str
    api_key: str
    base_url: str
    model: str
    timeout_seconds: float
    max_tool_rounds: int
    temperature: float
    enabled: bool

    @property
    def chat_completions_url(self) -> str:
        return self.base_url.rstrip("/") + "/chat/completions"


@dataclass(frozen=True)
class SecurityToolSettings:
    enable_kali_tools: bool
    allowed_targets: str
    allow_external_targets: bool
    command_timeout_seconds: int
    enable_nikto_tool: bool
    enable_sslscan_tool: bool


@dataclass(frozen=True)
class MonitorSettings:
    enabled: bool
    provider: str
    require_after_primary_llm: bool


def _env_first(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name)
        if value:
            return value
    return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on"}


def get_llm_settings(provider_override: Optional[str] = None, *, role: str = "primary") -> LLMSettings:
    """Return LLM settings.

    Provider-specific environment variables are preferred so GLM can be the
    primary model while DeepSeek uses its own monitor configuration.
    Generic LLM_BASE_URL/LLM_MODEL are only used for the primary provider.
    """
    provider = (provider_override or os.getenv("LLM_PROVIDER", "glm")).strip().lower()
    if provider not in PROVIDER_DEFAULTS:
        provider = "local"

    defaults = PROVIDER_DEFAULTS[provider]
    prefix = provider.upper()
    api_key = _env_first("LLM_API_KEY" if role == "primary" else "", defaults.get("api_key_env", ""), default="")
    if role == "primary":
        base_url = _env_first(f"{prefix}_BASE_URL", "LLM_BASE_URL", default=defaults["base_url"])
        model = _env_first(f"{prefix}_MODEL", "LLM_MODEL", default=defaults["model"])
    else:
        base_url = _env_first(f"{prefix}_BASE_URL", default=defaults["base_url"])
        model = _env_first(f"{prefix}_MODEL", default=defaults["model"])

    enabled = provider != "local" and bool(api_key and base_url and model)
    return LLMSettings(
        provider=provider,
        api_key=api_key,
        base_url=base_url,
        model=model,
        timeout_seconds=float(os.getenv("LLM_TIMEOUT_SECONDS", "60")),
        max_tool_rounds=int(os.getenv("MAX_TOOL_ROUNDS", "4")),
        temperature=float(os.getenv("LLM_TEMPERATURE", "0.2")),
        enabled=enabled,
    )


def get_security_tool_settings() -> SecurityToolSettings:
    return SecurityToolSettings(
        enable_kali_tools=_env_bool("ENABLE_KALI_TOOLS", False),
        allowed_targets=os.getenv(
            "ALLOWED_TARGETS",
            "127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
        ),
        allow_external_targets=_env_bool("ALLOW_EXTERNAL_TARGETS", False),
        command_timeout_seconds=int(os.getenv("TOOL_COMMAND_TIMEOUT_SECONDS", "30")),
        enable_nikto_tool=_env_bool("ENABLE_NIKTO_TOOL", False),
        enable_sslscan_tool=_env_bool("ENABLE_SSLSCAN_TOOL", True),
    )


def get_monitor_settings() -> MonitorSettings:
    return MonitorSettings(
        enabled=_env_bool("ENABLE_DEEPSEEK_MONITOR", True),
        provider=os.getenv("MONITOR_PROVIDER", "deepseek").strip().lower(),
        require_after_primary_llm=_env_bool("MONITOR_AFTER_PRIMARY_LLM", True),
    )
