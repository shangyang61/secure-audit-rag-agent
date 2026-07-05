"""Runtime configuration for the Secure Audit RAG Agent.

The project intentionally uses OpenAI-compatible HTTP endpoints so it can work
with DeepSeek and Zhipu GLM without adding a heavy SDK dependency.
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


def _env_first(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name)
        if value:
            return value
    return default


def get_llm_settings(provider_override: Optional[str] = None) -> LLMSettings:
    provider = (provider_override or os.getenv("LLM_PROVIDER", "local")).strip().lower()
    if provider not in PROVIDER_DEFAULTS:
        provider = "local"

    defaults = PROVIDER_DEFAULTS[provider]
    api_key = _env_first("LLM_API_KEY", defaults.get("api_key_env", ""), default="")
    base_url = _env_first("LLM_BASE_URL", default=defaults["base_url"])
    model = _env_first("LLM_MODEL", default=defaults["model"])

    enabled = provider != "local" and bool(api_key and base_url and model)
    return LLMSettings(
        provider=provider,
        api_key=api_key,
        base_url=base_url,
        model=model,
        timeout_seconds=float(os.getenv("LLM_TIMEOUT_SECONDS", "60")),
        max_tool_rounds=int(os.getenv("MAX_TOOL_ROUNDS", "3")),
        temperature=float(os.getenv("LLM_TEMPERATURE", "0.2")),
        enabled=enabled,
    )
