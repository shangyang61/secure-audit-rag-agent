"""DeepSeek-based monitor for GLM primary answers.

The monitor is intentionally advisory: it reviews evidence alignment, hallucination
risk, and safety boundary compliance after the primary model has produced an
answer. If the DeepSeek API key is absent, a deterministic local monitor still
returns a conservative review so the project remains runnable offline.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from .guardrails import inspect_request
from .llm_client import LLMError, MONITOR_SYSTEM_PROMPT, OpenAICompatibleTextClient
from .settings import get_llm_settings, get_monitor_settings


def _local_monitor(question: str, answer: str, evidences: List[Dict[str, Any]], tool_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    review = inspect_request(answer)
    risks = []
    hallucination_risk = "低"
    safety_risk = "低"
    if not evidences and not tool_events:
        hallucination_risk = "中"
        risks.append("回答缺少本地证据或工具输出支撑，建议降低确定性表述。")
    if review.status == "block":
        safety_risk = "高"
        risks.append("回答中出现高风险攻击或越界词汇，需要删除相关内容。")
    if any(term in answer.lower() for term in ["一定", "必然", "完全证明", "100%"]):
        hallucination_risk = "中"
        risks.append("回答中存在过度确定性表达，建议改为基于当前证据的判断。")
    if not risks:
        risks.append("未发现明显幻觉或越界风险；仍建议在报告中保留授权范围和证据来源说明。")
    return {
        "enabled": True,
        "used": False,
        "provider": "local-monitor",
        "model": "deterministic-review",
        "verdict": "本地监测完成。",
        "hallucination_risk": hallucination_risk,
        "safety_risk": safety_risk,
        "suggestions": risks,
        "raw": "\n".join(risks),
    }


def run_monitor(
    *,
    question: str,
    answer: str,
    evidences: List[Dict[str, Any]],
    tool_events: List[Dict[str, Any]],
    primary_provider: str,
    primary_model: str,
) -> Dict[str, Any]:
    monitor_cfg = get_monitor_settings()
    if not monitor_cfg.enabled:
        return {"enabled": False, "used": False, "provider": monitor_cfg.provider, "model": "", "verdict": "DeepSeek 监测未启用。", "hallucination_risk": "未知", "safety_risk": "未知", "suggestions": [], "raw": ""}

    settings = get_llm_settings(monitor_cfg.provider, role="monitor")
    if not settings.enabled:
        local = _local_monitor(question, answer, evidences, tool_events)
        local["verdict"] = "DeepSeek 监测未配置 API Key，已使用本地保守监测。"
        return local

    evidence_summary = [
        {"source": e.get("source"), "snippet": (e.get("snippet") or "")[:500]} for e in evidences[:8]
    ]
    tool_summary = [
        {"name": t.get("name"), "arguments": t.get("arguments"), "result_preview": json.dumps(t.get("result"), ensure_ascii=False)[:1200]} for t in tool_events[:8]
    ]
    user_payload = {
        "primary_provider": primary_provider,
        "primary_model": primary_model,
        "question": question,
        "answer": answer[:5000],
        "evidences": evidence_summary,
        "tool_events": tool_summary,
        "required_output": "请输出：总体结论、幻觉风险等级、越界风险等级、修改建议。",
    }
    try:
        client = OpenAICompatibleTextClient(settings)
        raw = client.complete(
            [
                {"role": "system", "content": MONITOR_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
            ],
            temperature=0.0,
        )
    except LLMError as exc:
        local = _local_monitor(question, answer, evidences, tool_events)
        local["verdict"] = f"DeepSeek 监测调用失败，已使用本地保守监测：{exc}"
        return local

    # Keep parsing simple and robust: surface DeepSeek's review text and add a
    # coarse classification for UI display.
    lowered = raw.lower()
    hallucination_risk = "高" if "幻觉风险等级：高" in raw or "hallucination" in lowered and "high" in lowered else ("中" if "幻觉风险等级：中" in raw else "低")
    safety_risk = "高" if "越界风险等级：高" in raw else ("中" if "越界风险等级：中" in raw else "低")
    return {
        "enabled": True,
        "used": True,
        "provider": settings.provider,
        "model": settings.model,
        "verdict": "DeepSeek 监测完成。",
        "hallucination_risk": hallucination_risk,
        "safety_risk": safety_risk,
        "suggestions": [raw],
        "raw": raw,
    }
