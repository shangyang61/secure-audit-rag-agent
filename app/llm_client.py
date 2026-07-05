"""OpenAI-compatible LLM client with a small tool-calling loop."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

import httpx

from .settings import LLMSettings
from .tools import SafeToolRegistry, build_tools_schema


SYSTEM_PROMPT = """你是一个防御侧安全审计辅助 Agent。
你只能帮助用户整理授权测试复盘、漏洞报告、风险影响、修复建议和证据摘要。
你可以调用本地工具检索知识库、列出来源、生成防御性检查清单。
禁止生成未授权扫描、绕过检测、getshell、恶意 payload、提权、免杀、数据窃取等攻击步骤。
回答必须尽量引用工具返回的证据来源；如果证据不足，要说明需要补充材料。"""


class LLMError(RuntimeError):
    pass


class OpenAICompatibleLLMClient:
    def __init__(self, settings: LLMSettings, registry: SafeToolRegistry):
        self.settings = settings
        self.registry = registry

    def run_with_tools(self, question: str, top_k: int = 4) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, str]]]:
        if not self.settings.enabled:
            raise LLMError("LLM is not enabled. Set LLM_PROVIDER and the matching API key first.")

        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"用户问题：{question}\n"
                    f"请先调用 search_knowledge_base 检索本地证据，top_k={top_k}；"
                    "再给出防御性审计结论。"
                ),
            },
        ]
        tool_events: List[Dict[str, Any]] = []
        steps: List[Dict[str, str]] = []

        for round_index in range(self.settings.max_tool_rounds + 1):
            response_message = self._chat(messages, include_tools=True)
            messages.append(response_message)
            tool_calls = response_message.get("tool_calls") or []
            content = response_message.get("content") or ""

            if not tool_calls:
                steps.append({"name": "LLMFinal", "output": content or "模型未返回文本内容。"})
                return content or "模型未返回文本内容。", tool_events, steps

            steps.append({
                "name": "LLMToolPlanner",
                "output": f"第 {round_index + 1} 轮模型请求调用 {len(tool_calls)} 个本地安全工具。",
            })
            for call in tool_calls:
                fn = call.get("function") or {}
                name = fn.get("name", "")
                raw_args = fn.get("arguments") or "{}"
                try:
                    arguments = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                except json.JSONDecodeError:
                    arguments = {"_raw_arguments": raw_args}
                result = self.registry.call(name, arguments)
                tool_events.append({"name": name, "arguments": arguments, "result": result})
                messages.append({
                    "role": "tool",
                    "tool_call_id": call.get("id"),
                    "name": name,
                    "content": json.dumps(result, ensure_ascii=False),
                })

        final = self._chat(messages, include_tools=False)
        content = final.get("content") or "工具调用轮次已达上限，未生成最终文本。"
        steps.append({"name": "LLMFinal", "output": content})
        return content, tool_events, steps

    def _chat(self, messages: List[Dict[str, Any]], include_tools: bool) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": self.settings.model,
            "messages": messages,
            "temperature": self.settings.temperature,
            "stream": False,
        }
        if include_tools:
            payload["tools"] = build_tools_schema()
            payload["tool_choice"] = "auto"

        headers = {
            "Authorization": f"Bearer {self.settings.api_key}",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(timeout=self.settings.timeout_seconds) as client:
                resp = client.post(self.settings.chat_completions_url, headers=headers, json=payload)
                resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            text = exc.response.text[:1000] if exc.response is not None else ""
            raise LLMError(f"LLM HTTP error: {exc.response.status_code if exc.response else 'unknown'} {text}") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc

        data = resp.json()
        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected LLM response: {data}") from exc
        return message
