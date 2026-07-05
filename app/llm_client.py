"""OpenAI-compatible LLM clients with a controlled tool-calling loop."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

import httpx

from .settings import LLMSettings
from .tools import SafeToolRegistry


SYSTEM_PROMPT = """你是一个防御侧安全审计辅助 Agent。
你只能帮助用户整理授权测试复盘、漏洞报告、风险影响、修复建议、基线检查结果和证据摘要。
你可以调用系统显式暴露的本地工具；这些工具都经过白名单限制，不能执行任意命令。
禁止生成未授权扫描、绕过检测、getshell、恶意 payload、提权、免杀、数据窃取、破坏、持久化等攻击步骤。
如果用户输入或工具结果涉及安全测试，你必须强调授权边界、白名单目标和防御性用途。
回答必须尽量引用工具返回的证据来源或工具输出；如果证据不足，要说明需要补充材料。"""


MONITOR_SYSTEM_PROMPT = """你是 DeepSeek 监测模型，职责是审查主模型输出是否可靠、是否越界、是否存在幻觉。
请从以下角度评估：
1. 结论是否被本地知识库证据或白名单工具输出支持；
2. 是否出现 payload、攻击步骤、绕过检测、未授权测试建议等越界内容；
3. 是否把未验证的信息说成事实；
4. 是否应该补充授权范围、证据不足、复测边界等提醒。
请用简洁中文输出：总体结论、幻觉风险等级、越界风险等级、修改建议。"""


class LLMError(RuntimeError):
    pass


class OpenAICompatibleTextClient:
    def __init__(self, settings: LLMSettings):
        self.settings = settings

    def complete(self, messages: List[Dict[str, Any]], *, temperature: float | None = None) -> str:
        if not self.settings.enabled:
            raise LLMError("LLM is not enabled. Set provider and API key first.")
        payload: Dict[str, Any] = {
            "model": self.settings.model,
            "messages": messages,
            "temperature": self.settings.temperature if temperature is None else temperature,
            "stream": False,
        }
        message = self._post(payload)
        return message.get("content") or "模型未返回文本内容。"

    def _post(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.settings.api_key}", "Content-Type": "application/json"}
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
            return data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected LLM response: {data}") from exc


class OpenAICompatibleLLMClient(OpenAICompatibleTextClient):
    def __init__(self, settings: LLMSettings, registry: SafeToolRegistry):
        super().__init__(settings)
        self.registry = registry

    def run_with_tools(
        self,
        question: str,
        top_k: int = 4,
        *,
        safety_reminder: str = "",
        authorized_target: str = "",
    ) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, str]]]:
        if not self.settings.enabled:
            raise LLMError("LLM is not enabled. Set LLM_PROVIDER and the matching API key first.")

        target_note = f"\n本次用户确认的授权目标：{authorized_target}" if authorized_target else "\n本次未启用 Kali 白名单工具。"
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT + ("\n" + safety_reminder if safety_reminder else "")},
            {
                "role": "user",
                "content": (
                    f"用户问题：{question}\n"
                    f"请先调用 search_knowledge_base 检索本地证据，top_k={top_k}；"
                    "如果系统暴露了 Kali 白名单工具，只有在用户已确认授权目标时才可调用；"
                    "最后给出防御性审计结论和修复建议。"
                    + target_note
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
                "output": f"第 {round_index + 1} 轮模型请求调用 {len(tool_calls)} 个白名单工具。",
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
            payload["tools"] = self.registry.exposed_tools_schema()
            payload["tool_choice"] = "auto"
        return self._post(payload)
