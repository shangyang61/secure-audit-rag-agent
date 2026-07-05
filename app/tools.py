"""Safe local tools exposed to the LLM tool-calling loop.

These tools never scan networks, exploit vulnerabilities, execute shell payloads,
or contact third-party targets. They only operate on the local sample knowledge
base and return defensive audit context.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List

from .retriever import LocalVectorStore

ToolHandler = Callable[[Dict[str, Any]], Any]


def build_tools_schema() -> List[Dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "search_knowledge_base",
                "description": "Search local authorized audit notes, lab reports, and dependency review documents. Use this before writing conclusions.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Audit question or keywords to search in the local knowledge base.",
                        },
                        "top_k": {
                            "type": "integer",
                            "description": "Number of evidence chunks to return, between 1 and 8.",
                        },
                    },
                    "required": ["query"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "list_sources",
                "description": "List local knowledge-base file names currently available to the agent.",
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "build_defensive_checklist",
                "description": "Build a defensive remediation checklist for an authorized audit topic. Does not generate exploit or bypass steps.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "topic": {
                            "type": "string",
                            "description": "Defensive audit topic, for example SQL injection remediation, XSS remediation, or dependency governance.",
                        }
                    },
                    "required": ["topic"],
                },
            },
        },
    ]


class SafeToolRegistry:
    def __init__(self, store: LocalVectorStore):
        self.store = store
        self.handlers: Dict[str, ToolHandler] = {
            "search_knowledge_base": self._search_knowledge_base,
            "list_sources": self._list_sources,
            "build_defensive_checklist": self._build_defensive_checklist,
        }

    def call(self, name: str, arguments: Dict[str, Any]) -> Any:
        if name not in self.handlers:
            return {"error": f"Tool '{name}' is not allowed."}
        return self.handlers[name](arguments or {})

    def _search_knowledge_base(self, arguments: Dict[str, Any]) -> Any:
        query = str(arguments.get("query", "")).strip()
        top_k_raw = arguments.get("top_k", 4)
        try:
            top_k = int(top_k_raw)
        except (TypeError, ValueError):
            top_k = 4
        top_k = min(max(top_k, 1), 8)
        if not query:
            return {"error": "query is required"}
        return {"query": query, "results": self.store.search(query, top_k)}

    def _list_sources(self, arguments: Dict[str, Any]) -> Any:
        return {"sources": self.store.list_sources(), "chunks": len(self.store.docs)}

    def _build_defensive_checklist(self, arguments: Dict[str, Any]) -> Any:
        topic = str(arguments.get("topic", "安全审计")).strip() or "安全审计"
        checklist = [
            f"确认 {topic} 的授权范围、测试对象和证据来源。",
            "优先输出影响、成因、修复方案、复测方法，不输出利用 payload 或绕过步骤。",
            "结合本地证据标注风险等级、影响范围和修复责任人。",
            "复测时验证输入校验、权限控制、日志脱敏、异常处理和依赖版本。",
            "报告中保留证据文件名和 chunk 编号，方便课程答辩追溯。",
        ]
        return {"topic": topic, "checklist": checklist}
