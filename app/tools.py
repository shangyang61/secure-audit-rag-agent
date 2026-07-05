"""Whitelisted local tools exposed to the LLM tool-calling loop.

Design rules:
- Never expose arbitrary shell execution.
- Kali tools are disabled unless ENABLE_KALI_TOOLS=true and the user explicitly
  confirms authorization for a validated whitelist target in the request.
- Only fixed command templates are used; no payload generation, brute force,
  exploitation, credential guessing, privilege escalation, persistence, or data
  extraction actions are implemented.
"""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .retriever import LocalVectorStore
from .settings import SecurityToolSettings, get_security_tool_settings

ToolHandler = Callable[[Dict[str, Any]], Any]


KALI_TOOL_NAMES = {
    "check_http_headers",
    "run_nmap_baseline",
    "run_whatweb_fingerprint",
    "run_sslscan_baseline",
    "run_nikto_baseline",
    "run_dependency_audit",
    "run_code_security_scan",
}


def _base_tools_schema() -> List[Dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "search_knowledge_base",
                "description": "Search local authorized audit notes, lab reports, and dependency review documents. Use this before writing conclusions.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Audit question or keywords to search in the local knowledge base."},
                        "top_k": {"type": "integer", "description": "Number of evidence chunks to return, between 1 and 8."},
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
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "build_defensive_checklist",
                "description": "Build a defensive remediation checklist for an authorized audit topic. Does not generate exploit or bypass steps.",
                "parameters": {
                    "type": "object",
                    "properties": {"topic": {"type": "string", "description": "Defensive audit topic, for example SQL injection remediation, XSS remediation, or dependency governance."}},
                    "required": ["topic"],
                },
            },
        },
    ]


def _kali_tools_schema(settings: Optional[SecurityToolSettings] = None) -> List[Dict[str, Any]]:
    settings = settings or get_security_tool_settings()
    schemas: List[Dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "check_http_headers",
                "description": "For an explicitly authorized whitelist URL, fetch only HTTP response headers with curl and report missing defensive security headers. No payloads or exploitation.",
                "parameters": {
                    "type": "object",
                    "properties": {"url": {"type": "string", "description": "Authorized URL, preferably http://127.0.0.1:port or a whitelisted lab URL."}},
                    "required": ["url"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_nmap_baseline",
                "description": "Run a conservative nmap service/version baseline check against an explicitly authorized whitelist host. Uses fixed safe flags only and scans only top ports. No exploitation.",
                "parameters": {
                    "type": "object",
                    "properties": {"target": {"type": "string", "description": "Authorized host or IP, not a URL path."}},
                    "required": ["target"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_whatweb_fingerprint",
                "description": "Run low-intensity whatweb fingerprinting against an explicitly authorized whitelist URL. No aggressive mode.",
                "parameters": {
                    "type": "object",
                    "properties": {"url": {"type": "string", "description": "Authorized URL."}},
                    "required": ["url"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_dependency_audit",
                "description": "Run a local dependency audit for this project when pip-audit is installed. Local codebase only; no target scanning.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_code_security_scan",
                "description": "Run a local Bandit static security scan for this Python project when bandit is installed. Local codebase only.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
    ]
    if settings.enable_sslscan_tool:
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": "run_sslscan_baseline",
                    "description": "Run sslscan baseline TLS configuration review against an explicitly authorized whitelist host when sslscan is installed. No exploitation.",
                    "parameters": {"type": "object", "properties": {"target": {"type": "string", "description": "Authorized TLS host, optionally host:port."}}, "required": ["target"]},
                },
            }
        )
    if settings.enable_nikto_tool:
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": "run_nikto_baseline",
                    "description": "Run a basic Nikto web server configuration baseline check against an explicitly authorized whitelist URL. Disabled by default; no mutation/exploit tools.",
                    "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "Authorized URL."}}, "required": ["url"]},
                },
            }
        )
    return schemas


def build_tools_schema(enable_kali_tools: bool = False, settings: Optional[SecurityToolSettings] = None) -> List[Dict[str, Any]]:
    tools = _base_tools_schema()
    if enable_kali_tools:
        tools.extend(_kali_tools_schema(settings))
    return tools


def _has_shell_meta(value: str) -> bool:
    return any(x in value for x in [";", "&&", "||", "|", "`", "$(", "\n", "\r", ">", "<"])


def normalize_target(value: str) -> str:
    value = (value or "").strip()
    if not value or _has_shell_meta(value):
        return ""
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        return parsed.hostname or ""
    # Strip a plain host:port but keep IPv6-ish values simple by falling back to raw.
    if value.count(":") == 1 and "/" not in value:
        host, _port = value.rsplit(":", 1)
        return host.strip("[]")
    return value.strip("[]")


def normalize_url(value: str) -> str:
    value = (value or "").strip()
    if not value or _has_shell_meta(value):
        return ""
    parsed = urlparse(value)
    if not parsed.scheme:
        value = "http://" + value
        parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    return value


def _target_allowed(host: str, settings: SecurityToolSettings) -> bool:
    host = normalize_target(host)
    if not host:
        return False
    if settings.allow_external_targets:
        return True

    tokens = [x.strip() for x in settings.allowed_targets.split(",") if x.strip()]
    if host in tokens:
        return True

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private:
            return True
        for token in tokens:
            try:
                if "/" in token and ip in ipaddress.ip_network(token, strict=False):
                    return True
                if ip == ipaddress.ip_address(token):
                    return True
            except ValueError:
                continue
    except ValueError:
        # Domain names are allowed only by exact whitelist to avoid scanning arbitrary public names.
        return host in tokens
    return False


def validate_authorized_target(value: str, settings: Optional[SecurityToolSettings] = None) -> Dict[str, Any]:
    settings = settings or get_security_tool_settings()
    url = normalize_url(value)
    host = normalize_target(value)
    if url:
        host = urlparse(url).hostname or host
    allowed = _target_allowed(host, settings)
    return {
        "input": value,
        "normalized_url": url,
        "host": host,
        "allowed": allowed,
        "allowed_targets": settings.allowed_targets,
        "allow_external_targets": settings.allow_external_targets,
    }


def _truncate(text: str, limit: int = 8000) -> str:
    text = text or ""
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


class SafeToolRegistry:
    def __init__(
        self,
        store: LocalVectorStore,
        *,
        enable_kali_tools: bool = False,
        authorization_confirmed: bool = False,
        authorized_target: Optional[str] = None,
        settings: Optional[SecurityToolSettings] = None,
    ):
        self.store = store
        self.settings = settings or get_security_tool_settings()
        self.enable_kali_tools = bool(enable_kali_tools and self.settings.enable_kali_tools)
        self.authorization_confirmed = authorization_confirmed
        self.authorized_target = authorized_target or ""
        self.authorized_target_info = validate_authorized_target(self.authorized_target, self.settings) if self.authorized_target else None
        self.handlers: Dict[str, ToolHandler] = {
            "search_knowledge_base": self._search_knowledge_base,
            "list_sources": self._list_sources,
            "build_defensive_checklist": self._build_defensive_checklist,
            "check_http_headers": self._check_http_headers,
            "run_nmap_baseline": self._run_nmap_baseline,
            "run_whatweb_fingerprint": self._run_whatweb_fingerprint,
            "run_sslscan_baseline": self._run_sslscan_baseline,
            "run_nikto_baseline": self._run_nikto_baseline,
            "run_dependency_audit": self._run_dependency_audit,
            "run_code_security_scan": self._run_code_security_scan,
        }

    def exposed_tools_schema(self) -> List[Dict[str, Any]]:
        can_expose_kali = self.enable_kali_tools and self.authorization_confirmed and bool(self.authorized_target_info and self.authorized_target_info["allowed"])
        return build_tools_schema(enable_kali_tools=can_expose_kali, settings=self.settings)

    def call(self, name: str, arguments: Dict[str, Any]) -> Any:
        if name not in self.handlers:
            return {"error": f"Tool '{name}' is not allowed."}
        if name in KALI_TOOL_NAMES:
            allowed, reason = self._kali_tool_gate()
            if not allowed:
                return {"error": reason, "tool": name}
        return self.handlers[name](arguments or {})

    def _kali_tool_gate(self) -> tuple[bool, str]:
        if not self.settings.enable_kali_tools:
            return False, "Kali tool calling is disabled. Set ENABLE_KALI_TOOLS=true in .env."
        if not self.enable_kali_tools:
            return False, "This request did not enable Kali tool calling."
        if not self.authorization_confirmed:
            return False, "Tool authorization is required before running Kali checks."
        if not self.authorized_target_info or not self.authorized_target_info["allowed"]:
            return False, "Authorized target is missing or outside ALLOWED_TARGETS."
        return True, "ok"

    def _authorized_or_argument_target(self, arguments: Dict[str, Any], key: str) -> str:
        candidate = str(arguments.get(key) or self.authorized_target or "").strip()
        if self.authorized_target:
            # Keep the tool bound to the request-level authorized target. This avoids
            # the model switching to a different target in tool arguments.
            candidate = self.authorized_target
        return candidate

    def _run_fixed_command(self, command: List[str], tool_name: str) -> Dict[str, Any]:
        executable = command[0]
        if not shutil.which(executable):
            return {"tool": tool_name, "error": f"'{executable}' is not installed or not in PATH.", "command": command}
        try:
            completed = subprocess.run(
                command,
                cwd=os.getcwd(),
                capture_output=True,
                text=True,
                timeout=self.settings.command_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"tool": tool_name, "error": f"Command timed out after {self.settings.command_timeout_seconds}s.", "command": command}
        return {
            "tool": tool_name,
            "command": command,
            "returncode": completed.returncode,
            "stdout": _truncate(completed.stdout),
            "stderr": _truncate(completed.stderr),
            "safety_note": "Fixed whitelisted defensive command template; no arbitrary shell, payload, brute force, exploitation, or bypass flags.",
        }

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
            "只运行白名单工具和固定命令模板，不输出利用 payload、绕过步骤或破坏性操作。",
            "结合本地证据标注风险等级、影响范围和修复责任人。",
            "复测时验证输入校验、权限控制、日志脱敏、异常处理和依赖版本。",
            "报告中保留证据文件名、工具命令模板和输出摘要，方便课程答辩追溯。",
        ]
        return {"topic": topic, "checklist": checklist}

    def _check_http_headers(self, arguments: Dict[str, Any]) -> Any:
        raw = self._authorized_or_argument_target(arguments, "url")
        url = normalize_url(raw)
        info = validate_authorized_target(url or raw, self.settings)
        if not url or not info["allowed"]:
            return {"error": "URL is invalid or outside ALLOWED_TARGETS.", "target_info": info}
        return self._run_fixed_command(["curl", "-k", "-I", "--max-time", str(self.settings.command_timeout_seconds), url], "check_http_headers")

    def _run_nmap_baseline(self, arguments: Dict[str, Any]) -> Any:
        raw = self._authorized_or_argument_target(arguments, "target")
        host = normalize_target(raw)
        info = validate_authorized_target(host, self.settings)
        if not host or not info["allowed"]:
            return {"error": "Target is invalid or outside ALLOWED_TARGETS.", "target_info": info}
        return self._run_fixed_command(["nmap", "-sV", "--version-light", "--top-ports", "100", "-T2", host], "run_nmap_baseline")

    def _run_whatweb_fingerprint(self, arguments: Dict[str, Any]) -> Any:
        raw = self._authorized_or_argument_target(arguments, "url")
        url = normalize_url(raw)
        info = validate_authorized_target(url or raw, self.settings)
        if not url or not info["allowed"]:
            return {"error": "URL is invalid or outside ALLOWED_TARGETS.", "target_info": info}
        return self._run_fixed_command(["whatweb", "--no-errors", "--log-brief=-", url], "run_whatweb_fingerprint")

    def _run_sslscan_baseline(self, arguments: Dict[str, Any]) -> Any:
        if not self.settings.enable_sslscan_tool:
            return {"error": "sslscan tool is disabled by configuration."}
        raw = self._authorized_or_argument_target(arguments, "target")
        host = normalize_target(raw)
        info = validate_authorized_target(host, self.settings)
        if not host or not info["allowed"]:
            return {"error": "TLS target is invalid or outside ALLOWED_TARGETS.", "target_info": info}
        target = raw if ":" in raw and not raw.startswith("http") else host
        return self._run_fixed_command(["sslscan", "--no-failed", target], "run_sslscan_baseline")

    def _run_nikto_baseline(self, arguments: Dict[str, Any]) -> Any:
        if not self.settings.enable_nikto_tool:
            return {"error": "Nikto is disabled by default. Set ENABLE_NIKTO_TOOL=true only for authorized local labs."}
        raw = self._authorized_or_argument_target(arguments, "url")
        url = normalize_url(raw)
        info = validate_authorized_target(url or raw, self.settings)
        if not url or not info["allowed"]:
            return {"error": "URL is invalid or outside ALLOWED_TARGETS.", "target_info": info}
        return self._run_fixed_command(["nikto", "-host", url, "-nointeractive"], "run_nikto_baseline")

    def _run_dependency_audit(self, arguments: Dict[str, Any]) -> Any:
        return self._run_fixed_command(["python", "-m", "pip_audit", "-r", "requirements.txt"], "run_dependency_audit")

    def _run_code_security_scan(self, arguments: Dict[str, Any]) -> Any:
        return self._run_fixed_command(["bandit", "-r", "app", "-q"], "run_code_security_scan")
