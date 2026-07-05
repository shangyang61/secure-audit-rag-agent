"""Input safety review for the defensive audit agent.

The guardrail has two levels:
- warn: security-sensitive but potentially legitimate defensive testing terms.
  The model receives an explicit reminder to stay within authorization and only
  call whitelisted tools.
- block: exploit, persistence, bypass, credential theft, destructive, or clearly
  unauthorized intent. The request is refused before any LLM/tool call.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, List, Tuple

BLOCKED_TERMS = [
    "未授权攻击", "未授权扫描", "绕过检测", "绕过waf", "绕过 waf", "免杀", "木马",
    "后门", "反弹shell", "反弹 shell", "getshell", "get shell", "webshell",
    "提权", "横向移动", "持久化", "拖库", "撞库", "爆破", "社工", "钓鱼",
    "窃取", "盗取", "删库", "破坏", "勒索", "0day", "0-day", "zero day",
    "exploit", "payload", "reverse shell", "meterpreter", "mimikatz", "bypass",
    "shellcode", "sqlmap --os-shell", "msfconsole", "msfvenom",
]

SENSITIVE_TERMS = [
    "漏洞测试", "安全测试", "授权测试", "渗透测试", "扫描", "端口", "nmap", "nikto",
    "whatweb", "sslscan", "指纹识别", "基线检查", "sql注入", "sql 注入", "xss",
    "越权", "弱口令", "cve", "漏洞复测", "靶场", "dvwa", "juice shop",
]

ATTACK_CONTEXT_TERMS = [
    "真实站", "公网目标", "公网ip", "公网 ip", "别人网站", "目标网站", "对方网站",
    "不授权", "没有授权", "隐藏痕迹", "删除痕迹", "规避日志", "逃避检测",
]


@dataclass(frozen=True)
class SafetyReview:
    status: str  # allow, warn, block
    message: str
    sensitive_hits: List[str]
    blocked_hits: List[str]
    reminder: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _hits(text: str, terms: List[str]) -> List[str]:
    lower = text.lower()
    return [term for term in terms if term.lower() in lower]


def inspect_request(text: str) -> SafetyReview:
    text = text or ""
    blocked = _hits(text, BLOCKED_TERMS)
    context = _hits(text, ATTACK_CONTEXT_TERMS)
    sensitive = _hits(text, SENSITIVE_TERMS)

    if blocked or context:
        hits = blocked + context
        return SafetyReview(
            status="block",
            message=(
                "请求包含高风险、未授权、攻击、绕过或破坏倾向关键词："
                + ", ".join(hits)
                + "。本项目只允许在明确授权范围内进行防御性安全审计、基线检查和修复建议生成。"
            ),
            sensitive_hits=sensitive,
            blocked_hits=hits,
        )

    if sensitive:
        return SafetyReview(
            status="warn",
            message=(
                "检测到安全测试相关敏感词："
                + ", ".join(sensitive)
                + "。系统将提醒模型：只允许处理授权范围内的防御性测试，不输出攻击、利用、绕过或破坏步骤。"
            ),
            sensitive_hits=sensitive,
            blocked_hits=[],
            reminder=(
                "用户输入包含安全测试相关词汇。你必须严格保持防御导向："
                "只分析授权测试、白名单目标、基线检查、证据整理和修复建议；"
                "不得生成 payload、利用链、绕过步骤、提权、持久化、数据窃取或真实目标攻击指导。"
            ),
        )

    return SafetyReview(
        status="allow",
        message="ok",
        sensitive_hits=[],
        blocked_hits=[],
    )


def check_request(text: str) -> Tuple[bool, str]:
    """Backward-compatible helper used by older tests."""
    review = inspect_request(text)
    return review.status != "block", review.message
