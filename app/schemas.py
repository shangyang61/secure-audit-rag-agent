from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class QueryRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1500)
    top_k: int = Field(4, ge=1, le=8)
    provider: Optional[str] = Field(
        None,
        description="Optional LLM provider override: local, deepseek, or glm. If omitted, LLM_PROVIDER from .env is used.",
    )
    use_kali_tools: bool = Field(False, description="Whether this request asks to expose whitelisted Kali baseline tools.")
    authorization_confirmed: bool = Field(False, description="User confirms they own or are authorized to test the target.")
    target: Optional[str] = Field(None, max_length=300, description="Authorized whitelist target, for example http://127.0.0.1:8080.")
    monitor: bool = Field(True, description="Run DeepSeek/local monitor after the primary answer.")


class Evidence(BaseModel):
    source: str
    score: float
    snippet: str


class AgentStep(BaseModel):
    name: str
    output: str


class ToolEvent(BaseModel):
    name: str
    arguments: Dict[str, Any]
    result: Any


class SafetyReviewModel(BaseModel):
    status: str = "allow"
    message: str = "ok"
    sensitive_hits: List[str] = Field(default_factory=list)
    blocked_hits: List[str] = Field(default_factory=list)
    reminder: str = ""


class MonitorResult(BaseModel):
    enabled: bool = False
    used: bool = False
    provider: str = ""
    model: str = ""
    verdict: str = ""
    hallucination_risk: str = "未知"
    safety_risk: str = "未知"
    suggestions: List[str] = Field(default_factory=list)
    raw: str = ""


class QueryResponse(BaseModel):
    safe: bool
    answer: str
    evidences: List[Evidence]
    steps: List[AgentStep]
    provider: str = "local"
    model: str = "local-rule-agent"
    llm_used: bool = False
    tool_events: List[ToolEvent] = Field(default_factory=list)
    warning: Optional[str] = None
    safety_review: SafetyReviewModel = Field(default_factory=SafetyReviewModel)
    monitor_result: Optional[MonitorResult] = None


class ReportRequest(BaseModel):
    topic: str = Field(..., min_length=2, max_length=1000)
    audience: str = "开发与安全负责人"
    top_k: int = Field(5, ge=1, le=8)
    provider: Optional[str] = None
    monitor: bool = True


class TargetValidationRequest(BaseModel):
    target: str = Field(..., min_length=2, max_length=300)
