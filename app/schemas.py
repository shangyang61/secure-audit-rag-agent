from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class QueryRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    top_k: int = Field(4, ge=1, le=8)
    provider: Optional[str] = Field(
        None,
        description="Optional LLM provider override: local, deepseek, or glm. If omitted, LLM_PROVIDER from .env is used.",
    )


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


class ReportRequest(BaseModel):
    topic: str = Field(..., min_length=2, max_length=1000)
    audience: str = "开发与安全负责人"
    top_k: int = Field(5, ge=1, le=8)
    provider: Optional[str] = None
