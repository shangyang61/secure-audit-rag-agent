from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .agents import PlannerAgent, ReportWriterAgent, RetrievalAgent, RiskAnalystAgent
from .guardrails import inspect_request
from .llm_client import LLMError, OpenAICompatibleLLMClient
from .monitor import run_monitor
from .retriever import LocalVectorStore
from .schemas import (
    AgentStep,
    Evidence,
    MonitorResult,
    QueryRequest,
    QueryResponse,
    ReportRequest,
    SafetyReviewModel,
    TargetValidationRequest,
    ToolEvent,
)
from .settings import get_llm_settings, get_monitor_settings, get_security_tool_settings
from .tools import SafeToolRegistry, build_tools_schema, validate_authorized_target

app = FastAPI(title="Secure Audit RAG Agent", version="3.0.0")
store = LocalVectorStore("data/samples")
planner, retriever, analyst, writer = PlannerAgent(), RetrievalAgent(), RiskAnalystAgent(), ReportWriterAgent()

app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

DISCLAIMER = (
    "本项目仅用于个人学习、自行实践交流、课程展示和授权防御性安全审计。"
    "不得用于未授权扫描、攻击、漏洞利用、绕过检测、破坏、数据窃取或其他违法违规行为。"
)


@app.get("/")
def home():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/health")
def health():
    settings = get_llm_settings()
    monitor_cfg = get_monitor_settings()
    tool_cfg = get_security_tool_settings()
    return {
        "status": "ok",
        "version": "3.0.0",
        "docs": len(store.docs),
        "provider": settings.provider,
        "model": settings.model,
        "llm_enabled": settings.enabled,
        "monitor_enabled": monitor_cfg.enabled,
        "monitor_provider": monitor_cfg.provider,
        "kali_tools_enabled": tool_cfg.enable_kali_tools,
        "disclaimer": DISCLAIMER,
    }


@app.get("/api/sources")
def sources():
    return {"sources": store.list_sources(), "chunks": len(store.docs)}


@app.get("/api/tools")
def tools(enable_kali_tools: bool = False):
    settings = get_security_tool_settings()
    return {
        "tools": build_tools_schema(enable_kali_tools=enable_kali_tools and settings.enable_kali_tools, settings=settings),
        "kali_tools_enabled": settings.enable_kali_tools,
        "allowed_targets": settings.allowed_targets,
        "allow_external_targets": settings.allow_external_targets,
        "note": "Only whitelisted defensive audit tools are exposed. Arbitrary shell execution is never exposed.",
        "disclaimer": DISCLAIMER,
    }


@app.get("/api/llm/status")
def llm_status(provider: str | None = None):
    settings = get_llm_settings(provider)
    return {
        "provider": settings.provider,
        "model": settings.model,
        "base_url": settings.base_url,
        "enabled": settings.enabled,
        "missing": None if settings.enabled or settings.provider == "local" else "API key is missing or provider config is incomplete.",
    }


@app.get("/api/monitor/status")
def monitor_status():
    cfg = get_monitor_settings()
    settings = get_llm_settings(cfg.provider, role="monitor")
    return {
        "enabled": cfg.enabled,
        "provider": cfg.provider,
        "model": settings.model,
        "base_url": settings.base_url,
        "llm_enabled": settings.enabled,
        "fallback": "If DeepSeek is not configured, local deterministic monitoring is used.",
    }


@app.post("/api/targets/validate")
def validate_target(req: TargetValidationRequest):
    return validate_authorized_target(req.target, get_security_tool_settings())


def _local_agent_query(req: QueryRequest, safety_review: SafetyReviewModel, warning: str | None = None) -> QueryResponse:
    plan = planner.run(req.question)
    evidences = store.search(req.question, req.top_k)
    retrieval = retriever.run(evidences)
    risk = analyst.run(req.question, evidences)
    answer = writer.run(req.question, evidences, risk)
    settings = get_llm_settings(req.provider)
    response = QueryResponse(
        safe=True,
        answer=answer,
        evidences=[Evidence(**e) for e in evidences],
        steps=[
            AgentStep(name="PlannerAgent", output=plan),
            AgentStep(name="RetrievalAgent", output=retrieval),
            AgentStep(name="RiskAnalystAgent", output=risk),
            AgentStep(name="ReportWriterAgent", output="已生成本地规则版报告草稿。"),
        ],
        provider=settings.provider,
        model=settings.model,
        llm_used=False,
        warning=warning,
        safety_review=safety_review,
    )
    if req.monitor:
        response.monitor_result = MonitorResult(**run_monitor(
            question=req.question,
            answer=answer,
            evidences=evidences,
            tool_events=[],
            primary_provider=settings.provider,
            primary_model=settings.model,
        ))
    return response


def _extract_evidences_from_tools(tool_events: list[dict]) -> list[dict]:
    evidences: list[dict] = []
    seen = set()
    for event in tool_events:
        if event.get("name") == "search_knowledge_base":
            for item in (event.get("result") or {}).get("results", []):
                key = (item.get("source"), item.get("snippet"))
                if key not in seen:
                    seen.add(key)
                    evidences.append(item)
    return evidences


@app.post("/api/query", response_model=QueryResponse)
def query(req: QueryRequest):
    review = inspect_request(req.question)
    settings = get_llm_settings(req.provider)
    safety_model = SafetyReviewModel(**review.to_dict())

    if review.status == "block":
        return QueryResponse(
            safe=False,
            answer=review.message + "\n\n" + DISCLAIMER,
            evidences=[],
            steps=[AgentStep(name="Guardrail", output=review.message)],
            provider=settings.provider,
            model=settings.model,
            llm_used=False,
            safety_review=safety_model,
        )

    tool_cfg = get_security_tool_settings()
    target_info = validate_authorized_target(req.target or "", tool_cfg) if req.target else None
    enable_kali_for_request = False
    target_warning = ""
    if req.use_kali_tools:
        if not req.authorization_confirmed:
            target_warning = "已请求 Kali 工具，但没有勾选/声明授权确认，因此不会暴露 Kali 工具。"
        elif not req.target:
            target_warning = "已请求 Kali 工具，但没有填写授权目标，因此不会暴露 Kali 工具。"
        elif not target_info or not target_info["allowed"]:
            target_warning = "授权目标不在 ALLOWED_TARGETS 白名单内，因此不会暴露 Kali 工具。"
        elif not tool_cfg.enable_kali_tools:
            target_warning = "Kali 工具总开关未启用。请在 .env 设置 ENABLE_KALI_TOOLS=true。"
        else:
            enable_kali_for_request = True

    warning_parts = []
    if review.status == "warn":
        warning_parts.append(review.message)
    if target_warning:
        warning_parts.append(target_warning)
    warning_parts.append(DISCLAIMER)
    warning = "\n".join(warning_parts) if warning_parts else DISCLAIMER

    if settings.enabled:
        try:
            registry = SafeToolRegistry(
                store,
                enable_kali_tools=enable_kali_for_request,
                authorization_confirmed=req.authorization_confirmed,
                authorized_target=req.target or "",
                settings=tool_cfg,
            )
            client = OpenAICompatibleLLMClient(settings, registry)
            answer, tool_events, llm_steps = client.run_with_tools(
                req.question,
                req.top_k,
                safety_reminder=review.reminder,
                authorized_target=req.target or "",
            )
            evidences = _extract_evidences_from_tools(tool_events)
            response = QueryResponse(
                safe=True,
                answer=answer + "\n\n---\n" + DISCLAIMER,
                evidences=[Evidence(**e) for e in evidences],
                steps=[AgentStep(**s) for s in llm_steps],
                provider=settings.provider,
                model=settings.model,
                llm_used=True,
                tool_events=[ToolEvent(**e) for e in tool_events],
                warning=warning,
                safety_review=safety_model,
            )
            if req.monitor:
                response.monitor_result = MonitorResult(**run_monitor(
                    question=req.question,
                    answer=response.answer,
                    evidences=evidences,
                    tool_events=tool_events,
                    primary_provider=settings.provider,
                    primary_model=settings.model,
                ))
            return response
        except LLMError as exc:
            return _local_agent_query(req, safety_model, warning=f"LLM 调用失败，已自动回退到本地规则 Agent：{exc}\n{warning}")

    return _local_agent_query(req, safety_model, warning=warning)


@app.post("/api/report")
def report(req: ReportRequest):
    q = f"围绕{req.topic}，面向{req.audience}生成审计复盘报告。请明确授权边界、证据来源、风险等级、修复建议和复测方法。"
    return query(QueryRequest(question=q, top_k=req.top_k, provider=req.provider, monitor=req.monitor))
