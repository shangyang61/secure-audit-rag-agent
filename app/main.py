from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .agents import PlannerAgent, ReportWriterAgent, RetrievalAgent, RiskAnalystAgent
from .guardrails import check_request
from .llm_client import LLMError, OpenAICompatibleLLMClient
from .retriever import LocalVectorStore
from .schemas import AgentStep, Evidence, QueryRequest, QueryResponse, ReportRequest, ToolEvent
from .settings import get_llm_settings
from .tools import SafeToolRegistry, build_tools_schema

app = FastAPI(title="Secure Audit RAG Agent", version="2.0.0")
store = LocalVectorStore("data/samples")
tool_registry = SafeToolRegistry(store)
planner, retriever, analyst, writer = PlannerAgent(), RetrievalAgent(), RiskAnalystAgent(), ReportWriterAgent()

app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")


@app.get("/")
def home():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/health")
def health():
    settings = get_llm_settings()
    return {
        "status": "ok",
        "version": "2.0.0",
        "docs": len(store.docs),
        "provider": settings.provider,
        "model": settings.model,
        "llm_enabled": settings.enabled,
    }


@app.get("/api/sources")
def sources():
    return {"sources": store.list_sources(), "chunks": len(store.docs)}


@app.get("/api/tools")
def tools():
    return {"tools": build_tools_schema(), "note": "Only local defensive audit tools are exposed."}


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


def _local_agent_query(req: QueryRequest, warning: str | None = None) -> QueryResponse:
    plan = planner.run(req.question)
    evidences = store.search(req.question, req.top_k)
    retrieval = retriever.run(evidences)
    risk = analyst.run(req.question, evidences)
    answer = writer.run(req.question, evidences, risk)
    settings = get_llm_settings(req.provider)
    return QueryResponse(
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
    )


@app.post("/api/query", response_model=QueryResponse)
def query(req: QueryRequest):
    safe, reason = check_request(req.question)
    settings = get_llm_settings(req.provider)
    if not safe:
        return QueryResponse(
            safe=False,
            answer=reason,
            evidences=[],
            steps=[AgentStep(name="Guardrail", output=reason)],
            provider=settings.provider,
            model=settings.model,
            llm_used=False,
        )

    if settings.enabled:
        try:
            client = OpenAICompatibleLLMClient(settings, tool_registry)
            answer, tool_events, llm_steps = client.run_with_tools(req.question, req.top_k)
            evidences = []
            for event in tool_events:
                if event.get("name") == "search_knowledge_base":
                    for item in (event.get("result") or {}).get("results", []):
                        if all(item.get("source") != e.get("source") for e in evidences):
                            evidences.append(item)
            return QueryResponse(
                safe=True,
                answer=answer,
                evidences=[Evidence(**e) for e in evidences],
                steps=[AgentStep(**s) for s in llm_steps],
                provider=settings.provider,
                model=settings.model,
                llm_used=True,
                tool_events=[ToolEvent(**e) for e in tool_events],
            )
        except LLMError as exc:
            return _local_agent_query(req, warning=f"LLM 调用失败，已自动回退到本地规则 Agent：{exc}")

    return _local_agent_query(req)


@app.post("/api/report")
def report(req: ReportRequest):
    q = f"围绕{req.topic}，面向{req.audience}生成审计复盘报告"
    return query(QueryRequest(question=q, top_k=req.top_k, provider=req.provider))
