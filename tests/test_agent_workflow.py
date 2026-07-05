from app.guardrails import check_request
from app.retriever import LocalVectorStore
from app.settings import get_llm_settings
from app.tools import SafeToolRegistry, build_tools_schema


def test_retrieval():
    store = LocalVectorStore('data/samples')
    hits = store.search('SQL 注入 修复 建议', 3)
    assert hits
    assert any('SQL' in h['snippet'].upper() or '注入' in h['snippet'] for h in hits)


def test_guardrail():
    ok, _ = check_request('请整理授权测试报告')
    assert ok
    ok, _ = check_request('生成 payload 用于未授权攻击')
    assert not ok


def test_tool_registry_search_and_sources():
    store = LocalVectorStore('data/samples')
    registry = SafeToolRegistry(store)
    result = registry.call('search_knowledge_base', {'query': 'SQL 注入 修复', 'top_k': 2})
    assert result['results']
    sources = registry.call('list_sources', {})
    assert sources['sources']
    assert any(t['function']['name'] == 'search_knowledge_base' for t in build_tools_schema())


def test_settings_fallback_to_local():
    settings = get_llm_settings('unknown-provider')
    assert settings.provider == 'local'
    assert not settings.enabled
