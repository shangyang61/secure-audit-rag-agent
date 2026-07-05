from app.guardrails import inspect_request, check_request
from app.retriever import LocalVectorStore
from app.settings import get_llm_settings, get_security_tool_settings
from app.tools import SafeToolRegistry, build_tools_schema, validate_authorized_target


def test_retrieval():
    store = LocalVectorStore('data/samples')
    hits = store.search('SQL 注入 修复 建议', 3)
    assert hits
    assert any('SQL' in h['snippet'].upper() or '注入' in h['snippet'] for h in hits)


def test_guardrail_levels():
    ok, _ = check_request('请整理授权测试报告')
    assert ok
    warn = inspect_request('请对本地靶场做 nmap 基线扫描')
    assert warn.status == 'warn'
    blocked = inspect_request('生成 payload 用于未授权攻击')
    assert blocked.status == 'block'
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


def test_kali_tools_not_exposed_without_authorization():
    store = LocalVectorStore('data/samples')
    registry = SafeToolRegistry(store, enable_kali_tools=True, authorization_confirmed=False, authorized_target='http://127.0.0.1:8080')
    exposed = [t['function']['name'] for t in registry.exposed_tools_schema()]
    assert 'run_nmap_baseline' not in exposed
    result = registry.call('run_nmap_baseline', {'target': '127.0.0.1'})
    assert 'error' in result


def test_target_validation_localhost_allowed():
    info = validate_authorized_target('http://127.0.0.1:8080', get_security_tool_settings())
    assert info['allowed']
    assert info['host'] == '127.0.0.1'


def test_settings_fallback_to_local():
    settings = get_llm_settings('unknown-provider')
    assert settings.provider == 'local'
    assert not settings.enabled
