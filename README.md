# 01 基于 RAG、Multi-Agent 与大模型工具调用的安全审计辅助 Agent 2.0

这是一个面向授权安全测试复盘、漏洞报告整理和课程资料分析的本地安全审计辅助 Agent。项目强调“检索可追踪、结论可复盘、输出偏防御”，不会自动攻击真实目标，也不会生成可直接用于未授权攻击的利用步骤。

2.0 版本新增 DeepSeek / GLM 大模型接入能力：通过 OpenAI-compatible Chat Completions 接口调用大模型，并允许模型调用本项目内置的**本地安全工具**完成证据检索和审计摘要生成。

## 功能

- 文档入库：读取 `data/samples` 中的授权测试记录、漏洞报告和修复建议。
- RAG 检索：基于轻量词频向量检索相关证据段落。
- Multi-Agent 流程：Planner、Retriever、Risk Analyst、Report Writer 四个角色协同生成审计摘要。
- 大模型工具调用：支持 DeepSeek 或 GLM 调用本地安全工具，包括：
  - `search_knowledge_base`：检索本地审计知识库；
  - `list_sources`：列出本地资料来源；
  - `build_defensive_checklist`：生成防御性修复检查清单。
- 安全护栏：拒绝未授权扫描、漏洞利用、绕过检测等请求。
- 可视化页面：打开浏览器即可输入问题并生成报告草稿。
- Kali / Docker 部署：支持脚本化部署到 Kali Linux，也支持 `docker compose up --build`。

## 快速运行：本地规则版

不配置 API Key 时，项目会自动使用本地规则 Agent：

```bash
cd 01_secure_audit_rag_agent
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8011 --reload
```

浏览器访问：`http://127.0.0.1:8011`

## 接入 DeepSeek

复制配置文件：

```bash
cp .env.example .env
```

修改 `.env`：

```env
LLM_PROVIDER=deepseek
DEEPSEEK_API_KEY=你的_DeepSeek_API_Key
LLM_BASE_URL=https://api.deepseek.com
LLM_MODEL=deepseek-v4-flash
```

启动：

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8011 --reload
```

## 接入 GLM / 智谱

修改 `.env`：

```env
LLM_PROVIDER=glm
GLM_API_KEY=你的_GLM_API_Key
LLM_BASE_URL=https://open.bigmodel.cn/api/paas/v4
LLM_MODEL=glm-5.2
```

启动方式同上。

## Kali Linux 部署

```bash
cd 01_secure_audit_rag_agent
chmod +x scripts/*.sh
./scripts/setup_kali.sh
nano .env
./scripts/run_kali.sh
```

然后访问：

```text
http://Kali_IP:8011
```

也可以本机访问：

```text
http://127.0.0.1:8011
```

更多说明见：`docs/KALI_DEPLOY.md`。

## Docker 部署

先创建 `.env`：

```bash
cp .env.example .env
# 可选：编辑 .env 填入 DeepSeek 或 GLM API Key
```

启动：

```bash
docker compose up --build
```

## API

- `GET /health`：健康检查，显示当前 provider / model / LLM 启用状态。
- `GET /api/llm/status`：查看大模型配置状态。
- `GET /api/tools`：查看允许大模型调用的本地工具。
- `GET /api/sources`：查看样例资料来源。
- `POST /api/query`：输入问题，返回检索证据、大模型/本地 Agent 分析与工具调用记录。
- `POST /api/report`：生成结构化审计报告草稿。

请求示例：

```bash
curl -X POST http://127.0.0.1:8011/api/query \
  -H 'Content-Type: application/json' \
  -d '{"question":"请根据样例报告整理高风险问题和修复建议","top_k":5,"provider":"deepseek"}'
```

## 示例问题

- “请根据样例报告整理高风险问题和修复建议。”
- “SQL 注入样例的影响范围是什么？”
- “生成一份面向开发同学的漏洞复盘摘要。”
- “请列出当前知识库有哪些资料来源。”

## 安全说明

本项目只处理本地样例材料和授权测试复盘，不包含真实攻击模块。若问题包含“绕过、payload、shell、未授权扫描、getshell”等关键词，系统会返回安全边界提示。

大模型工具调用也被限制为本地防御侧工具，不允许执行系统命令、扫描外部目标或生成攻击 payload。
