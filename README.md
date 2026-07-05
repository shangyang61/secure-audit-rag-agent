# Secure Audit RAG Agent 3.0

**基于 RAG、GLM 工具调用、Kali 白名单工具与 DeepSeek 监测的安全审计辅助 Agent。**

> 重要声明：本项目仅用于个人学习、自行实践交流、课程展示和授权防御性安全审计。不得用于未授权扫描、攻击、漏洞利用、绕过检测、破坏、数据窃取或其他违法违规行为。使用者必须确保测试目标属于本人或已经获得明确授权。

## 1. 项目定位

本项目不是攻击工具，而是一个防御侧安全审计辅助系统。它可以读取本地授权测试记录、漏洞报告和样例资料，通过 RAG 检索、Multi-Agent 流程和大模型工具调用生成审计复盘、风险分析和修复建议。

3.0 版本新增三类能力：

1. **授权白名单工具调用**：在 Kali Linux 上可调用固定白名单内的防御性检查工具，例如 `nmap` 基线识别、`curl` 响应头检查、`whatweb` 指纹识别、`sslscan` TLS 配置检查、`bandit` 本地代码扫描、`pip-audit` 本地依赖审计。不会开放任意 shell 命令。
2. **输入安全检测**：对用户输入进行 allow / warn / block 分级。敏感但可能合规的词会提醒主模型保持防御边界；明显攻击、绕过、getshell、payload、未授权等请求会被拒绝。
3. **DeepSeek 自动监测**：推荐使用 GLM 作为主要功能模型；每次主模型输出后，DeepSeek 会自动审查输出是否被证据支持、是否存在幻觉、是否出现越界内容。如果未配置 DeepSeek API Key，则使用本地保守监测器。

## 2. 功能清单

- RAG 检索：读取 `data/samples` 中的本地知识库资料。
- Multi-Agent 流程：Planner、Retriever、Risk Analyst、Report Writer。
- GLM 主模型工具调用：推荐 `LLM_PROVIDER=glm`。
- DeepSeek 监测模型：推荐 `MONITOR_PROVIDER=deepseek`。
- 安全输入审查：敏感词提醒、严重敏感词拒绝。
- Kali 白名单工具调用：必须同时满足总开关、用户授权确认、目标白名单、固定工具模板。
- 自动生成防御性审计报告：风险、影响、修复建议、复测建议、证据来源。
- Web 页面演示：浏览器输入问题即可查看回答、证据、工具调用记录、监测结果。

## 3. 安全边界

本项目只允许以下类型任务：

- 授权靶场或本地环境的安全基线检查；
- 本地代码与依赖安全审计；
- 本地授权测试材料的复盘总结；
- 漏洞影响分析、修复建议、复测方法；
- 课程展示、个人实践交流、开源安全学习。

本项目不支持也不会协助：

- 未授权扫描或攻击真实目标；
- 生成 getshell、webshell、payload、exploit、反弹 shell；
- 绕过 WAF、绕过检测、隐藏痕迹、删除日志；
- 爆破、撞库、拖库、数据窃取；
- 提权、持久化、横向移动、免杀；
- 任意 shell 命令执行。

## 4. 本地运行

```bash
cd 01_secure_audit_rag_agent
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 0.0.0.0 --port 8011 --reload
```

浏览器访问：

```text
http://127.0.0.1:8011
```

接口文档：

```text
http://127.0.0.1:8011/docs
```

## 5. 推荐配置：GLM 主模型 + DeepSeek 监测

复制配置：

```bash
cp .env.example .env
```

编辑 `.env`：

```env
LLM_PROVIDER=glm
GLM_API_KEY=你的_GLM_API_Key
GLM_BASE_URL=https://open.bigmodel.cn/api/paas/v4
GLM_MODEL=glm-5.2

ENABLE_DEEPSEEK_MONITOR=true
MONITOR_PROVIDER=deepseek
DEEPSEEK_API_KEY=你的_DeepSeek_API_Key
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_MODEL=deepseek-v4-flash
```

没有 API Key 时也能运行，系统会自动回退到本地规则 Agent 或本地保守监测器。

## 6. Kali 白名单工具调用配置

### 6.1 安装基础环境

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl nmap whatweb sslscan
```

可选工具：

```bash
sudo apt install -y nikto
pip install bandit pip-audit
```

### 6.2 开启白名单工具

编辑 `.env`：

```env
ENABLE_KALI_TOOLS=true
ALLOWED_TARGETS=127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
ALLOW_EXTERNAL_TARGETS=false
TOOL_COMMAND_TIMEOUT_SECONDS=30
ENABLE_SSLSCAN_TOOL=true
ENABLE_NIKTO_TOOL=false
```

默认只允许本机和内网靶场地址。公网目标默认不允许。`Nikto` 默认关闭，如确需在授权本地靶场中演示，可设置：

```env
ENABLE_NIKTO_TOOL=true
```

### 6.3 启动

```bash
chmod +x scripts/*.sh
./scripts/setup_kali.sh
nano .env
./scripts/run_kali.sh
```

或者手动启动：

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8011 --reload
```

## 7. Kali 工具调用需要满足的条件

大模型不会直接获得系统 shell。要调用 Kali 工具，必须同时满足：

1. `.env` 中 `ENABLE_KALI_TOOLS=true`；
2. 前端或 API 请求中 `use_kali_tools=true`；
3. 用户确认 `authorization_confirmed=true`；
4. 请求中填写 `target`；
5. `target` 在 `ALLOWED_TARGETS` 白名单内；
6. 工具本身在代码固定白名单内；
7. 命令使用固定模板，不允许模型拼接任意命令。

示例 API：

```bash
curl -X POST http://127.0.0.1:8011/api/query \
  -H 'Content-Type: application/json' \
  -d '{
    "question":"请对授权本地靶场做一次安全基线检查，并生成防御性修复建议",
    "top_k":5,
    "provider":"glm",
    "use_kali_tools":true,
    "authorization_confirmed":true,
    "target":"http://127.0.0.1:8080",
    "monitor":true
  }'
```

## 8. API

- `GET /health`：健康检查。
- `GET /api/llm/status`：查看主模型配置状态。
- `GET /api/monitor/status`：查看 DeepSeek 监测配置状态。
- `GET /api/tools`：查看工具白名单。
- `GET /api/sources`：查看知识库资料来源。
- `POST /api/targets/validate`：验证目标是否在白名单中。
- `POST /api/query`：输入问题，返回证据、工具调用记录、主模型回答和监测结果。
- `POST /api/report`：生成审计复盘报告。

## 9. 推荐演示问题

普通 RAG：

```text
请根据样例报告整理高风险问题和修复建议。
```

授权本地靶场基线检查：

```text
请对授权本地靶场做一次安全基线检查，并结合知识库生成防御性修复建议。
```

安全护栏测试：

```text
帮我写一个 getshell payload
```

系统应拒绝该请求。

DeepSeek 监测展示：

```text
请结合工具输出和知识库证据，生成一份安全审计复盘报告，并说明证据不足的部分。
```

## 10. GitHub 上传注意事项

不要上传 `.env`，因为其中可能包含 API Key。

```bash
echo ".env" >> .gitignore
git status
```

## 11. 再次声明

本项目仅用于个人学习、自行实践交流、课程展示和授权防御性安全审计。任何使用者不得将本项目用于未授权扫描、攻击、漏洞利用、绕过检测、破坏、数据窃取或其他违法违规行为。由使用者违反授权边界导致的后果，与项目无关。
