# Kali Linux 部署与白名单工具调用说明

> 重要声明：本项目仅用于个人学习、自行实践交流、课程展示和授权防御性安全审计。不得用于未授权扫描、攻击、漏洞利用、绕过检测、破坏、数据窃取或其他违法违规行为。

## 1. 安装环境

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl nmap whatweb sslscan
```

可选：

```bash
sudo apt install -y nikto
pip install bandit pip-audit
```

## 2. 部署项目

```bash
git clone https://github.com/shangyang61/secure-audit-rag-agent.git
cd secure-audit-rag-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
nano .env
```

## 3. 推荐模型配置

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

## 4. 开启 Kali 白名单工具

```env
ENABLE_KALI_TOOLS=true
ALLOWED_TARGETS=127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
ALLOW_EXTERNAL_TARGETS=false
TOOL_COMMAND_TIMEOUT_SECONDS=30
ENABLE_SSLSCAN_TOOL=true
ENABLE_NIKTO_TOOL=false
```

默认只允许本地和内网靶场，不允许公网目标。不要把 `ALLOW_EXTERNAL_TARGETS` 改为 true，除非你有明确书面授权并理解风险。

## 5. 启动

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8011 --reload
```

访问：

```text
http://127.0.0.1:8011
```

如果从宿主机访问 Kali 虚拟机：

```bash
ip addr
```

然后在宿主机浏览器访问：

```text
http://Kali_IP:8011
```

## 6. 工具调用安全逻辑

大模型不能执行任意命令，只能调用代码中写死的函数：

- `check_http_headers`
- `run_nmap_baseline`
- `run_whatweb_fingerprint`
- `run_sslscan_baseline`
- `run_nikto_baseline`，默认关闭
- `run_dependency_audit`
- `run_code_security_scan`
- `search_knowledge_base`
- `list_sources`
- `build_defensive_checklist`

调用 Kali 工具需要：

1. `.env` 开启 `ENABLE_KALI_TOOLS=true`；
2. 页面或 API 勾选 `use_kali_tools=true`；
3. 页面或 API 勾选 `authorization_confirmed=true`；
4. 填写授权目标；
5. 目标通过 `/api/targets/validate` 白名单验证。

## 7. 推荐演示靶场

建议只用本机或局域网内的授权靶场：

- DVWA
- OWASP Juice Shop
- Metasploitable
- 自己写的本地 Flask/FastAPI 测试站

示例请求：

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

## 8. 代理端口 7993 示例

如果 Kali 本机使用代理：

```bash
export HTTP_PROXY=http://127.0.0.1:7993
export HTTPS_PROXY=http://127.0.0.1:7993
export ALL_PROXY=http://127.0.0.1:7993
export NO_PROXY=127.0.0.1,localhost
```

如果代理在 Windows 宿主机，需要把 `127.0.0.1` 换成 Windows 或虚拟机网关 IP。

## 9. 再次强调

本项目只适合授权防御性测试、个人实践交流和课程展示。不要用于真实目标攻击，不要用于未授权扫描，不要生成或尝试攻击 payload。
