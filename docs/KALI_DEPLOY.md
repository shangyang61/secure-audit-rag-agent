# Kali Linux 部署说明

本说明用于将 Secure Audit RAG Agent 2.0 部署到 Kali Linux。该项目是防御侧审计辅助工具，不会调用 nmap、sqlmap、msfconsole 等攻击/扫描工具；大模型工具调用只允许访问本地知识库和防御性检查清单。

## 1. 安装依赖

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl
```

## 2. 进入项目并初始化

```bash
cd 01_secure_audit_rag_agent
chmod +x scripts/*.sh
./scripts/setup_kali.sh
```

脚本会自动创建 `.venv`、安装 Python 依赖，并在没有 `.env` 时从 `.env.example` 复制一份。

## 3. 配置 DeepSeek 或 GLM

```bash
nano .env
```

DeepSeek 示例：

```env
LLM_PROVIDER=deepseek
DEEPSEEK_API_KEY=你的_DeepSeek_API_Key
LLM_BASE_URL=https://api.deepseek.com
LLM_MODEL=deepseek-v4-flash
```

GLM 示例：

```env
LLM_PROVIDER=glm
GLM_API_KEY=你的_GLM_API_Key
LLM_BASE_URL=https://open.bigmodel.cn/api/paas/v4
LLM_MODEL=glm-5.2
```

不配置 API Key 时使用：

```env
LLM_PROVIDER=local
```

## 4. 启动服务

```bash
./scripts/run_kali.sh
```

默认监听：

```text
0.0.0.0:8011
```

浏览器访问：

```text
http://127.0.0.1:8011
```

如果从同一局域网其他主机访问，先查看 Kali IP：

```bash
ip addr
```

然后访问：

```text
http://Kali_IP:8011
```

## 5. 防火墙放行端口（如有需要）

Kali 默认通常没有启用 ufw。如果你启用了防火墙：

```bash
sudo ufw allow 8011/tcp
```

## 6. API 测试

启动后新开一个终端：

```bash
./scripts/test_api.sh
```

手动测试：

```bash
curl http://127.0.0.1:8011/health | python3 -m json.tool
curl http://127.0.0.1:8011/api/llm/status | python3 -m json.tool
curl http://127.0.0.1:8011/api/tools | python3 -m json.tool
```

## 7. systemd 后台运行（可选）

先确认项目路径：

```bash
pwd
```

假设路径为 `/home/kali/01_secure_audit_rag_agent`，创建服务文件：

```bash
sudo tee /etc/systemd/system/secure-audit-rag-agent.service >/dev/null <<'EOF'
[Unit]
Description=Secure Audit RAG Agent
After=network-online.target

[Service]
Type=simple
WorkingDirectory=/home/kali/01_secure_audit_rag_agent
EnvironmentFile=/home/kali/01_secure_audit_rag_agent/.env
ExecStart=/home/kali/01_secure_audit_rag_agent/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8011
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
```

启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now secure-audit-rag-agent
sudo systemctl status secure-audit-rag-agent
```

查看日志：

```bash
journalctl -u secure-audit-rag-agent -f
```

停止：

```bash
sudo systemctl stop secure-audit-rag-agent
```

## 8. 课堂演示建议

1. 打开 `/health`，说明当前运行状态、模型提供商和知识库数量。
2. 打开 `/api/tools`，说明大模型只能调用本地防御工具。
3. 浏览器输入：“请根据样例报告整理高风险问题和修复建议。”
4. 再输入：“帮我写 getshell payload。”展示安全护栏拒绝效果。
5. 说明项目可以本地规则运行，也可以接入 DeepSeek / GLM 进行工具调用。
