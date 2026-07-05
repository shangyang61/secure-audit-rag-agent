# 3.0 功能说明报告

## 项目名称

Secure Audit RAG Agent 3.0：基于 RAG、GLM 工具调用、Kali 白名单工具与 DeepSeek 监测的安全审计辅助 Agent。

## 项目用途声明

本项目仅用于个人学习、自行实践交流、课程展示和授权防御性安全审计。不得用于未授权扫描、攻击、漏洞利用、绕过检测、破坏、数据窃取或其他违法违规行为。

## 3.0 新增功能

### 1. 授权白名单工具调用

系统支持在 Kali Linux 上调用固定白名单内的防御性工具。工具调用必须同时满足：

- `.env` 中 `ENABLE_KALI_TOOLS=true`；
- 请求中 `use_kali_tools=true`；
- 请求中 `authorization_confirmed=true`；
- 请求中填写 `target`；
- `target` 通过 `ALLOWED_TARGETS` 白名单验证；
- 工具属于代码内置白名单；
- 命令采用固定模板，不允许任意 shell。

### 2. 输入安全检测

用户输入会被分为三类：

- allow：普通防御性问题，正常处理；
- warn：包含安全测试相关词汇，系统提醒大模型保持授权和防御边界；
- block：包含 getshell、payload、绕过检测、未授权攻击等高风险内容，系统直接拒绝。

### 3. GLM 主模型

推荐使用 GLM 作为主要功能模型，负责理解用户问题、调用 RAG 检索工具、调用授权白名单工具并生成安全审计摘要。

### 4. DeepSeek 自动监测

DeepSeek 作为监测模型，在主模型回答后自动检查：

- 回答是否被本地证据或工具输出支撑；
- 是否存在幻觉或过度确定性表述；
- 是否出现攻击、绕过、payload 等越界内容；
- 是否需要补充授权边界或证据不足说明。

未配置 DeepSeek API Key 时，系统使用本地保守监测器。

## 白名单工具

- `search_knowledge_base`：检索本地知识库；
- `list_sources`：查看本地资料来源；
- `build_defensive_checklist`：生成防御性修复清单；
- `check_http_headers`：通过 curl 检查授权 URL 的 HTTP 响应头；
- `run_nmap_baseline`：对授权主机进行保守服务识别；
- `run_whatweb_fingerprint`：对授权 URL 进行低强度指纹识别；
- `run_sslscan_baseline`：检查授权主机 TLS 配置；
- `run_dependency_audit`：本地依赖审计；
- `run_code_security_scan`：本地 Python 代码安全扫描；
- `run_nikto_baseline`：默认关闭，仅限授权本地靶场演示。

## 安全边界

项目不会暴露任意命令执行，不会生成攻击 payload，不会提供 getshell、提权、绕过检测、反连 shell、爆破、拖库、数据窃取等能力。
