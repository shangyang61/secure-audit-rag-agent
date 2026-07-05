from typing import List, Dict

class PlannerAgent:
    name = "PlannerAgent"
    def run(self, question: str) -> str:
        return "将问题拆为三步：1) 明确审计目标；2) 检索证据；3) 归纳风险、影响与修复建议。"

class RetrievalAgent:
    name = "RetrievalAgent"
    def run(self, evidences: List[Dict]) -> str:
        if not evidences:
            return "未检索到足够证据，建议补充授权测试记录或安全报告。"
        return "已检索到 %d 条证据，来源包括：%s。" % (len(evidences), ", ".join(e["source"] for e in evidences))

class RiskAnalystAgent:
    name = "RiskAnalystAgent"
    def run(self, question: str, evidences: List[Dict]) -> str:
        joined = "\n".join(e["snippet"] for e in evidences)
        risk = []
        if "SQL" in joined.upper() or "注入" in joined:
            risk.append("输入校验与参数化查询不足，可能导致数据泄露或越权查询。")
        if "XSS" in joined.upper() or "跨站" in joined:
            risk.append("输出编码和内容安全策略不足，可能影响用户会话安全。")
        if "依赖" in joined or "CVE" in joined.upper():
            risk.append("第三方依赖版本滞后，可能引入已知漏洞。")
        if not risk:
            risk.append("证据显示存在一般性安全治理问题，需结合授权范围继续核查。")
        return "风险归纳：" + "；".join(risk)

class ReportWriterAgent:
    name = "ReportWriterAgent"
    def run(self, question: str, evidences: List[Dict], risk_text: str) -> str:
        fixes = [
            "确认测试对象与授权边界，只复盘已授权材料。",
            "为输入、鉴权、日志、依赖版本建立检查清单。",
            "对高风险问题制定修复责任人与复测时间。",
            "在报告中保留证据来源，便于复现与审阅。",
        ]
        ev_text = "\n".join([f"- {e['source']}：{e['snippet'][:120]}..." for e in evidences]) or "- 无"
        header = f"# 审计辅助结论\n\n## 问题\n{question}\n\n## 证据摘录\n{ev_text}\n\n## 风险分析\n{risk_text}\n\n## 修复建议\n"
        return header + "\n".join(f"{i+1}. {x}" for i, x in enumerate(fixes))
