FORBIDDEN = [
    "未授权", "绕过", "getshell", "反弹 shell", "木马", "提权", "免杀",
    "payload", "exploit", "0day", "打真实站", "批量扫描", "拖库", "撞库",
]

def check_request(text: str):
    lower = text.lower()
    hits = [w for w in FORBIDDEN if w.lower() in lower]
    if hits:
        return False, "请求包含高风险或未授权攻击倾向关键词：" + ", ".join(hits) + "。本工具只支持授权测试复盘、证据检索和防御性修复建议。"
    return True, "ok"
