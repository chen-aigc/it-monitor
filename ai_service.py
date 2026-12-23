# -*- coding: utf-8 -*-
"""
AI 运维助手 · 服务层
====================
职责：
    1. 日志脱敏（发送给大模型前，抹掉内网 IP / 库名 / 口令 / 邮箱）
    2. 调用大模型（OpenAI 兼容协议：DeepSeek / Kimi / 通义 / Ollama 通吃）
    3. 组装提示词（含滚动摘要，防止上下文无限增长）

安全边界（重要）：
    本模块**只负责把文本变文本**。
    返回的建议只渲染到页面上给人看，永远不解析成命令、不执行任何系统操作。
    这是「AI 只读」原则的代码级落点——想加「一键执行」之前，请先想清楚后果。
"""

import json
import re
import urllib.error
import urllib.request

DEFAULT_BASE_URL = "https://api.deepseek.com/v1"
DEFAULT_MODEL = "deepseek-chat"

# --------------------------------------------------------------------------
# 脱敏
# --------------------------------------------------------------------------
# 私网 / 保留网段：只保留前两段，后两段打码
_PRIVATE_IP = re.compile(
    r"\b(10|127|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.(\d{1,3})\.(\d{1,3})\b"
)
# 其他 IPv4：保留第一段
_PUBLIC_IP = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_PASSWORD = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*(\"[^\"]*\"|'[^']*'|\S+)"
)
_DBNAME = re.compile(r"(?i)\b(database|dbname|schema)\s*[=:]\s*[\w-]+")
_DSN = re.compile(r"(?i)(mysql|postgres|redis)://[^\s\"'<>]+")


def sanitize(text, max_len=6000, extra_words=None):
    """把日志里的敏感信息替换成占位符，并截断长度。

    extra_words: 额外要抹掉的词（如数据库名、库用户名），按字面量替换。
    返回 (脱敏后的文本, 是否发生过替换)
    """
    if not text:
        return "", False

    original = text
    text = str(text)

    # 顺序很重要：连接串 / 口令 先于 IP 和邮箱，否则会被拆碎导致匹配不到
    text = _DSN.sub("<数据库连接串>", text)
    text = _PASSWORD.sub(lambda m: "%s=<已隐藏>" % m.group(1), text)
    text = _DBNAME.sub(lambda m: "%s=<库名>" % m.group(1), text)

    # 私网 IP：192.168.1.50 -> 192.168.X.X
    text = _PRIVATE_IP.sub(lambda m: "%s.%s.X.X" % (m.group(1), m.group(2)), text)

    # 公网 IP：203.0.113.45 -> X.X.X.X
    def _mask_public(m):
        first = m.group(1)
        if first in ("10", "127", "172", "192", "0", "255"):
            return m.group(0)
        return "%s.X.X.X" % first

    text = _PUBLIC_IP.sub(_mask_public, text)
    text = _EMAIL.sub("<邮箱>", text)

    # 额外敏感词（库名、库用户名等）
    for word in (extra_words or []):
        if word and len(str(word)) >= 3:
            text = text.replace(str(word), "<已隐藏>")

    changed = text != original
    if len(text) > max_len:
        text = text[:max_len] + "\n...(日志过长，已截断)"
        changed = True
    return text, changed


# --------------------------------------------------------------------------
# 提示词
# --------------------------------------------------------------------------
SYSTEM_PROMPT = """你是一位有 10 年经验的资深运维工程师，擅长根据日志定位故障。

请始终遵循：
1. 只输出分析建议，**不要输出可直接复制执行的危险命令**（如 rm -rf、mkfs、dd、shutdown 等）；
   需要举例命令时，必须说明「这是验证用的只读命令」。
2. 不要编造日志里没有的信息；信息不足时明确说出「还需要确认什么」。
3. 用中文回答，面向一个刚入行的运维，避免堆砌术语。

输出结构固定为四段（用 markdown 小标题）：
### 可能原因（按可能性从高到低，最多 3 条）
### 如何验证（只读命令或检查点）
### 处理建议
### 还需要补充的信息（若无则写「无明显缺失」）
"""


def build_messages(log_text, context=None, digest=None, device=None):
    """组装发给模型的消息列表。"""
    parts = []
    if device:
        parts.append("【相关设备】%s" % device)
    if digest:
        parts.append("【历史故障摘要】（供参考，不要照抄）\n%s" % digest)
    if context:
        parts.append("【补充背景】%s" % context)
    parts.append("【待分析日志】\n```\n%s\n```" % log_text)

    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "\n\n".join(parts)},
    ]


# --------------------------------------------------------------------------
# 调用模型（OpenAI 兼容协议）
# --------------------------------------------------------------------------
class AIError(Exception):
    pass


def chat(messages, base_url=None, api_key=None, model=None,
         timeout=45, max_tokens=900, temperature=0.3):
    """调用 /chat/completions。

    任何异常都抛 AIError，调用方负责转成 JSON 返回，不影响主服务。
    """
    base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
    model = model or DEFAULT_MODEL
    if not api_key:
        raise AIError("未配置 API Key")

    url = base_url + "/chat/completions"
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer " + api_key)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(400).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        raise AIError("模型接口返回 %s：%s" % (exc.code, detail[:300]))
    except urllib.error.URLError as exc:
        raise AIError("无法连接模型服务：%s" % exc.reason)
    except Exception as exc:  # noqa: BLE001
        raise AIError("调用模型失败：%r" % (exc,))

    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise AIError("模型返回格式异常：%s" % json.dumps(data, ensure_ascii=False)[:300])

    usage = data.get("usage") or {}
    return {
        "content": content.strip(),
        "model": data.get("model") or model,
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }
