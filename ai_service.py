# -*- coding: utf-8 -*-
"""
AI 运维助手 · 服务层
====================
职责：
    1. 日志脱敏（发送给大模型前，抹掉 IP / 库名 / 口令 / 邮箱 / API Key）
    2. 调用大模型（OpenAI 兼容协议：DeepSeek / Kimi / 通义 / Ollama 通吃）
    3. 组装提示词（含滚动摘要，防止上下文无限增长）

安全边界（重要）：
    本模块**只负责把文本变文本**。
    返回的建议只渲染到页面上给人看，永远不解析成命令、不执行任何系统操作。
    这是「AI 只读」原则的代码级落点——想加「一键执行」之前，请先想清楚后果。

脱敏为什么这么写（2026-12-27 加固）：
    旧正则踩了四个坑，全部由单测钉住：
      1) 10.x / 127.x 只匹配三段 → 输出「10.1.X.X.3」，最后一段漏了；
      2) 公网 IP 按「首段在排除名单就跳过」→ 172.15.x.x、192.31.x.x 完全不打码；
      3) JSON 写法 `"password": "..."` 关键词后隔着引号，匹配不到；
      4) 裸 `sk-...` / `Authorization: Bearer ...` / IPv6 完全没覆盖。
    现在用「一个 IPv4 正则 + 按数值判断私网/公网」替代两条互相打架的正则，
    并补上 IPv6、Bearer、常见 Key 前缀与 JSON 引号键。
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
# 统一匹配四段 IPv4，再按数值判断私网/公网（旧版两条正则打架，10.x 会漏最后一段）
_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
# IPv6（完整 8 段 / 各种 :: 压缩写法）；至少含 :: 或多段，避免误伤 HH:MM:SS 时间戳
_IPV6 = re.compile(
    r"(?<![\w:])("
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,7}:|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|"
    r"[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|"
    r":(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
    r")(?![\w:])"
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
# 键名允许带 JSON 引号（旧版对 {"password": "x"} 完全不匹配）
_PASSWORD = re.compile(
    r"(?i)([\"']?(?:password|passwd|pwd|secret|token|api[_-]?key)[\"']?\s*[=:]\s*)"
    r"(\"[^\"]*\"|'[^']*'|\S+)"
)
_DBNAME = re.compile(
    r"(?i)(\b[\"']?(?:database|dbname|schema)[\"']?\s*[=:]\s*)([\"']?[\w-]+[\"']?)"
)
_DSN = re.compile(r"(?i)(mysql|postgres|redis)://[^\s\"'<>]+")
# Authorization 头 / 裸 Key（旧版只认「关键字=值」，裸 sk- 与 Bearer 会原样发出去）
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_RAW_KEY = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)


def _mask_ipv4(m):
    """私网 / 保留网段保留前两段，其余打码；公网整段打码。

    保留前两段而不是首段：10/172/192 只留首段信息量太低，留前两段仍能看出「同一网段」。
    """
    a, b, c, d = (int(x) for x in m.groups())
    if any(x > 255 for x in (a, b, c, d)):
        return m.group(0)          # 不是合法 IPv4（如版本号 1.2.3.999），不乱改
    private = (
        a == 10 or a == 127
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 169 and b == 254)      # link-local
        or (a == 100 and 64 <= b <= 127)  # CGNAT
    )
    if private:
        return "%d.%d.X.X" % (a, b)
    return "X.X.X.X"


def sanitize(text, max_len=6000, extra_words=None):
    """把日志里的敏感信息替换成占位符，并截断长度。

    extra_words: 额外要抹掉的词（如数据库名、库用户名），按字面量替换。
    返回 (脱敏后的文本, 是否发生过替换)
    """
    if not text:
        return "", False

    original = text
    text = str(text)

    # 顺序很重要：连接串 / 口令 / Key 先于 IP 和邮箱，否则会被拆碎导致匹配不到
    text = _DSN.sub("<数据库连接串>", text)
    text = _PASSWORD.sub(lambda m: m.group(1) + "<已隐藏>", text)
    text = _DBNAME.sub(lambda m: m.group(1) + "<库名>", text)
    text = _BEARER.sub(lambda m: m.group(1) + "<已隐藏>", text)
    text = _RAW_KEY.sub("<API Key>", text)

    text = _IPV4.sub(_mask_ipv4, text)
    text = _IPV6.sub("<IPv6>", text)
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
