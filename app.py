# -*- coding: utf-8 -*-
"""
IT 资产监控台 · 后端（加固版）
================================
相对原版的变化：
  1. 密钥/密码/Webhook 全部走环境变量（支持同目录 .env），不再硬编码
  2. SECRET_KEY 缺省时自动生成并持久化到 .flask_secret（0600），不会静默用公开默认值
  3. 默认只监听 127.0.0.1:5000，由 Nginx 反代对外；需要直连时改 HOST 环境变量
  4. 新增 /health 健康检查（给 Nginx / 监控系统探活用）
  5. 巡检并发化（ThreadPoolExecutor），设备多时不至于一轮跑几分钟
  6. 数据库密码等配置缺失时给出明确报错，而不是连不上干瞪眼
  7. ProxyFix：反代后仍能拿到真实客户端 IP（登录锁定按真实 IP 算）
  8. CORS 默认关闭（同源访问），只有显式设置 CORS_ORIGINS 才启用

环境变量（都可用同目录 .env 文件提供）：
  SECRET_KEY          Flask session 密钥，不设则自动生成
  DB_HOST             默认 localhost
  DB_USER             默认 app_db
  DB_PASSWORD         必填
  DB_NAME             默认 app_db
  DINGTALK_WEBHOOK    钉钉机器人地址，不设则不告警
  HOST                默认 127.0.0.1
  PORT                默认 5000
  TRUST_PROXY         设为 1 时启用 ProxyFix（在 Nginx 后面时要开）
  CORS_ORIGINS        逗号分隔，设了才启用 CORS
  ENABLE_SCHEDULER    默认 1，设 0 关闭定时巡检（多进程部署时只让一个进程开）
"""

import hmac
import ipaddress
import logging
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from urllib.parse import urlparse

import pymysql
import requests
from apscheduler.schedulers.background import BackgroundScheduler
from flask import Flask, g, jsonify, render_template, request, session
import ai_service
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("it-monitor")


# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------
def load_dotenv(path):
    """极简 .env 解析：KEY=VALUE，忽略空行和 # 注释，已存在的环境变量优先。"""
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            os.environ.setdefault(key, val)


load_dotenv(os.path.join(BASE_DIR, ".env"))


def env(name, default=None):
    val = os.environ.get(name, default)
    return val if val not in ("", None) else default


def load_secret_key():
    """优先环境变量；其次 .flask_secret 文件；都没有就生成一份。"""
    key = env("SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE_DIR, ".flask_secret")
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            existing = fh.read().strip()
            if existing:
                return existing
    new_key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(new_key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    log.warning("未设置 SECRET_KEY，已生成并保存到 %s（请勿提交到仓库）", path)
    return new_key


DB_CONFIG = {
    "host": env("DB_HOST", "localhost"),
    "user": env("DB_USER", "app_db"),
    "password": env("DB_PASSWORD"),
    "database": env("DB_NAME", "app_db"),
    "charset": "utf8mb4",
    "autocommit": False,
}

if not DB_CONFIG["password"]:
    raise RuntimeError(
        "缺少数据库密码：请设置环境变量 DB_PASSWORD，"
        "或在 %s 里写一行 DB_PASSWORD=你的密码" % os.path.join(BASE_DIR, ".env")
    )

WEBHOOK_URL = env("DINGTALK_WEBHOOK", "")
# 备用告警渠道（主渠道重试全失败时用；可为空）
FALLBACK_WEBHOOK = env("FALLBACK_WEBHOOK", "")
# 主渠道、备用渠道各重试几次（含首次共 1+N 次）
ALERT_RETRY_TIMES = int(env("ALERT_RETRY_TIMES", "2"))
# 告警落盘队列：两条渠道都失败时先存盘，等网络恢复补发，不丢告警
ALERT_BACKLOG_FILE = env("ALERT_BACKLOG_FILE",
                         os.path.join(BASE_DIR, "alerts_backlog.jsonl"))
ALERT_BACKLOG_MAX = int(env("ALERT_BACKLOG_MAX", "500"))
HOST = env("HOST", "127.0.0.1")
PORT = int(env("PORT", "5000"))
TRUST_PROXY = env("TRUST_PROXY", "1") == "1"
# 上了 HTTPS 之后一定要设成 1：否则 Cookie 没有 Secure 标记，
# 浏览器可能在明文请求里带上它（安全整改 D3 的代码侧）
COOKIE_SECURE = env("COOKIE_SECURE", "0") == "1"
ENABLE_SCHEDULER = env("ENABLE_SCHEDULER", "1") == "1"
CORS_ORIGINS = [o.strip() for o in env("CORS_ORIGINS", "").split(",") if o.strip()]

# ---- 内网探针（部署在客户内网的小 Agent 上报数据用）
PROBE_TOKEN = env("PROBE_TOKEN", "")
PROBE_FRESH_SECONDS = int(env("PROBE_FRESH_SECONDS", "180"))

# ---- 指标与自监控（2026-12-06 加）
# METRICS_TOKEN 为空时 /metrics 只允许本机访问（Prometheus 同机抓取即可）
METRICS_TOKEN = env("METRICS_TOKEN", "")
# 多久没巡检就算「停摆」（秒）；自检任务每 5 分钟跑一次
SCAN_STALE_SECONDS = int(env("SCAN_STALE_SECONDS", "300"))
# 同一设备「离线告警」的冷却时间（秒）：抖动时避免刷屏
ALERT_COOLDOWN_SECONDS = int(env("ALERT_COOLDOWN_SECONDS", "600"))

# --------------------------------------------------------------------------
# 指标（Prometheus 文本格式，手写不引库）
# --------------------------------------------------------------------------
_METRICS = {
    "scan_total": 0,
    "scan_errors_total": 0,
    "scan_duration_seconds": 0.0,
    "last_scan_ts": 0.0,
    "devices_online": 0,
    "devices_offline": 0,
    "alerts_sent_total": 0,
    "alerts_failed_total": 0,
    "ai_diagnoses_total": 0,
}
_METRICS_LOCK = threading.Lock()
_PROCESS_START = time.time()
_self_check_state = {"stale": None}   # 记住上次状态，避免每 5 分钟重复告警
_alert_state = {}                         # device_id -> 上次告警时间（冷却用）


def metric_add(key, delta=1):
    with _METRICS_LOCK:
        _METRICS[key] = _METRICS.get(key, 0) + delta


def metric_set(key, value):
    with _METRICS_LOCK:
        _METRICS[key] = value


def metrics_snapshot():
    with _METRICS_LOCK:
        return dict(_METRICS)


def scan_is_stale(now=None):
    """多久没巡检算停摆。返回 (是否停摆, 距上次巡检秒数)。"""
    now = time.time() if now is None else now
    snap = metrics_snapshot()
    last = snap.get("last_scan_ts") or 0.0
    if last <= 0:
        return True, float("inf")
    age = now - last
    return age > SCAN_STALE_SECONDS, age


def metrics_text():
    """Prometheus 文本格式。手写的原因：只暴露十来个指标，引 prometheus_client 不值当。"""
    snap = metrics_snapshot()
    stale, age = scan_is_stale()
    lines = [
        "# HELP it_monitor_scan_total 巡检轮次总数",
        "# TYPE it_monitor_scan_total counter",
        "it_monitor_scan_total %d" % snap["scan_total"],
        "# HELP it_monitor_scan_errors_total 巡检异常次数",
        "# TYPE it_monitor_scan_errors_total counter",
        "it_monitor_scan_errors_total %d" % snap["scan_errors_total"],
        "# HELP it_monitor_scan_skipped_total 抢不到巡检锁而跳过的轮次（多副本）",
        "# TYPE it_monitor_scan_skipped_total counter",
        "it_monitor_scan_skipped_total %d" % snap.get("scan_skipped_total", 0),
        "# HELP it_monitor_scan_duration_seconds 最近一轮巡检耗时",
        "# TYPE it_monitor_scan_duration_seconds gauge",
        "it_monitor_scan_duration_seconds %.3f" % snap["scan_duration_seconds"],
        "# HELP it_monitor_last_scan_timestamp_seconds 最近一轮巡检完成时间",
        "# TYPE it_monitor_last_scan_timestamp_seconds gauge",
        "it_monitor_last_scan_timestamp_seconds %.0f" % snap["last_scan_ts"],
        "# HELP it_monitor_scan_stale 是否超过阈值未巡检（1=停摆）",
        "# TYPE it_monitor_scan_stale gauge",
        "it_monitor_scan_stale %d" % (1 if stale else 0),
        "# HELP it_monitor_scan_age_seconds 距上次巡检秒数（从没跑过时无样本）",
        "# TYPE it_monitor_scan_age_seconds gauge",
        "it_monitor_scan_age_seconds %.0f" % age,
        "# HELP it_monitor_devices 设备数量（按状态）",
        "# TYPE it_monitor_devices gauge",
        'it_monitor_devices{status="online"} %d' % snap["devices_online"],
        'it_monitor_devices{status="offline"} %d' % snap["devices_offline"],
        "# HELP it_monitor_alerts_total 告警发送次数（按结果）",
        "# TYPE it_monitor_alerts_total counter",
        'it_monitor_alerts_total{result="sent"} %d' % snap["alerts_sent_total"],
        'it_monitor_alerts_total{result="failed"} %d' % snap["alerts_failed_total"],
        'it_monitor_alerts_total{result="fallback"} %d' % snap.get("alerts_fallback_total", 0),
        'it_monitor_alerts_total{result="dropped"} %d' % snap.get("alerts_dropped_total", 0),
        "# HELP it_monitor_alert_backlog_size 告警落盘积压条数（长期>0 = 渠道一直不通）",
        "# TYPE it_monitor_alert_backlog_size gauge",
        "it_monitor_alert_backlog_size %d" % snap.get("alert_backlog_size", 0),
        "# HELP it_monitor_alerts_suppressed_total 被冷却抑制的重复告警数",
        "# TYPE it_monitor_alerts_suppressed_total counter",
        "it_monitor_alerts_suppressed_total %d" % snap.get("alerts_suppressed_total", 0),
        "# HELP it_monitor_db_reconnects_total 数据库断连后自动重建连接次数",
        "# TYPE it_monitor_db_reconnects_total counter",
        "it_monitor_db_reconnects_total %d" % snap.get("db_reconnects_total", 0),
        "# HELP it_monitor_scan_stale_flag 自检判定（1=判定过停摆）",
        "# TYPE it_monitor_scan_stale_flag gauge",
        "it_monitor_scan_stale_flag %d" % snap.get("scan_stale_flag", 0),
        "# HELP it_monitor_ai_diagnoses_total AI 诊断次数",
        "# TYPE it_monitor_ai_diagnoses_total counter",
        "it_monitor_ai_diagnoses_total %d" % snap["ai_diagnoses_total"],
        "# HELP it_monitor_uptime_seconds 进程运行时长",
        "# TYPE it_monitor_uptime_seconds gauge",
        "it_monitor_uptime_seconds %.0f" % (time.time() - _PROCESS_START),
    ]
    return "\n".join(lines) + "\n"


def _metrics_allowed():
    """默认只允许本机；配了 METRICS_TOKEN 则允许带 token 的外部抓取。"""
    if request.remote_addr in ("127.0.0.1", "::1", None):
        return True
    if not METRICS_TOKEN:
        return False
    # 只认请求头：查询串里的 token 会进 Nginx access log / 浏览器历史
    got = request.headers.get("X-Metrics-Token") or ""
    return bool(got) and hmac.compare_digest(got, METRICS_TOKEN)


SELF_CHECK_INTERVAL_MIN = int(env("SELF_CHECK_INTERVAL_MIN", "5"))

# ---- AI 诊断（模型配置存数据库，支持后台热切换，无需重启）
def _cfg_get(key, default=""):
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT config_value FROM sys_config WHERE config_key=%s", (key,))
                row = cur.fetchone()
                return row[0] if row else default
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return default


def _cfg_set(key, value):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE config_value=VALUES(config_value)",
                (key, str(value)),
            )
        conn.commit()
    finally:
        conn.close()


def _env_file_path():
    return os.path.join(BASE_DIR, ".env")


def save_ai_api_key(value):
    """把模型 Key 写进 .env（0600）。

    为什么写文件而不是写数据库：
        写库 = 明文躺在数据库和备份里，拖库即泄露；
        写 .env 则和「数据库密码」同一个信任边界，且不用引入加密依赖。
    """
    # 去掉换行：Key 写进 .env 是一行一个键，换行会注入其它环境变量
    value = (value or "").strip().replace("\r", "").replace("\n", "")
    os.environ["AI_API_KEY"] = value

    path = _env_file_path()
    lines = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()

    hit = False
    for i, line in enumerate(lines):
        if line.strip().startswith("AI_API_KEY="):
            lines[i] = "AI_API_KEY=" + value
            hit = True
    if not hit:
        lines.append("AI_API_KEY=" + value)

    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    log.info("AI API Key 已写入 .env（权限 0600，不进数据库）")


def _validate_ai_base_url(url):
    """校验后台填写的模型接口地址：只允许 http(s)，拒绝云元数据 / 链路本地地址。

    为什么要拦：这个地址是服务端主动去请求的（SSRF 面）。管理员虽可信，
    但填成 http://169.254.169.254/... 就会让服务器替人去读云主机的元数据/内网服务。
    本地 Ollama（127.0.0.1 / localhost）是正常用法，保留放行。
    """
    url = (url or "").strip()
    if not url or len(url) > 300:
        return False, "接口地址不合法"
    try:
        u = urlparse(url)
    except Exception:  # noqa: BLE001
        return False, "接口地址不合法"
    if u.scheme not in ("http", "https") or not u.hostname:
        return False, "接口地址必须以 http:// 或 https:// 开头"
    host = u.hostname.lower().strip("[]")
    if host == "metadata.google.internal" or host.endswith(".internal"):
        return False, "接口地址不允许指向云元数据 / 内网保留域名"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_link_local or ip.is_multicast or ip.is_unspecified):
        return False, "接口地址不允许指向链路本地 / 组播 / 未指定地址"
    return True, ""


def migrate_ai_key_from_db():
    """历史明文 Key：从 sys_config 迁到 .env，然后删掉库中那一行。"""
    try:
        legacy = _cfg_raw("ai_api_key")
    except Exception as exc:  # noqa: BLE001
        log.warning("检查历史 AI Key 失败（跳过迁移）：%s", exc)
        return False
    if not legacy:
        return False
    save_ai_api_key(legacy)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM sys_config WHERE config_key = 'ai_api_key'")
        conn.commit()
    finally:
        conn.close()
    log.warning("已把数据库里的 AI Key 迁到 .env 并删除库中明文（安全整改 D2）")
    return True


def ai_settings():
    """优先级：.env 的 AI_API_KEY > 历史库值（迁移前的兜底）；其它项仍库优先。"""
    key = env("AI_API_KEY", "") or _cfg_get("ai_api_key", "")
    return {
        "enabled": _cfg_get("ai_enabled", env("AI_ENABLED", "0")) == "1",
        "base_url": _cfg_get("ai_base_url", env("AI_BASE_URL", ai_service.DEFAULT_BASE_URL)),
        "model": _cfg_get("ai_model", env("AI_MODEL", ai_service.DEFAULT_MODEL)),
        "api_key": key,
    }


def latest_digest():
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT summary FROM ai_digests ORDER BY digest_date DESC LIMIT 1")
                row = cur.fetchone()
                return row[0] if row else None
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return None


def save_diagnosis(excerpt, advice, model, masked):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO ai_diagnoses (log_excerpt, advice, model, masked) "
                "VALUES (%s, %s, %s, %s)",
                (excerpt, advice, model, 1 if masked else 0),
            )
        conn.commit()
    finally:
        conn.close()


def build_daily_digest():
    """把最近 24 小时的诊断压成一条摘要（滚动摘要，防止上下文无限增长）。"""
    cfg = ai_settings()
    if not cfg["enabled"] or not cfg["api_key"]:
        log.info("AI 未启用，跳过每日摘要")
        return
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT log_excerpt, advice FROM ai_diagnoses "
                "WHERE created_at >= NOW() - INTERVAL 1 DAY ORDER BY id DESC LIMIT 30"
            )
            rows = cur.fetchall()
    finally:
        conn.close()
    if not rows:
        log.info("昨日无诊断记录，跳过摘要")
        return

    joined = []
    for i, (q, a) in enumerate(rows, 1):
        joined.append("【%d】日志片段：%s\n结论：%s" % (i, (q or "")[:300], (a or "")[:300]))
    text = "\n\n".join(joined)[:6000]

    messages = [
        {"role": "system",
         "content": "你在做运维故障的每日归档。请把下面多条诊断压缩成 200 字以内的摘要，"
                    "只保留：故障类型、根本原因、处理方式。不要编造，不要输出命令。"},
        {"role": "user", "content": text},
    ]
    try:
        result = ai_service.chat(messages, base_url=cfg["base_url"],
                                 api_key=cfg["api_key"], model=cfg["model"],
                                 max_tokens=400, timeout=90)
    except ai_service.AIError as exc:
        log.warning("生成每日摘要失败：%s", exc)
        return

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO ai_digests (digest_date, summary) VALUES (CURDATE(), %s) "
                "ON DUPLICATE KEY UPDATE summary=VALUES(summary)",
                (result["content"],),
            )
        conn.commit()
    finally:
        conn.close()
    log.info("每日摘要已生成（%d 条诊断）", len(rows))


app = Flask(__name__)
app.secret_key = load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    JSON_AS_ASCII=False,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

if TRUST_PROXY:
    # 在 Nginx 后面时，把 X-Forwarded-For / Proto 还原成真实值。
    # 不开 x_host：Host 用来做 CSRF 同源判断，不应信任客户端可透传的 X-Forwarded-Host
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

if CORS_ORIGINS:
    from flask_cors import CORS

    CORS(app, supports_credentials=True, origins=CORS_ORIGINS)
    log.info("CORS 已启用，允许来源：%s", CORS_ORIGINS)
else:
    log.info("CORS 未启用（默认同源访问，推荐）")

failed_attempts = {}
LOCKOUT_TIME = 300
MAX_ATTEMPTS = 5

if not COOKIE_SECURE:
    log.warning("COOKIE_SECURE 未开启：Cookie 没有 Secure 标记；线上 HTTPS 环境请在 .env 设 COOKIE_SECURE=1")

# ---- 巡检冷却：同一 IP 两次 /scan 的最小间隔（秒）
SCAN_COOLDOWN = int(env("SCAN_COOLDOWN_SECONDS", "10"))
_last_scan = {}
_scan_lock = threading.Lock()


# --------------------------------------------------------------------------
# 安全防线：CSRF（同源校验）
# --------------------------------------------------------------------------
_CSRF_EXEMPT_PATHS = {"/api/probe/report"}   # 探针用 X-Probe-Token 鉴权，不依赖 Cookie


def _host_only(value):
    """把 http://1.2.3.4:5000/xx 或 1.2.3.4:5000 归一成 1.2.3.4。"""
    if not value:
        return ""
    if "//" in value:
        value = value.split("//", 1)[1]
    return value.split("/", 1)[0].split(":", 1)[0].strip().lower()


_MUST_CHANGE_ALLOWED = {
    "/login", "/logout", "/api/change_password", "/health", "/metrics",
    "/login.html", "/login_page", "/static",
}


@app.before_request
def must_change_guard():
    """首次登录必须改密：只放行「改密 / 登出 / 健康检查 / 指标」，其余 403。

    为什么要拦在服务端而不是前端跳转：
        前端可以被绕过（直接 curl 接口），改密强制必须由服务端保证。
    """
    if not session.get("must_change"):
        return None
    path = request.path
    if path in _MUST_CHANGE_ALLOWED or path.startswith("/api/change_password"):
        return None
    if path == "/" or path == "/index.html":
        return None          # 页面本身放行，前端据此弹出改密框
    return jsonify({"status": "error",
                    "msg": "首次登录必须修改密码后才能使用", "must_change": True}), 403


@app.before_request
def csrf_guard():
    """对写操作做同源校验，防止第三方页面借登录态发请求。

    2026-12-27 加固：以前「没有 Origin/Referer 就直接放行」，属于默认放行；
    现在要求：要么 Origin/Referer 同源，要么带 X-Requested-With: XMLHttpRequest。
    跨站表单 / <img> 无法设置自定义请求头（会触发 CORS 预检并被拦截），
    而自家的网页 / App（同源 fetch）统一带这个头，所以既挡住 CSRF 又不误伤。
    """
    if request.path in _CSRF_EXEMPT_PATHS:
        return None
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    source = request.headers.get("Origin") or request.headers.get("Referer") or ""
    if source and _host_only(source) == _host_only(request.host):
        return None
    if not source and request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return None
    if source:
        log.warning("CSRF 拦截：source=%s host=%s path=%s",
                    source, request.host, request.path)
    else:
        log.warning("CSRF 拦截：缺少 Origin/Referer 且未带 X-Requested-With path=%s", request.path)
    return jsonify({"status": "error", "msg": "非法来源请求"}), 403


def client_ip():
    return request.remote_addr or "unknown"


# --------------------------------------------------------------------------
# 操作审计（D17）：所有登录后的写操作留痕，供「谁在什么时候删了设备」追查
# --------------------------------------------------------------------------
_AUDIT_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_AUDIT_SKIP_PATHS = {"/login", "/logout", "/api/probe/report"}
_AUDIT_ACTIONS = {
    ("POST", "/add"): "新增设备",
    ("POST", "/scan"): "手动巡检",
    ("POST", "/api/change_password"): "修改密码",
    ("POST", "/api/ai/config"): "修改 AI 配置",
    ("POST", "/api/ai/diagnose"): "AI 诊断",
}
_AUDIT_SECRET_HINTS = ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "key")


def _audit_action(method, path):
    """给写操作起一个人能看懂的名字。未知路径退回「METHOD path」。"""
    if method == "POST" and path.startswith("/delete/"):
        return "删除设备"
    return _AUDIT_ACTIONS.get((method, path), "%s %s" % (method, path))


def _audit_safe_kv(data):
    """把表单/JSON 字段压成一行摘要；口令、Key、Token 一律只留 *** 不打码值。

    为什么要单独写：审计表是给以后查「谁干了什么」用的，不能变成第二份
    明文密码 / API Key 存放处，所以这里按字段名拦，不依赖业务代码自觉。
    """
    parts = []
    for k, v in (data or {}).items():
        key = str(k)
        low = key.lower()
        if any(h in low for h in _AUDIT_SECRET_HINTS):
            parts.append("%s=***" % key)
            continue
        s = str(v if v is not None else "").replace("\n", " ").replace("\r", " ").strip()
        if len(s) > 60:
            s = s[:60] + "…"
        parts.append("%s=%s" % (key, s))
    return ", ".join(parts)[:480]


def _audit_detail(method, path):
    """从请求里取「安全的摘要」：不存密码/Key，AI 日志只存长度不存正文。"""
    try:
        if path == "/api/ai/diagnose":
            data = request.get_json(silent=True) or {}
            parts = []
            if data.get("device"):
                parts.append("device=%s" % str(data.get("device"))[:60])
            if data.get("log"):
                parts.append("log_len=%d" % len(str(data.get("log"))))
            if data.get("context"):
                parts.append("context_len=%d" % len(str(data.get("context"))))
            return ", ".join(parts)[:480]
        if path == "/api/ai/config":
            data = request.get_json(silent=True) or {}
            parts = []
            for k in ("enabled", "base_url", "model"):
                if k in data:
                    parts.append("%s=%s" % (k, str(data.get(k))[:80]))
            if data.get("api_key"):
                parts.append("api_key=***")
            return ", ".join(parts)[:480]
        if path.startswith("/delete/"):
            vid = (request.view_args or {}).get("device_id", "")
            return "id=%s" % vid
        if path == "/api/change_password":
            return "修改管理员密码"
        if path == "/scan":
            return "手动触发巡检"
        if request.form:
            return _audit_safe_kv(request.form.to_dict())
        data = request.get_json(silent=True) or {}
        if isinstance(data, dict):
            return _audit_safe_kv(data)
    except Exception as exc:  # noqa: BLE001
        log.debug("审计摘要生成失败（忽略）：%s", exc)
    return ""


def _write_audit(operator, method, path, action, detail, status_code, ok, ip, duration_ms):
    """落一条审计记录；失败只记日志，绝不影响业务响应。"""
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO op_audit (operator, method, path, action, detail, "
                    "status_code, ok, ip, duration_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (operator, method, path[:200], action[:64], detail[:500],
                     int(status_code), 1 if ok else 0, ip[:64], int(duration_ms)),
                )
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        log.warning("写操作审计失败（忽略，不影响业务）：%s", exc)


@app.before_request
def audit_before():
    """记下操作人与开始时间：改密视图会清 session，所以必须在进视图前抓。"""
    if request.method in _AUDIT_METHODS:
        g._audit_start = time.time()
        g._audit_actor = "admin" if session.get("logged_in") else None


@app.after_request
def audit_after(response):
    """所有登录后的写操作落一条 op_audit（排除登录/登出/探针上报）。"""
    actor = getattr(g, "_audit_actor", None)
    if not actor or request.method not in _AUDIT_METHODS or request.path in _AUDIT_SKIP_PATHS:
        return response
    try:
        action = _audit_action(request.method, request.path)
        ok = response.status_code < 400
        try:
            body = response.get_json(silent=True)
            if isinstance(body, dict) and body.get("status") == "error":
                ok = False
        except Exception:  # noqa: BLE001
            pass
        detail = _audit_detail(request.method, request.path)
        dur = int((time.time() - getattr(g, "_audit_start", time.time())) * 1000)
        _write_audit(actor, request.method, request.path, action, detail,
                     response.status_code, ok, client_ip(), dur)
    except Exception as exc:  # noqa: BLE001
        log.warning("操作审计异常（忽略，不影响业务）：%s", exc)
    return response


@app.after_request
def security_headers(response):
    """兜底安全响应头。

    线上完整安全头（HSTS / CSP 等）由 Nginx 统一添加，CSP 以 Nginx 配置为准；
    这里补 Permissions-Policy，这样直接起 Flask 时也带这一项。
    """
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    )
    return response


# --------------------------------------------------------------------------
# 数据库
# --------------------------------------------------------------------------
_DB_LOCAL = threading.local()


class _PooledConnection:
    """线程本地复用的连接包装。

    为什么 close() 什么都不做：
        现有代码到处是 `finally: conn.close()`。如果真关，就等于没复用；
        这里把 close 变成「还给线程本地」，调用方代码一行都不用改。

    为什么每次取连接都 ping(reconnect=True)：
        数据库重启/连接超时后，复用到的可能是死连接；
        ping 失败会自动重连一次（D8）。
    """

    __slots__ = ("_raw",)

    def __init__(self, raw):
        self._raw = raw

    def cursor(self, *args, **kwargs):
        return self._raw.cursor(*args, **kwargs)

    def commit(self):
        return self._raw.commit()

    def rollback(self):
        return self._raw.rollback()

    def close(self):
        # 归还而不是关闭：连接留在 _DB_LOCAL 里给下一个请求用
        return None

    @property
    def raw(self):
        return self._raw


def get_db_connection():
    """取数据库连接（线程内复用 + 自动重连）。"""
    raw = getattr(_DB_LOCAL, "conn", None)
    if raw is not None:
        try:
            raw.ping(reconnect=True)
            return _PooledConnection(raw)
        except Exception as exc:  # noqa: BLE001
            log.warning("复用的数据库连接已失效，重新建立：%s", exc)
            metric_add("db_reconnects_total")
            try:
                raw.close()
            except Exception:  # noqa: BLE001
                pass
    raw = pymysql.connect(**DB_CONFIG)
    _DB_LOCAL.conn = raw
    return _PooledConnection(raw)


def ensure_schema():
    """启动时建表（存在则跳过），避免第一次登录才建表。"""
    ddl = [
        """
        CREATE TABLE IF NOT EXISTS it_devices (
            id INT AUTO_INCREMENT PRIMARY KEY,
            device_type VARCHAR(20)  NOT NULL DEFAULT '终端',
            device_name VARCHAR(100) NOT NULL,
            ip_address  VARCHAR(100) NOT NULL,
            port        INT          NOT NULL DEFAULT 0,
            status      VARCHAR(10)  NOT NULL DEFAULT '在线',
            created_at  TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS sys_config (
            config_key   VARCHAR(50)  PRIMARY KEY,
            config_value VARCHAR(255) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS probe_reports (
            id         BIGINT AUTO_INCREMENT PRIMARY KEY,
            reporter   VARCHAR(64)  NOT NULL,
            target     VARCHAR(100) NOT NULL,
            kind       VARCHAR(32)  NOT NULL DEFAULT 'ping',
            ok         TINYINT(1)   NOT NULL DEFAULT 0,
            latency_ms FLOAT        NULL,
            created_at TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
            KEY idx_target_time (target, created_at),
            KEY idx_reporter_time (reporter, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS ai_diagnoses (
            id          BIGINT AUTO_INCREMENT PRIMARY KEY,
            log_excerpt TEXT        NOT NULL,
            advice      MEDIUMTEXT  NOT NULL,
            model       VARCHAR(64) NULL,
            masked      TINYINT(1)  NOT NULL DEFAULT 0,
            created_at  TIMESTAMP   DEFAULT CURRENT_TIMESTAMP,
            KEY idx_created (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS ai_digests (
            digest_date DATE PRIMARY KEY,
            summary     TEXT NOT NULL,
            created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS op_audit (
            id          BIGINT AUTO_INCREMENT PRIMARY KEY,
            created_at  TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
            operator    VARCHAR(32)  NOT NULL DEFAULT '',
            method      VARCHAR(10)  NOT NULL,
            path        VARCHAR(200) NOT NULL,
            action      VARCHAR(64)  NOT NULL DEFAULT '',
            detail      VARCHAR(500) NOT NULL DEFAULT '',
            status_code INT          NOT NULL DEFAULT 0,
            ok          TINYINT(1)   NOT NULL DEFAULT 0,
            ip          VARCHAR(64)  NOT NULL DEFAULT '',
            duration_ms INT          NOT NULL DEFAULT 0,
            KEY idx_created (created_at),
            KEY idx_action (action)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
    ]
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                for sql in ddl:
                    cur.execute(sql)
            conn.commit()
        finally:
            conn.close()
        log.info("数据表检查完成")
    except Exception as exc:  # noqa: BLE001
        log.error("数据表初始化失败：%s", exc)


# --------------------------------------------------------------------------
# 鉴权
# --------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        # 2026-12-29：除了 logged_in，还要校验服务端「会话版本号」。
        # Flask 默认 session 是签名 Cookie（客户端状态），只清浏览器 Cookie 时，
        # 已泄露 / 被复制的旧 Cookie 仍能通过。登出、改密会轮转 session_epoch，
        # 旧 Cookie 里的 epoch 对不上 → 立即失效（实测过旧 Cookie 重放问题）。
        if not session.get("logged_in") or not _session_epoch_valid():
            return jsonify({"status": "error", "msg": "未登录或登录已过期"}), 401
        return view(*args, **kwargs)

    return wrapper


def _generate_initial_password():
    """生成初始管理员密码并落盘。

    为什么不写死任何默认值：
        写死 = 全世界都知道这个后台的初始密码。宁可生成一个随机串让人去文件里拿。
    """
    return secrets.token_urlsafe(12)      # 约 16 字符，够强且可手输


def _write_password_file(pwd):
    """把初始密码写到 0600 文件（只有服务用户能读），并在日志里提示位置。"""
    path = os.path.join(BASE_DIR, ".admin_password")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(pwd + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass          # Windows 上 chmod 语义有限，失败不致命
        log.warning("已生成初始管理员密码，写入 %s（权限 0600，登录后请立即修改）", path)
    except OSError as exc:
        log.error("初始管理员密码保存失败（请手工设置 INIT_ADMIN_PASSWORD）：%s", exc)


def _cfg_raw(key):
    """读配置原始值，不存在返回 None（区别于 _cfg_get 的默认值语义）。"""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT config_value FROM sys_config WHERE config_key=%s", (key,))
            row = cur.fetchone()
            return row[0] if row else None
    finally:
        conn.close()


_SESSION_EPOCH_KEY = "session_epoch"


def _new_session_epoch():
    """随机会话版本号（写入 sys_config，所有人共用同一版本）。"""
    return secrets.token_hex(16)


def _get_session_epoch(create=True):
    """读取当前会话版本号；没有时按需创建（create=False 只读，不存在返回 None）。"""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT config_value FROM sys_config WHERE config_key=%s", (_SESSION_EPOCH_KEY,))
            row = cur.fetchone()
            if row and row[0]:
                return row[0]
            if not create:
                return None
            value = _new_session_epoch()
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE config_value=VALUES(config_value)",
                (_SESSION_EPOCH_KEY, value),
            )
            conn.commit()
            return value
    finally:
        conn.close()


def _rotate_session_epoch():
    """轮转会话语义：所有旧 Cookie 立刻失效（登出时调用）。"""
    value = _new_session_epoch()
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE config_value=VALUES(config_value)",
                (_SESSION_EPOCH_KEY, value),
            )
        conn.commit()
        return value
    finally:
        conn.close()


def _session_epoch_valid():
    """当前 Cookie 里的 epoch 是否仍等于服务端值。"""
    epoch = session.get("epoch") or ""
    if not epoch:
        return False
    try:
        current = _get_session_epoch(create=False)
    except Exception as exc:  # noqa: BLE001
        # 数据库暂时不可用：按未登录处理（不放过旧 Cookie，也不抛 500 给前端）
        log.warning("会话版本校验失败（按未登录处理）：%s", exc)
        return False
    return bool(current) and hmac.compare_digest(str(epoch), str(current))


def get_admin_password_hash():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT config_value FROM sys_config WHERE config_key = 'admin_pwd'")
            row = cur.fetchone()
            if row:
                return row[0]
            # 首次初始化：优先用环境变量注入的密码，否则随机生成
            initial = env("INIT_ADMIN_PASSWORD")
            if initial:
                log.info("用 INIT_ADMIN_PASSWORD 初始化管理员密码")
            else:
                initial = _generate_initial_password()
                _write_password_file(initial)
            hashed = generate_password_hash(initial)
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES ('admin_pwd', %s)",
                (hashed,),
            )
            # 标记「首次登录必须改密」
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES ('must_change', '1') "
                "ON DUPLICATE KEY UPDATE config_value='1'"
            )
            conn.commit()
            log.warning("已初始化管理员密码，请登录后立即修改")
            return hashed
    finally:
        conn.close()


# --------------------------------------------------------------------------
# 工具
# --------------------------------------------------------------------------
def check_port(ip, port):
    """TCP 连通性探测。port 为 0 视为不检查。"""
    try:
        port = int(port or 0)
    except (TypeError, ValueError):
        return False
    if port <= 0:
        return True
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.5)
    try:
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def ping_host(ip):
    cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        return subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3
        ).returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def probe_device(device):
    """单个设备探活，返回 (dev_id, new_status)。纯网络 IO，可并发。"""
    ip = device["ip_address"]
    port = device["port"]
    if re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", str(ip)):
        reachable = ping_host(ip)
    else:
        # 域名：用 TCP 探活代替 ping，同时也避开命令注入
        reachable = check_port(ip, 80) or check_port(ip, 443) or check_port(ip, port)
    port_ok = check_port(ip, port) if reachable else False
    return device["id"], ("在线" if (reachable and port_ok) else "离线")


def _post_webhook_once(url, text, timeout=3):
    """发一次 webhook。返回 (成功?, 错误说明)。"""
    if not url:
        return False, "未配置"
    try:
        resp = requests.post(url, json={"msgtype": "text",
                                        "text": {"content": text}}, timeout=timeout)
        if resp.status_code >= 400:
            return False, "HTTP %d" % resp.status_code
        return True, ""
    except requests.RequestException as exc:
        return False, str(exc)


def _post_webhook_with_retry(url, text):
    """主渠道：失败重试 ALERT_RETRY_TIMES 次（1s 递增退避）。

    为什么重试间隔这么短：告警的价值在「1 分钟内到」，等太久就没意义了；
    而且它跑在巡检线程里，等太久会拖慢下一轮巡检。
    """
    last_err = ""
    for attempt in range(ALERT_RETRY_TIMES + 1):
        ok, err = _post_webhook_once(url, text)
        if ok:
            if attempt:
                metric_add("alerts_retried_total")
                log.info("告警第 %d 次重试成功", attempt)
            return True, ""
        last_err = err
        if attempt < ALERT_RETRY_TIMES:
            time.sleep(min(1.0 * (attempt + 1), 3.0))
    return False, last_err


def _backlog_append(text):
    """两条渠道都失败：写盘，等网络恢复补发（带条数上限，防止无限膨胀）。"""
    try:
        path = Path(ALERT_BACKLOG_FILE)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.time(), "text": text},
                               ensure_ascii=False) + "\n")
        # 超过上限就裁掉最老的
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) > ALERT_BACKLOG_MAX:
            path.write_text("\n".join(lines[-ALERT_BACKLOG_MAX:]) + "\n",
                            encoding="utf-8")
        metric_set("alert_backlog_size", len(lines))
        return True
    except OSError as exc:
        log.error("告警落盘失败（这条告警会丢）：%s", exc)
        return False


def retry_backlog():
    """补发落盘队列（每 5 分钟一次）。成功一条删一条。"""
    path = Path(ALERT_BACKLOG_FILE)
    if not path.exists():
        return 0
    try:
        items = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    except OSError:
        return 0
    if not items:
        return 0

    remain = []
    sent = 0
    for line in items:
        try:
            data = json.loads(line)
        except ValueError:
            continue          # 坏行直接丢，别卡住整个队列
        ok, _err = _post_webhook_once(WEBHOOK_URL, data.get("text", ""))
        if not ok and FALLBACK_WEBHOOK:
            ok, _err = _post_webhook_once(FALLBACK_WEBHOOK, data.get("text", ""))
        if ok:
            sent += 1
        else:
            remain.append(line)

    try:
        if remain:
            path.write_text("\n".join(remain) + "\n", encoding="utf-8")
        else:
            path.unlink(missing_ok=True)
    except OSError as exc:
        log.warning("补发队列回写失败：%s", exc)
    metric_set("alert_backlog_size", len(remain))
    if sent:
        log.info("告警补发成功 %d 条，剩余 %d 条", sent, len(remain))
    return sent


def send_webhook_alert(msg, prefix="🚨【网络告警】"):
    """发告警，三层兜底，返回是否「至少送达一处」。

    为什么不能只发一次：
        钉钉 webhook 抖动一次，这条告警就永久丢了 ——
        而「设备离线」这种告警丢了，等于监控失效。
    """
    text = prefix + "\n" + msg

    if not WEBHOOK_URL and not FALLBACK_WEBHOOK:
        metric_add("alerts_failed_total")
        log.error("两个告警渠道都没配（DINGTALK_WEBHOOK / FALLBACK_WEBHOOK），"
                  "告警落盘等待补发：%s", msg[:80])
        _backlog_append(text)
        return False

    # ① 主渠道（带重试）
    if WEBHOOK_URL:
        ok, _err = _post_webhook_with_retry(WEBHOOK_URL, text)
        if ok:
            metric_add("alerts_sent_total")
            return True

    # ② 备用渠道
    if FALLBACK_WEBHOOK:
        ok, err = _post_webhook_once(FALLBACK_WEBHOOK, text)
        if ok:
            metric_add("alerts_fallback_total")
            log.warning("主渠道失败，已通过备用渠道送达：%s", msg[:60])
            return True
        log.warning("备用渠道也失败：%s", err)

    # ③ 都失败：落盘 + 记 dropped 指标（有人看指标就能发现）
    metric_add("alerts_failed_total")
    metric_add("alerts_dropped_total")
    queued = _backlog_append(text)
    log.error("告警发送失败%s：%s", "（已落盘等待补发）" if queued else "", msg[:80])
    return False


# --------------------------------------------------------------------------
# 巡检
# --------------------------------------------------------------------------
def _acquire_scan_lock(conn):
    """抢巡检锁（MySQL 咨询锁）。返回 True 表示本轮由我执行。

    为什么用 GET_LOCK 而不是文件锁：
        多副本可能不在同一台机器上，文件锁管不住；数据库是唯一共享点。
    拿不到锁直接跳过本轮 —— 宁可少跑一轮，也不要两台同时写库、同时告警。
    """
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT GET_LOCK('it_monitor_scan', 0)")
            row = cur.fetchone()
        return bool(row and row[0] == 1)
    except Exception as exc:  # noqa: BLE001
        # 连不上库/不支持 GET_LOCK：宁可继续跑，也不要整个巡检停摆
        log.warning("获取巡检锁失败（按单实例处理）：%s", exc)
        return True


def _release_scan_lock(conn):
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT RELEASE_LOCK('it_monitor_scan')")
    except Exception as exc:  # noqa: BLE001
        log.debug("释放巡检锁失败：%s", exc)


def run_ping_scan():
    t0 = time.time()
    metric_add("scan_total")
    try:
        conn = get_db_connection()
    except Exception as exc:  # noqa: BLE001
        metric_add("scan_errors_total")
        log.error("巡检无法连接数据库：%s", exc)
        return

    # D5：多副本时只允许一个实例巡检
    locked = _acquire_scan_lock(conn)
    if not locked:
        conn.close()
        metric_add("scan_skipped_total")
        log.info("巡检跳过：另一个实例正在巡检")
        return

    try:
        with conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute("SELECT id, device_type, device_name, ip_address, port, status FROM it_devices")
            devices = cur.fetchall()
    finally:
        _release_scan_lock(conn)
        conn.close()

    if not devices:
        # 一台设备都没配也要算「跑完一轮」：更新时间戳，
        # 否则自检会一直判定「停摆」并推假告警（踩过，见 commit 记录）
        metric_set("scan_duration_seconds", time.time() - t0)
        metric_set("last_scan_ts", time.time())
        metric_set("devices_online", 0)
        metric_set("devices_offline", 0)
        log.info("巡检完成：0 台设备（未配置设备）")
        return

    workers = min(16, max(4, len(devices)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(probe_device, devices))

    status_map = dict(results)
    alerts = []
    now = time.time()
    for dev in devices:
        new_status = status_map.get(dev["id"])
        if new_status is None:
            continue
        old_status = dev["status"]

        if new_status == "离线" and old_status == "在线":
            # D6：冷却期内不重复推（网络抖动时避免刷屏）
            last = _alert_state.get(dev["id"], 0.0)
            if now - last < ALERT_COOLDOWN_SECONDS:
                metric_add("alerts_suppressed_total")
                log.info("设备 %s 离线告警被冷却抑制（%.0f 秒内已推过）",
                         dev["device_name"], now - last)
                continue
            _alert_state[dev["id"]] = now
            alerts.append(
                "设备：%s\nIP：%s\n状态：已离线！请立即检查！"
                % (dev["device_name"], dev["ip_address"])
            )
        elif new_status == "在线" and old_status == "离线":
            # D6：恢复也要通知（原来只报坏消息，人不知道好没好）
            alerts.append(
                "设备：%s\nIP：%s\n状态：已恢复在线"
                % (dev["device_name"], dev["ip_address"])
            )

    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                for dev_id, status in status_map.items():
                    cur.execute("UPDATE it_devices SET status = %s WHERE id = %s", (status, dev_id))
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        metric_add("scan_errors_total")
        log.error("巡检结果写库失败：%s", exc)
        return

    for msg in alerts:
        prefix = "✅【恢复通知】" if "已恢复在线" in msg else "🚨【网络告警】"
        send_webhook_alert(msg, prefix=prefix)

    # 指标：耗时 / 最后巡检时间 / 设备在线离线数
    online = sum(1 for s in status_map.values() if s == "在线")
    metric_set("scan_duration_seconds", time.time() - t0)
    metric_set("last_scan_ts", time.time())
    metric_set("devices_online", online)
    metric_set("devices_offline", len(status_map) - online)

    log.info("巡检完成：%d 台设备（在线 %d / 离线 %d），用时 %.1fs",
             len(devices), online, len(status_map) - online, time.time() - t0)


def self_check():
    """自监控：巡检停摆就告警（监控系统自己瞎了，必须有人知道）。

    为什么不能写在巡检里：
        巡检本身停了，那段代码根本不会执行 —— 必须由独立任务来判断。

    为什么不重复告警：
        _self_check_state 记住上次状态，只推「状态变化」：
            正常 → 停摆：推一次异常
            停摆 → 正常：推一次恢复
            持续停摆：不重复推（否则每 5 分钟刷屏，人会麻木）

    为什么允许「启动宽限」：
        进程刚重启、第一轮巡检还没跑时 last_scan_ts=0 会被判成停摆。
        给一个巡检周期的宽限，避免每次重启都误报；
        但过了宽限期仍然从没巡检过（= 调度器真死了），照常告警。
    """
    stale, age = scan_is_stale()
    prev = _self_check_state["stale"]
    startup_grace = (
        prev is None
        and age == float("inf")
        and (time.time() - _PROCESS_START) < SCAN_STALE_SECONDS
    )

    if startup_grace:
        _self_check_state["stale"] = stale
        log.info("[自检] 启动后首个巡检周期内，暂不判定停摆")
        return

    if stale and prev is not True:
        _self_check_state["stale"] = True
        metric_set("scan_stale_flag", 1)
        mins = "从未成功巡检过" if age == float("inf") else "已 %.0f 秒未巡检" % age
        log.warning("[自检] 巡检疑似停摆：%s（阈值 %d 秒）", mins, SCAN_STALE_SECONDS)
        send_webhook_alert(
            "监控系统自检：定时巡检疑似停摆\n%s\n"
            "请检查：systemctl status it-monitor / journalctl -u it-monitor -n 50"
            % mins,
            prefix="⚠️【自检异常】")
    elif (not stale) and prev is True:
        _self_check_state["stale"] = False
        metric_set("scan_stale_flag", 0)
        log.info("[自检] 巡检已恢复（%.0f 秒前刚跑过）", age)
        send_webhook_alert("监控系统自检：巡检已恢复正常",
                           prefix="✅【自检恢复】")
    else:
        _self_check_state["stale"] = stale

def get_rca_diagnose():
    try:
        conn = get_db_connection()
        try:
            with conn.cursor(pymysql.cursors.DictCursor) as cur:
                cur.execute("SELECT device_type, status FROM it_devices")
                rows = cur.fetchall()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        log.warning("诊断查询失败：%s", exc)
        return "诊断引擎不可用（数据库连接异常）"

    statuses = {}
    for row in rows:
        statuses.setdefault(row["device_type"], []).append(row["status"])

    outer_offline = "离线" in statuses.get("外网", [])
    gateway_offline = "离线" in statuses.get("网关", [])

    if outer_offline and not gateway_offline:
        return "🚨 诊断：公司内网正常，但外网断了。大概率是运营商故障或宽带欠费！"
    if outer_offline and gateway_offline:
        return "🚨 诊断：内网网关和外网全断。请去机房检查主路由器电源！"
    if not outer_offline and gateway_offline:
        return "⚠️ 诊断：外网正常，但内部网关宕机。请检查核心交换机！"
    return "✅ 诊断：全局网络链路健康。如果终端离线，请检查具体设备。"


# --------------------------------------------------------------------------
# 页面
# --------------------------------------------------------------------------
@app.route("/")
@app.route("/index.html")
def web_index():
    return render_template("index.html")


@app.route("/login.html")
@app.route("/login_page")
def web_login():
    return render_template("login.html")


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------
@app.route("/health")
def health():
    """健康检查：给 Nginx / 监控系统探活用，不需要登录。"""
    db_ok = True
    try:
        conn = get_db_connection()
        conn.close()
    except Exception as exc:  # noqa: BLE001
        db_ok = False
        # 异常原文只进服务端日志：返回给公网会带出主机/库名等连接细节
        log.warning("健康检查数据库异常：%s", exc)
    return jsonify(
        {
            "status": "ok" if db_ok else "degraded",
            "db": db_ok,
            "scheduler": ENABLE_SCHEDULER,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    ), (200 if db_ok else 503)


@app.route("/metrics")
def metrics():
    """Prometheus 抓取点（默认只允许本机，见 METRICS_TOKEN）。

    为什么单独做一个文本接口而不塞进 /health：
        /health 是给 Nginx、systemd 判断「活着没」用的，返回 JSON；
        指标是给 Prometheus 周期性抓取的，格式要求是 text/plain 的 exposition format。
        两者受众不同，混一起会既不好读也不好抓。
    """
    if not _metrics_allowed():
        return jsonify({"status": "error", "msg": "指标接口不允许从该来源访问"}), 403
    return app.response_class(metrics_text(), mimetype="text/plain; version=0.0.4")


@app.route("/api/probe/report", methods=["POST"])
def probe_report():
    """内网探针上报接口（部署在客户内网的 agent 调用，不走登录态）。

    鉴权方式：请求头 X-Probe-Token 必须等于服务器 .env 里的 PROBE_TOKEN。
    请求体：
        {"reporter": "lan-agent-1",
         "results": [{"target": "192.168.1.50", "kind": "ping", "ok": true, "latency_ms": 3.2}]}
    """
    if not PROBE_TOKEN:
        return jsonify({"status": "error", "msg": "服务端未配置 PROBE_TOKEN，内网探针未启用"}), 503

    token = request.headers.get("X-Probe-Token") or ""
    if not token:
        body = request.get_json(silent=True) or {}
        token = body.get("token") or ""
    if not hmac.compare_digest(token, PROBE_TOKEN):
        log.warning("探针令牌错误，来自 %s", client_ip())
        return jsonify({"status": "error", "msg": "探针令牌错误"}), 401

    data = request.get_json(silent=True) or {}
    reporter = str(data.get("reporter") or "lan-agent")[:64]
    results = data.get("results")
    if not isinstance(results, list) or not results:
        return jsonify({"status": "error", "msg": "results 不能为空"}), 400

    rows = []
    for item in results[:200]:
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or "").strip()[:100]
        if not target:
            continue
        try:
            latency = float(item["latency_ms"]) if item.get("latency_ms") is not None else None
        except (TypeError, ValueError):
            latency = None
        rows.append((
            reporter,
            target,
            str(item.get("kind") or "ping")[:32],
            1 if item.get("ok") else 0,
            latency,
        ))
    if not rows:
        return jsonify({"status": "error", "msg": "没有有效结果"}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO probe_reports (reporter, target, kind, ok, latency_ms) "
                "VALUES (%s, %s, %s, %s, %s)",
                rows,
            )
        conn.commit()
    finally:
        conn.close()

    log.info("内网探针上报：%s，共 %d 条", reporter, len(rows))
    return jsonify({"status": "success", "count": len(rows)})


@app.route("/api/ai/config", methods=["GET", "POST"])
@login_required
def ai_config():
    """读取/更新 AI 模型配置。永不返回 API Key 明文。"""
    if request.method == "GET":
        cfg = ai_settings()
        return jsonify({
            "status": "ok",
            "enabled": cfg["enabled"],
            "base_url": cfg["base_url"],
            "model": cfg["model"],
            "has_key": bool(cfg["api_key"]),
        })

    data = request.get_json(silent=True) or {}
    if "enabled" in data:
        _cfg_set("ai_enabled", "1" if data.get("enabled") else "0")
    if data.get("base_url"):
        base_url = str(data["base_url"]).strip()
        if len(base_url) > 255:
            return jsonify({"status": "error", "msg": "接口地址最长 255 个字符"}), 400
        ok_url, why = _validate_ai_base_url(base_url)
        if not ok_url:
            return jsonify({"status": "error", "msg": why}), 400
        _cfg_set("ai_base_url", base_url)
    if data.get("model"):
        model = str(data["model"]).strip()
        if not model or len(model) > 64:
            return jsonify({"status": "error", "msg": "模型名称最长 64 个字符"}), 400
        _cfg_set("ai_model", model)
    if data.get("api_key"):
        # 只写 .env，不再写数据库（安全整改 D2）
        save_ai_api_key(str(data["api_key"]))
    log.info("AI 配置已更新")
    return jsonify({"status": "success", "has_key": bool(ai_settings()["api_key"])})


@app.route("/api/ai/diagnose", methods=["POST"])
@login_required
def ai_diagnose():
    """日志 → 排障建议。

    安全边界：本接口只返回文本，前端只做渲染，
    任何情况下都不把模型输出解析成命令执行。
    """
    cfg = ai_settings()
    if not cfg["enabled"]:
        return jsonify({"status": "error", "msg": "AI 诊断未启用，请先到设置里打开"}), 400
    if not cfg["api_key"]:
        return jsonify({"status": "error", "msg": "尚未配置 API Key"}), 400

    data = request.get_json(silent=True) or {}
    raw = (data.get("log") or "").strip()
    if not raw:
        return jsonify({"status": "error", "msg": "日志内容为空"}), 400

    extra_words = [DB_CONFIG.get("database"), DB_CONFIG.get("user")]
    device_raw = (data.get("device") or "").strip()[:100]
    context_raw = (data.get("context") or "").strip()[:800]

    clean, masked = ai_service.sanitize(raw, extra_words=extra_words)
    # 设备名 / 补充背景也是用户填的自由文本，同样脱敏后才允许进 prompt
    device = None
    if device_raw:
        device, dev_masked = ai_service.sanitize(device_raw, max_len=100, extra_words=extra_words)
        masked = masked or dev_masked
    context = None
    if context_raw:
        context, ctx_masked = ai_service.sanitize(context_raw, max_len=800, extra_words=extra_words)
        masked = masked or ctx_masked
    messages = ai_service.build_messages(
        clean, context=context, digest=latest_digest(), device=device
    )

    try:
        result = ai_service.chat(messages, base_url=cfg["base_url"],
                                 api_key=cfg["api_key"], model=cfg["model"])
    except ai_service.AIError as exc:
        log.warning("AI 诊断失败：%s", exc)
        return jsonify({"status": "error", "msg": str(exc)}), 502

    metric_add("ai_diagnoses_total")
    try:
        # 入库的是脱敏后的文本，不是 raw —— 否则密码/IP 会明文进数据库和备份
        save_diagnosis(clean[:2000], result["content"], result["model"], masked)
    except Exception as exc:  # noqa: BLE001
        log.warning("诊断记录写入失败：%s", exc)

    return jsonify({
        "status": "success",
        "advice": result["content"],
        "model": result["model"],
        "masked": masked,
        "prompt_tokens": result.get("prompt_tokens"),
        "completion_tokens": result.get("completion_tokens"),
    })


@app.route("/api/ai/digests")
@login_required
def ai_digests():
    """最近的每日摘要列表。"""
    conn = get_db_connection()
    try:
        with conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute("SELECT digest_date, summary FROM ai_digests "
                        "ORDER BY digest_date DESC LIMIT 7")
            rows = cur.fetchall()
    finally:
        conn.close()
    for r in rows:
        if r.get("digest_date") is not None:
            r["digest_date"] = r["digest_date"].strftime("%Y-%m-%d")
    return jsonify({"status": "ok", "digests": rows})


@app.route("/api/audit")
@login_required
def api_audit():
    """操作审计列表（D17）：登录后按操作 / 方法 / 关键词筛选最近的写操作记录。"""
    action = (request.args.get("action") or "").strip()[:64]
    method = (request.args.get("method") or "").strip().upper()[:10]
    operator = (request.args.get("operator") or "").strip()[:32]
    q = (request.args.get("q") or "").strip()[:100]
    try:
        limit = int(request.args.get("limit", 50))
    except (TypeError, ValueError):
        limit = 50
    limit = max(1, min(limit, 200))

    where, params = [], []
    if action:
        where.append("action = %s")
        params.append(action)
    if method:
        where.append("method = %s")
        params.append(method)
    if operator:
        where.append("operator = %s")
        params.append(operator)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(path LIKE %s OR action LIKE %s OR detail LIKE %s OR ip LIKE %s)")
        params.extend([like, like, like, like])
    clause = (" WHERE " + " AND ".join(where)) if where else ""

    conn = get_db_connection()
    try:
        with conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute("SELECT COUNT(*) AS n FROM op_audit" + clause, tuple(params))
            total = int((cur.fetchone() or {}).get("n") or 0)
            cur.execute(
                "SELECT id, created_at, operator, method, path, action, detail, "
                "status_code, ok, ip, duration_ms FROM op_audit" + clause +
                " ORDER BY id DESC LIMIT %s",
                tuple(params + [limit]),
            )
            rows = cur.fetchall()
            cur.execute("SELECT DISTINCT action FROM op_audit ORDER BY action")
            actions = [r["action"] for r in cur.fetchall()]
            cur.execute("SELECT DISTINCT operator FROM op_audit ORDER BY operator")
            operators = [r["operator"] for r in cur.fetchall()]
    finally:
        conn.close()
    for r in rows:
        if r.get("created_at") is not None:
            r["created_at"] = r["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        r["ok"] = bool(r.get("ok"))
    return jsonify({"status": "ok", "total": total, "items": rows,
                    "actions": actions, "operators": operators})


@app.route("/login", methods=["POST"])
def login():
    client_ip = request.remote_addr or "unknown"
    attempts, last_time = failed_attempts.get(client_ip, (0, 0.0))
    if attempts >= MAX_ATTEMPTS and (time.time() - last_time) < LOCKOUT_TIME:
        remain = int(LOCKOUT_TIME - (time.time() - last_time))
        return jsonify({"status": "error", "msg": "密码错误过多，请 %d 秒后再试" % remain})

    password = request.form.get("password") or ""
    try:
        ok = check_password_hash(get_admin_password_hash(), password)
    except Exception as exc:  # noqa: BLE001
        log.error("登录校验异常：%s", exc)
        return jsonify({"status": "error", "msg": "服务端数据库异常，请查看日志"})

    if ok:
        failed_attempts.pop(client_ip, None)
        try:
            epoch = _get_session_epoch()
        except Exception as exc:  # noqa: BLE001
            log.error("读取会话版本失败：%s", exc)
            return jsonify({"status": "error", "msg": "服务端数据库异常，请查看日志"})
        session.clear()
        session["logged_in"] = True
        session["epoch"] = epoch
        session.permanent = False
        # 首次登录（或用默认密码初始化）必须改密后才能用其它接口
        try:
            must = _cfg_raw("must_change") == "1"
        except Exception:  # noqa: BLE001
            must = False
        session["must_change"] = must
        log.info("登录成功：%s（首次登录需改密：%s）", client_ip, must)
        return jsonify({"status": "success", "must_change": must})

    failed_attempts[client_ip] = (attempts + 1, time.time())
    log.warning("登录失败：%s（第 %d 次）", client_ip, attempts + 1)
    return jsonify({"status": "error", "msg": "密码错误"})


@app.route("/logout", methods=["POST"])
def logout():
    # 先判断当前会话是否有效：无效/伪造的 Cookie 调用 /logout 不应能轮转 epoch 把管理员踢下线
    was_valid = bool(session.get("logged_in")) and _session_epoch_valid()
    session.pop("logged_in", None)
    session.pop("epoch", None)
    if was_valid:
        try:
            _rotate_session_epoch()
        except Exception as exc:  # noqa: BLE001
            log.warning("登出时轮转会话版本失败（浏览器 Cookie 仍已清除）：%s", exc)
    return jsonify({"status": "success"})


@app.route("/api/change_password", methods=["POST"])
@login_required
def change_password():
    old_pwd = request.form.get("old_password") or ""
    new_pwd = request.form.get("new_password") or ""
    if not check_password_hash(get_admin_password_hash(), old_pwd):
        return jsonify({"status": "error", "msg": "原密码错误"})
    if len(new_pwd) < 8:
        return jsonify({"status": "error", "msg": "新密码至少 8 位"})

    new_epoch = _new_session_epoch()   # 改密同时轮转会话版本：所有旧 Cookie（含被盗的）立即失效
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE sys_config SET config_value = %s WHERE config_key = 'admin_pwd'",
                (generate_password_hash(new_pwd),),
            )
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES ('must_change', '0') "
                "ON DUPLICATE KEY UPDATE config_value='0'"
            )
            cur.execute(
                "INSERT INTO sys_config (config_key, config_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE config_value=VALUES(config_value)",
                (_SESSION_EPOCH_KEY, new_epoch),
            )
        conn.commit()
    finally:
        conn.close()
    # 改密后立即失效当前会话，强制重新登录
    session.clear()
    # 初始密码文件不再需要：留在磁盘上只会成为额外的明文凭据
    try:
        os.remove(os.path.join(BASE_DIR, ".admin_password"))
    except OSError:
        pass
    log.info("管理员密码已修改，当前会话已失效")
    return jsonify({"status": "success"})


@app.route("/api/devices")
@login_required
def api_devices():
    conn = get_db_connection()
    try:
        with conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute(
                "SELECT id, device_type, device_name, ip_address, port, status "
                "FROM it_devices ORDER BY id DESC"
            )
            devices = cur.fetchall()

            # 取最近 N 秒内每个目标的最后一次内网探针结果
            lan = {}
            agents = set()
            cur.execute(
                "SELECT reporter, target, ok, latency_ms, created_at FROM probe_reports "
                "WHERE created_at >= NOW() - INTERVAL %s SECOND ORDER BY id DESC",
                (PROBE_FRESH_SECONDS,),
            )
            for row in cur.fetchall():
                agents.add(row["reporter"])
                if row["target"] not in lan:
                    lan[row["target"]] = row
    finally:
        conn.close()

    for dev in devices:
        hit = lan.get(dev["ip_address"])
        if hit:
            dev["lan_ok"] = bool(hit["ok"])
            dev["lan_latency"] = hit["latency_ms"]
            dev["lan_seen"] = hit["created_at"].strftime("%H:%M:%S")
            dev["lan_reporter"] = hit["reporter"]
        else:
            dev["lan_ok"] = None
            dev["lan_latency"] = None
            dev["lan_seen"] = None
            dev["lan_reporter"] = None

    return jsonify({
        "devices": devices,
        "diagnose": get_rca_diagnose(),
        "lan_agents": sorted(agents),
        "probe_enabled": bool(PROBE_TOKEN),
    })


@app.route("/add", methods=["POST"])
@login_required
def add_device():
    dev_type = (request.form.get("device_type") or "终端").strip()
    dev_name = (request.form.get("device_name") or "").strip()
    ip = (request.form.get("ip_address") or "").strip()
    raw_port = request.form.get("port") or "0"

    if not dev_name or not ip:
        return jsonify({"status": "error", "msg": "设备名称和 IP 不能为空"}), 400
    # 2026-12-29：按表结构长度（device_type VARCHAR(20) / device_name、ip_address VARCHAR(100)）校验。
    # 之前超长直接打到 MySQL 严格模式报错 → 500「服务器内部错误」；现在返回 400 并说明原因。
    if len(dev_type) > 20:
        return jsonify({"status": "error", "msg": "设备类型最长 20 个字符"}), 400
    if len(dev_name) > 100:
        return jsonify({"status": "error", "msg": "设备名称最长 100 个字符"}), 400
    if len(ip) > 100:
        return jsonify({"status": "error", "msg": "IP / 域名最长 100 个字符"}), 400
    try:
        port = max(0, min(65535, int(raw_port)))
    except ValueError:
        port = 0

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO it_devices (device_type, device_name, ip_address, port, status) "
                "VALUES (%s, %s, %s, %s, '离线')",
                (dev_type, dev_name, ip, port),
            )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "success"})


@app.route("/delete/<int:device_id>", methods=["POST"])
@login_required
def delete_device(device_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM it_devices WHERE id = %s", (device_id,))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "success"})


@app.route("/scan", methods=["POST"])
@login_required
def manual_scan():
    ip = client_ip()
    now = time.time()
    with _scan_lock:
        last = _last_scan.get(ip, 0)
        if now - last < SCAN_COOLDOWN:
            wait = int(SCAN_COOLDOWN - (now - last)) + 1
            log.warning("巡检被限流：%s 需等待 %ss", ip, wait)
            return jsonify({
                "status": "error",
                "msg": "巡检过于频繁，请 %d 秒后再试" % wait,
            }), 429
        _last_scan[ip] = now
    run_ping_scan()
    return jsonify({"status": "success"})


@app.errorhandler(404)
def not_found(_):
    return jsonify({"status": "error", "msg": "接口不存在"}), 404


@app.errorhandler(500)
def server_error(exc):
    log.exception("未捕获异常：%s", exc)
    return jsonify({"status": "error", "msg": "服务器内部错误"}), 500


# --------------------------------------------------------------------------
# 启动
# --------------------------------------------------------------------------
if __name__ == "__main__":
    ensure_schema()
    migrate_ai_key_from_db()      # 历史明文 Key 迁到 .env（D2）

    if ENABLE_SCHEDULER:
        scheduler = BackgroundScheduler(daemon=True)
        scheduler.add_job(func=run_ping_scan, trigger="interval", minutes=1,
                          id="ping_scan", max_instances=1, coalesce=True)
        scheduler.add_job(func=build_daily_digest, trigger="cron",
                          hour=2, minute=30, id="ai_digest",
                          max_instances=1, coalesce=True)
        # 自监控：每 5 分钟看一次「巡检有没有停摆」
        scheduler.add_job(func=self_check, trigger="interval",
                          minutes=SELF_CHECK_INTERVAL_MIN, id="self_check",
                          max_instances=1, coalesce=True)
        # 补发落盘告警：网络恢复后把积压的告警发出去
        scheduler.add_job(func=retry_backlog, trigger="interval",
                          minutes=5, id="alert_backlog",
                          max_instances=1, coalesce=True)
        log.info("AI 每日摘要任务已注册（每天 02:30）")
        scheduler.start()
        log.info("定时巡检已启动（每 1 分钟）")

    log.info("监听 http://%s:%d  （健康检查 /health）", HOST, PORT)
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
