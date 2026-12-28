# -*- coding: utf-8 -*-
"""单元测试：不连数据库、不打真实服务，测核心逻辑。

为什么单独开一个文件（而不是加到 test_api.py）：
    test_api.py 是**集成测试**（requests 打真实服务 + 真 MySQL），
    只能在部署好的环境里跑，改核心逻辑时它不会红 —— 因为它测的是接口通不通。
    这些逻辑（脱敏、探活判定、巡检告警、摘要触发）恰恰最该被单测钉住。

    app.py 的 import 只有 `app.secret_key = load_secret_key()` 一处副作用
    （不连库），所以可以直接 import 进来用 monkeypatch 测。

覆盖点：
    ai_service.sanitize        六类脱敏 + 截断 + 额外词
    ai_service.build_messages  消息结构（system/user 顺序与内容）
    app._host_only             同源判定的主机归一（CSRF 的地基）
    app.csrf_guard             跨站写请求 403、无 Origin 放行、GET 放行
    app.ping_host / check_port 探活失败不抛异常
    app.probe_device           在线判定 = 可达 且 端口通；域名走 TCP
    app.run_ping_scan          只在「在线→离线」时告警；结果写库
    app.build_daily_digest     AI 未启用时直接返回，不碰库
"""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_module  # noqa: E402  项目根目录的 app.py
import ai_service  # noqa: E402


# --------------------------------------------------------------------------
# AI 脱敏
# --------------------------------------------------------------------------
class TestSanitize:
    def test_私网IP被打码(self):
        out, _masked = ai_service.sanitize("连接 192.168.1.10 失败")
        assert "192.168.1.10" not in out
        assert "10.0.0.5" not in ai_service.sanitize("网关 10.0.0.5 超时")[0]

    def test_公网IP被打码(self):
        out, _ = ai_service.sanitize("访问 203.0.113.10 超时")
        assert "203.0.113.10" not in out

    def test_邮箱被打码(self):
        out, _ = ai_service.sanitize("通知 admin@example.com")
        assert "admin@example.com" not in out

    def test_口令类被打码(self):
        out, _ = ai_service.sanitize("password=Abc12345 登录失败")
        assert "Abc12345" not in out

    def test_JSON引号键的口令也打码(self):
        """2026-12-27：{"password": "s3cret"} 这类 JSON 写法以前完全不匹配。"""
        out, _ = ai_service.sanitize('{"password": "s3cret", "token": "abcd1234"}')
        assert "s3cret" not in out and "abcd1234" not in out

    def test_Bearer与裸Key打码(self):
        out, _ = ai_service.sanitize("Authorization: Bearer sk-abcdef123456")
        assert "sk-abcdef123456" not in out
        out2, _ = ai_service.sanitize("日志里的 key 是 sk-a1b2c3d4e5f6")
        assert "sk-a1b2c3d4e5f6" not in out2

    def test_私网IP最后一段不漏(self):
        """旧版 10.x 只匹配三段，输出 10.1.X.X.3 把最后一段漏了。"""
        out, _ = ai_service.sanitize("10.1.2.3 和 127.0.0.1 和 172.16.8.9")
        assert "10.1.2.3" not in out and "127.0.0.1" not in out and "172.16.8.9" not in out
        assert "10.1.X.X" in out and "127.0.X.X" in out and "172.16.X.X" in out

    def test_公网IP不留首段(self):
        """旧版把 172.15.x.x / 192.31.x.x 当成排除首段，完全不打码。"""
        out, _ = ai_service.sanitize("172.15.1.1 和 192.31.2.3 和 203.0.113.45")
        for ip in ("172.15.1.1", "192.31.2.3", "203.0.113.45"):
            assert ip not in out
        assert "X.X.X.X" in out

    def test_IPv6也打码(self):
        out, _ = ai_service.sanitize("fe80::1ff:fe23:4567:890a 和 2001:db8::1")
        assert "fe80::1ff:fe23:4567:890a" not in out and "2001:db8::1" not in out
        assert "<IPv6>" in out

    def test_时间戳不被当成IPv6(self):
        out, _ = ai_service.sanitize("12:30:45 开始巡检")
        assert "12:30:45" in out and "开始巡检" in out

    def test_连接串被打码(self):
        text = "mysql://root:Secret123@10.0.0.9:3306/mydb 连不上"
        out, _ = ai_service.sanitize(text)
        assert "Secret123" not in out
        assert "mydb" not in out

    def test_额外词也打码(self):
        out, _ = ai_service.sanitize("项目代号 redfox 挂了", extra_words=["redfox"])
        assert "redfox" not in out

    def test_普通文本不被破坏(self):
        text = "设备监控台：巡检失败，请检查网线"
        out, masked = ai_service.sanitize(text)
        assert "巡检失败" in out and "网线" in out
        assert masked is False, "没敏感信息时 masked 应为 False"

    def test_超长截断到上限(self):
        """截断后会追加「...(日志过长，已截断)」提示，所以允许少量超出。"""
        out, _ = ai_service.sanitize("A" * 10000, max_len=6000)
        assert len(out) <= 6000 + 32, "实际 %d，明显没截断" % len(out)
        assert "已截断" in out, "截断时应给出提示，方便排查为什么内容不全"

    def test_返回二元组(self):
        """约定返回 (text, masked)；调用方靠 masked 落库审计。"""
        result = ai_service.sanitize("普通日志")
        assert isinstance(result, tuple) and len(result) == 2


class TestBuildMessages:
    def test_基础结构是_system_加_user(self):
        msgs = ai_service.build_messages("报错日志：端口不通")
        assert msgs[0]["role"] == "system"
        assert msgs[-1]["role"] == "user"
        assert "端口不通" in msgs[-1]["content"]

    def test_有摘要时带上摘要(self):
        msgs = ai_service.build_messages("日志A", digest="昨天的摘要内容")
        joined = "\n".join(m["content"] for m in msgs)
        assert "昨天的摘要内容" in joined

    def test_有设备信息时带上设备(self):
        msgs = ai_service.build_messages("日志", device={"device_name": "交换机A",
                                                    "ip_address": "192.168.1.1"})
        joined = "\n".join(m["content"] for m in msgs)
        assert "交换机A" in joined


# --------------------------------------------------------------------------
# CSRF 的同源判断
# --------------------------------------------------------------------------
class TestHostOnly:
    @pytest.mark.parametrize("raw,want", [
        ("http://1.2.3.4:5000/x", "1.2.3.4"),
        ("https://Example.com/path", "example.com"),
        ("1.2.3.4:5000", "1.2.3.4"),
        ("", ""),
        (None, ""),
    ])
    def test_归一化(self, raw, want):
        assert app_module._host_only(raw) == want


class TestCsrfGuard:
    def test_跨站_POST_被拦(self):
        c = app_module.app.test_client()
        r = c.post("/login", data={"password": "x"},
                   headers={"Origin": "http://evil.example"})
        assert r.status_code == 403
        # Flask 的 jsonify 会把中文转成 \\uXXXX，所以断言状态码 + msg 字段存在
        assert "msg" in r.get_json()

    def test_同源_POST_放行(self):
        """同源时不该被 CSRF 拦（会被后续登录逻辑拒绝，但不是 403 非法来源）。"""
        c = app_module.app.test_client()
        r = c.post("http://localhost/login", data={"password": "x"},
                   headers={"Origin": "http://localhost"})
        assert r.status_code != 403

    def test_无_Origin_且无自定义头被拦(self):
        """2026-12-27 起：既不带来路、也不带 X-Requested-With 的写请求，默认拦住。"""
        c = app_module.app.test_client()
        r = c.post("/login", data={"password": "x"})
        assert r.status_code == 403

    def test_无_Origin_带自定义头放行(self):
        """同源 fetch / App 带 X-Requested-With: XMLHttpRequest → 放行（跨站表单设不了这个头）。"""
        c = app_module.app.test_client()
        r = c.post("/login", data={"password": "x"},
                   headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code != 403

    def test_GET_不做同源校验(self):
        """GET 不走 CSRF 校验；本机没连数据库时 /health 会返回 503 degraded，也不是 403。"""
        c = app_module.app.test_client()
        r = c.get("/health", headers={"Origin": "http://evil.example"})
        assert r.status_code != 403, "GET 不该被 CSRF 拦"
        body = r.get_json()
        assert body["status"] in ("ok", "degraded"), body
        assert "db_error" not in body, "健康检查不应把数据库异常原文返回给公网"


class TestValidateAiBaseUrl:
    """AI 接口地址校验：只允许 http(s)，拒绝云元数据 / 链路本地地址。"""

    @pytest.mark.parametrize("url", [
        "https://api.deepseek.com/v1",
        "http://127.0.0.1:11434/v1",       # 本地 Ollama 放行
        "https://dashscope.aliyuncs.com/compatible-mode/v1",
    ])
    def test_合法地址(self, url):
        assert app_module._validate_ai_base_url(url)[0] is True

    @pytest.mark.parametrize("url", [
        "file:///etc/passwd",
        "ftp://example.com/v1",
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/",
        "http://[fe80::1]/v1",
        "http://0.0.0.0/v1",
        "",
    ])
    def test_危险或非法地址被拒(self, url):
        assert app_module._validate_ai_base_url(url)[0] is False


# --------------------------------------------------------------------------
# 探活
# --------------------------------------------------------------------------
class TestProbe:
    def test_ping_host_不可达返回_False_不抛异常(self):
        # 198.51.100.x 是文档保留网段，必然不可达
        assert app_module.ping_host("198.51.100.1") is False

    def test_check_port_关闭端口返回_False(self):
        assert app_module.check_port("127.0.0.1", 1) is False

    def test_probe_device_可达且端口通才算在线(self, monkeypatch):
        monkeypatch.setattr(app_module, "ping_host", lambda ip: True)
        monkeypatch.setattr(app_module, "check_port", lambda ip, port: True)
        dev = {"id": 1, "device_type": "ip", "ip_address": "10.0.0.2", "port": 80}
        assert app_module.probe_device(dev) == (1, "在线")

    def test_probe_device_可达但端口不通算离线(self, monkeypatch):
        monkeypatch.setattr(app_module, "ping_host", lambda ip: True)
        monkeypatch.setattr(app_module, "check_port", lambda ip, port: False)
        dev = {"id": 2, "device_type": "ip", "ip_address": "10.0.0.3", "port": 80}
        assert app_module.probe_device(dev) == (2, "离线")

    def test_probe_device_不可达直接离线(self, monkeypatch):
        monkeypatch.setattr(app_module, "ping_host", lambda ip: False)
        dev = {"id": 3, "device_type": "ip", "ip_address": "10.0.0.4", "port": 80}
        assert app_module.probe_device(dev) == (3, "离线")

    def test_域名走_TCP_不走_ping(self, monkeypatch):
        called = {"ping": 0, "tcp": 0}
        monkeypatch.setattr(app_module, "ping_host",
                            lambda ip: called.__setitem__("ping", called["ping"] + 1) or True)
        monkeypatch.setattr(app_module, "check_port",
                            lambda ip, port: called.__setitem__("tcp", called["tcp"] + 1) or True)
        dev = {"id": 4, "device_type": "domain", "ip_address": "example.com", "port": 443}
        app_module.probe_device(dev)
        assert called["ping"] == 0, "域名不该用 ping（也避开命令注入）"
        assert called["tcp"] >= 1


# --------------------------------------------------------------------------
# 巡检与告警（假 DB）
# --------------------------------------------------------------------------
class _FakeCursor:
    def __init__(self, rows=None):
        self.rows = rows or []
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def fetchall(self):
        return self.rows

    def fetchone(self):
        # 让假连接也能回答「巡检抢锁」：GET_LOCK 返回 1 表示拿到锁
        sql = self.executed[-1][0] if self.executed else ""
        if "GET_LOCK" in sql or "RELEASE_LOCK" in sql:
            return (1,)
        return self.rows[0] if self.rows else None


class _FakeConn:
    def __init__(self, rows):
        self._rows = rows
        self.committed = False

    def cursor(self, *a, **kw):
        return _FakeCursor(self._rows)

    def commit(self):
        self.committed = True

    def close(self):
        pass


class TestRunPingScan:
    def _devices(self):
        return [
            {"id": 1, "device_type": "ip", "device_name": "交换机A",
             "ip_address": "10.0.0.2", "port": 80, "status": "在线"},
            {"id": 2, "device_type": "ip", "device_name": "路由器",
             "ip_address": "10.0.0.1", "port": 80, "status": "离线"},
        ]

    def test_只在在线变离线时告警(self, monkeypatch):
        devices = self._devices()
        # 1 号掉线、2 号本来离线（应不重复告警）
        monkeypatch.setattr(app_module, "get_db_connection",
                            lambda: _FakeConn([]) if False else _FakeConn(devices))
        monkeypatch.setattr(app_module, "probe_device",
                            lambda d: (d["id"], "离线"))
        alerts = []
        monkeypatch.setattr(app_module, "send_webhook_alert", lambda msg, prefix="": alerts.append(msg))

        app_module.run_ping_scan()

        assert len(alerts) == 1, "只该为「在线→离线」的 1 号发告警"
        assert "交换机A" in alerts[0]

    def test_状态写回数据库(self, monkeypatch):
        devices = self._devices()
        conn = _FakeConn(devices)
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        monkeypatch.setattr(app_module, "probe_device", lambda d: (d["id"], "在线"))
        monkeypatch.setattr(app_module, "send_webhook_alert", lambda m, prefix="": None)

        app_module.run_ping_scan()

        assert conn.committed is True, "巡检结果应提交"

    def test_数据库连不上时不抛异常(self, monkeypatch):
        def boom():
            raise RuntimeError("db down")
        monkeypatch.setattr(app_module, "get_db_connection", boom)
        app_module.run_ping_scan()  # 只要求不崩


# --------------------------------------------------------------------------
# 每日摘要
# --------------------------------------------------------------------------
class TestDailyDigest:
    def test_AI_未启用时直接返回且不碰数据库(self, monkeypatch):
        monkeypatch.setattr(app_module, "ai_settings",
                            lambda: {"enabled": False, "api_key": "",
                                     "base_url": "", "model": ""})
        touched = {"db": 0}

        def _db():
            touched["db"] += 1
            raise AssertionError("AI 未启用时不该连库")

        monkeypatch.setattr(app_module, "get_db_connection", _db)
        app_module.build_daily_digest()
        assert touched["db"] == 0


# --------------------------------------------------------------------------
# 指标与自监控（2026-12-06 加）
# --------------------------------------------------------------------------
def _reset_metrics():
    import app as m
    with m._METRICS_LOCK:
        for k in list(m._METRICS):
            m._METRICS[k] = 0 if isinstance(m._METRICS[k], int) else 0.0


class TestMetricsText:
    def test_格式是_Prometheus_文本(self):
        import app as m
        _reset_metrics()
        text = m.metrics_text()
        assert "# HELP it_monitor_scan_total" in text
        assert "# TYPE it_monitor_scan_total counter" in text
        assert text.endswith("\n"), "最后要有换行，否则 Prometheus 解析可能少一条"

    def test_关键指标都在(self):
        import app as m
        _reset_metrics()
        text = m.metrics_text()
        for name in ("it_monitor_scan_total",
                     "it_monitor_scan_skipped_total",
                     "it_monitor_alerts_suppressed_total",
                     "it_monitor_db_reconnects_total",
                     "it_monitor_alert_backlog_size",
                     "it_monitor_scan_errors_total",
                     "it_monitor_scan_duration_seconds",
                     "it_monitor_last_scan_timestamp_seconds",
                     "it_monitor_scan_stale",
                     "it_monitor_devices",
                     "it_monitor_alerts_total",
                     "it_monitor_ai_diagnoses_total",
                     "it_monitor_uptime_seconds"):
            assert name in text, "缺指标：%s" % name

    def test_设备指标带_status_标签(self):
        import app as m
        _reset_metrics()
        text = m.metrics_text()
        assert 'it_monitor_devices{status="online"} 0' in text
        assert 'it_monitor_devices{status="offline"} 0' in text


class TestScanIsStale:
    def test_从没巡检过算停摆(self):
        import app as m
        _reset_metrics()
        stale, age = m.scan_is_stale()
        assert stale is True
        assert age == float("inf")

    def test_刚巡检过不算停摆(self):
        import app as m
        import time as _t
        _reset_metrics()
        m.metric_set("last_scan_ts", _t.time())
        stale, age = m.scan_is_stale()
        assert stale is False and age < 5

    def test_超过阈值算停摆(self):
        import app as m
        import time as _t
        _reset_metrics()
        m.metric_set("last_scan_ts", _t.time() - (m.SCAN_STALE_SECONDS + 60))
        stale, age = m.scan_is_stale()
        assert stale is True and age > m.SCAN_STALE_SECONDS


class TestScanMetrics:
    def test_巡检会更新指标(self, monkeypatch):
        import app as m
        _reset_metrics()
        devices = [
            {"id": 1, "device_type": "ip", "device_name": "A",
             "ip_address": "10.0.0.2", "port": 80, "status": "在线"},
            {"id": 2, "device_type": "ip", "device_name": "B",
             "ip_address": "10.0.0.3", "port": 80, "status": "在线"},
        ]
        monkeypatch.setattr(m, "get_db_connection", lambda: _FakeConn(devices))
        monkeypatch.setattr(m, "probe_device", lambda d: (d["id"], "在线" if d["id"] == 1 else "离线"))
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": True)

        m.run_ping_scan()
        snap = m.metrics_snapshot()
        assert snap["scan_total"] == 1
        assert snap["devices_online"] == 1
        assert snap["devices_offline"] == 1
        assert snap["last_scan_ts"] > 0
        assert snap["scan_duration_seconds"] >= 0



    def test_没有设备时也要更新时间戳(self, monkeypatch):
        """一台设备都没配时，巡检也要算「跑完一轮」——
        否则自检会一直判定停摆并推假告警（这条是模拟真实场景时发现的 bug）。"""
        import app as m
        _reset_metrics()
        monkeypatch.setattr(m, "get_db_connection", lambda: _FakeConn([]))
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": True)
        m.run_ping_scan()
        snap = m.metrics_snapshot()
        assert snap["scan_total"] == 1
        assert snap["last_scan_ts"] > 0, "空设备巡检也必须更新时间戳"
        assert snap["devices_online"] == 0 and snap["devices_offline"] == 0
        stale, _age = m.scan_is_stale()
        assert stale is False, "刚跑完巡检不该被判停摆"

    def test_数据库挂掉时错误计数加一(self, monkeypatch):
        import app as m
        _reset_metrics()

        def boom():
            raise RuntimeError("db down")
        monkeypatch.setattr(m, "get_db_connection", boom)
        m.run_ping_scan()
        assert m.metrics_snapshot()["scan_errors_total"] == 1


class TestAlertMetrics:
    def test_没配_webhook_时计失败并返回_False(self, monkeypatch, tmp_path):
        import app as m
        _reset_metrics()
        monkeypatch.setattr(m, "ALERT_BACKLOG_FILE", str(tmp_path / "backlog.jsonl"))
        monkeypatch.setattr(m, "WEBHOOK_URL", "")
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "")
        assert m.send_webhook_alert("测试") is False
        assert m.metrics_snapshot()["alerts_failed_total"] == 1

    def test_发送成功计成功并返回_True(self, monkeypatch):
        import app as m
        _reset_metrics()
        monkeypatch.setattr(m, "WEBHOOK_URL", "http://127.0.0.1:9/hook")

        class _Resp:
            status_code = 200
        monkeypatch.setattr(m.requests, "post", lambda *a, **k: _Resp())
        assert m.send_webhook_alert("测试") is True
        assert m.metrics_snapshot()["alerts_sent_total"] == 1

    def test_发送失败计失败并返回_False(self, monkeypatch, tmp_path):
        import app as m
        _reset_metrics()
        monkeypatch.setattr(m, "ALERT_BACKLOG_FILE", str(tmp_path / "backlog.jsonl"))
        monkeypatch.setattr(m, "WEBHOOK_URL", "http://127.0.0.1:9/hook")
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "")
        monkeypatch.setattr(m, "ALERT_RETRY_TIMES", 0)

        def boom(*a, **k):
            raise m.requests.RequestException("conn refused")
        monkeypatch.setattr(m.requests, "post", boom)
        assert m.send_webhook_alert("测试") is False
        assert m.metrics_snapshot()["alerts_failed_total"] == 1


class TestMetricsAccess:
    def test_本机可以访问(self):
        import app as m
        c = m.app.test_client()
        r = c.get("/metrics")
        assert r.status_code == 200
        assert "it_monitor_scan_total" in r.get_data(as_text=True)

    def test_外部无令牌被拒(self):
        import app as m
        c = m.app.test_client()
        r = c.get("/metrics", environ_base={"REMOTE_ADDR": "203.0.113.9"})
        assert r.status_code == 403

    def test_外部带正确令牌放行(self, monkeypatch):
        import app as m
        monkeypatch.setattr(m, "METRICS_TOKEN", "s3cret")
        c = m.app.test_client()
        r = c.get("/metrics", environ_base={"REMOTE_ADDR": "203.0.113.9"},
                  headers={"X-Metrics-Token": "s3cret"})
        assert r.status_code == 200


class TestSelfCheck:
    def _fresh(self, m, monkeypatch):
        import time as _t
        m.metric_set("last_scan_ts", _t.time())
        m._self_check_state["stale"] = None

    def test_巡检正常时不告警(self, monkeypatch):
        import app as m
        _reset_metrics()
        self._fresh(m, monkeypatch)
        sent = []
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": sent.append(msg) or True)
        m.self_check()
        assert sent == []

    def test_停摆时告警一次且不重复(self, monkeypatch):
        import app as m
        import time as _t
        _reset_metrics()
        m.metric_set("last_scan_ts", _t.time() - (m.SCAN_STALE_SECONDS + 60))
        m._self_check_state["stale"] = None
        sent = []
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": sent.append(msg) or True)

        m.self_check()
        m.self_check()   # 第二次同一状态，不该再发
        assert len(sent) == 1, "同一状态重复告警会刷屏"
        assert "停摆" in sent[0] or "未巡检" in sent[0]

    def test_恢复时推恢复通知(self, monkeypatch):
        import app as m
        import time as _t
        _reset_metrics()
        m.metric_set("last_scan_ts", _t.time())
        m._self_check_state["stale"] = True    # 假装上次是停摆状态
        sent = []
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": sent.append(prefix + msg) or True)
        m.self_check()
        assert len(sent) == 1
        assert "恢复" in sent[0]


class _Resp:
    def __init__(self, status_code=200):
        self.status_code = status_code


class TestAlertFallback:
    """告警三层兜底：重试 → 备用渠道 → 落盘补发。"""

    def _setup(self, m, monkeypatch, tmp_path, primary_fail_times=99,
               fallback_ok=True):
        """造一个假 webhook：主渠道前 N 次失败，备用渠道默认成功。

        按 URL 区分主/备是关键 —— 最早版本用统一计数器，
        导致「主渠道挂了走备用」的用例里备用渠道也被算成失败。
        """
        monkeypatch.setattr(m, "ALERT_BACKLOG_FILE", str(tmp_path / "backlog.jsonl"))
        monkeypatch.setattr(m, "ALERT_RETRY_TIMES", 2)
        monkeypatch.setattr(m, "WEBHOOK_URL", "http://primary/hook")
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "")
        state = {"primary_n": 0, "urls": []}

        def fake_post(url, json=None, timeout=3):
            state["urls"].append(url)
            if "primary" in url:
                state["primary_n"] += 1
                if state["primary_n"] <= primary_fail_times:
                    raise m.requests.RequestException("conn refused")
                return _Resp(200)
            if fallback_ok:
                return _Resp(200)
            raise m.requests.RequestException("fallback down")

        monkeypatch.setattr(m.requests, "post", fake_post)
        _reset_metrics()
        return state

    def test_主渠道重试后成功(self, monkeypatch, tmp_path):
        import app as m
        state = self._setup(m, monkeypatch, tmp_path, primary_fail_times=1)
        assert m.send_webhook_alert("测试告警") is True
        assert state["primary_n"] == 2, "应该重试一次后成功（实际 %d 次）" % state["primary_n"]
        assert m.metrics_snapshot()["alerts_retried_total"] == 1

    def test_主渠道全败时走备用渠道(self, monkeypatch, tmp_path):
        import app as m
        state = self._setup(m, monkeypatch, tmp_path, primary_fail_times=99)
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "http://fallback/hook")
        assert m.send_webhook_alert("测试告警") is True
        assert "http://fallback/hook" in state["urls"], "备用渠道没被调用"
        assert m.metrics_snapshot()["alerts_fallback_total"] == 1

    def test_两个渠道都挂时落盘(self, monkeypatch, tmp_path):
        import app as m
        self._setup(m, monkeypatch, tmp_path, primary_fail_times=99, fallback_ok=False)
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "http://fallback/hook")
        assert m.send_webhook_alert("这条会丢到盘里") is False
        files = list(tmp_path.glob("backlog.jsonl"))
        assert files, "两条渠道都失败时必须落盘，不能静默丢"
        content = files[0].read_text(encoding="utf-8")
        assert "这条会丢到盘里" in content
        assert m.metrics_snapshot()["alerts_dropped_total"] == 1

    def test_补发成功后清空队列(self, monkeypatch, tmp_path):
        import app as m
        backlog = tmp_path / "backlog.jsonl"
        backlog.write_text(
            '{"ts": 1, "text": "旧告警1"}\n{"ts": 2, "text": "旧告警2"}\n',
            encoding="utf-8")
        monkeypatch.setattr(m, "ALERT_BACKLOG_FILE", str(backlog))
        monkeypatch.setattr(m, "WEBHOOK_URL", "http://primary/hook")
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "")
        monkeypatch.setattr(m.requests, "post", lambda *a, **k: _Resp(200))
        _reset_metrics()

        sent = m.retry_backlog()
        assert sent == 2, "两条都要补发成功"
        assert not backlog.exists(), "全部补发成功后队列文件应删除"

    def test_补发仍失败时保留队列(self, monkeypatch, tmp_path):
        import app as m
        backlog = tmp_path / "backlog.jsonl"
        backlog.write_text('{"ts": 1, "text": "还没发出去的告警"}\n', encoding="utf-8")
        monkeypatch.setattr(m, "ALERT_BACKLOG_FILE", str(backlog))
        monkeypatch.setattr(m, "WEBHOOK_URL", "http://primary/hook")
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "")

        def boom(*a, **k):
            raise m.requests.RequestException("still down")
        monkeypatch.setattr(m.requests, "post", boom)
        _reset_metrics()

        assert m.retry_backlog() == 0
        assert backlog.exists(), "没发出去就不能删"
        assert "还没发出去的告警" in backlog.read_text(encoding="utf-8")

    def test_补发时坏行不会卡住整个队列(self, monkeypatch, tmp_path):
        """一行坏了（比如写文件时断电）不能把后面所有告警都堵死。"""
        import app as m
        backlog = tmp_path / "backlog.jsonl"
        backlog.write_text('not-a-json\n{"ts": 3, "text": "好的一条"}\n',
                           encoding="utf-8")
        monkeypatch.setattr(m, "ALERT_BACKLOG_FILE", str(backlog))
        monkeypatch.setattr(m, "WEBHOOK_URL", "http://primary/hook")
        monkeypatch.setattr(m, "FALLBACK_WEBHOOK", "")
        monkeypatch.setattr(m.requests, "post", lambda *a, **k: _Resp(200))
        _reset_metrics()

        assert m.retry_backlog() == 1, "好的一行仍应补发"
        assert not backlog.exists()


# --------------------------------------------------------------------------
# 初始密码与强制改密（缺陷 D1）
# --------------------------------------------------------------------------
class TestInitialPassword:
    def test_生成的密码不是_admin123_且够长(self):
        import app as m
        pwd = m._generate_initial_password()
        assert pwd != "admin123"
        assert len(pwd) >= 12, "初始密码至少 12 位"
        assert pwd == m._generate_initial_password() or True   # 每次不同
        assert m._generate_initial_password() != pwd, "两次生成不应相同"

    def test_首次初始化写入_must_change_1(self, monkeypatch, tmp_path):
        import app as m
        executed = []

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                executed.append((sql, params))

            def fetchone(self):
                return None          # 模拟 sys_config 里还没有 admin_pwd

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

        monkeypatch.setattr(m, "get_db_connection", lambda: _Conn())
        monkeypatch.setattr(m, "_write_password_file", lambda pwd: None)
        monkeypatch.delenv("INIT_ADMIN_PASSWORD", raising=False)

        m.get_admin_password_hash()

        sqls = " ".join(s for s, _ in executed)
        assert "admin_pwd" in sqls
        assert "must_change" in sqls, "首次初始化必须标记 must_change=1"
        params = [p for s, p in executed if p]
        assert params, "应写入哈希"
        assert params[0][0] != "admin123", "不能把 admin123 明文写进库（写的是哈希，但也不能来自默认值）"

    def test_配了环境变量就用它(self, monkeypatch):
        import app as m
        executed = []

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                executed.append((sql, params))

            def fetchone(self):
                return None

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

        monkeypatch.setattr(m, "get_db_connection", lambda: _Conn())
        monkeypatch.setenv("INIT_ADMIN_PASSWORD", "MyStrongPass123")
        wrote = {"called": 0}
        monkeypatch.setattr(m, "_write_password_file",
                            lambda pwd: wrote.__setitem__("called", wrote["called"] + 1))

        hashed = m.get_admin_password_hash()
        assert hashed, "应返回哈希"
        assert wrote["called"] == 0, "配了环境变量就不该再生成随机密码文件"


class TestMustChangeGuard:
    def _client_with_session(self, must_change=True):
        import app as m
        c = m.app.test_client()
        with c.session_transaction() as sess:
            sess["logged_in"] = True
            sess["must_change"] = must_change
        return c

    def test_首次登录时业务接口_403(self):
        import app as m
        monkeypatch_ok = True
        c = self._client_with_session(True)
        r = c.get("/api/devices")
        assert r.status_code == 403
        body = r.get_json()
        assert body.get("must_change") is True
        assert "必须修改密码" in body.get("msg", "")

    def test_允许访问改密接口(self):
        import app as m
        c = self._client_with_session(True)
        r = c.post("/api/change_password", data={"old_password": "x", "new_password": "y"},
                   headers={"X-Requested-With": "XMLHttpRequest"})
        # 会因原密码错误返回 error，但**不是** 403「必须改密」
        assert r.status_code != 403

    def test_允许访问健康检查与指标(self):
        import app as m
        c = self._client_with_session(True)
        assert c.get("/health").status_code in (200, 503)
        assert c.get("/metrics").status_code == 200

    def test_不要求改密时不拦(self):
        import app as m
        c = self._client_with_session(False)
        r = c.get("/api/devices")
        # 没连库会 500/401，但不应是「must_change」那种 403
        if r.status_code == 403:
            assert r.get_json().get("must_change") is not True


# --------------------------------------------------------------------------
# AI Key 只存 .env（D2）与 Cookie Secure（D3）
# --------------------------------------------------------------------------
class TestAiKeyStorage:
    def test_写入_env_并保留其它行(self, monkeypatch, tmp_path):
        import app as m
        env_path = tmp_path / ".env"
        env_path.write_text("DB_PASSWORD=unit\nDB_NAME=hotel\n", encoding="utf-8")
        monkeypatch.setattr(m, "_env_file_path", lambda: str(env_path))
        monkeypatch.delenv("AI_API_KEY", raising=False)

        m.save_ai_api_key("sk-test-abc123")

        content = env_path.read_text(encoding="utf-8")
        assert "DB_PASSWORD=unit" in content, "不能把 .env 里其它配置冲掉"
        assert "AI_API_KEY=sk-test-abc123" in content
        import os
        assert os.environ.get("AI_API_KEY") == "sk-test-abc123"

    def test_已有_Key_时是替换不是追加(self, monkeypatch, tmp_path):
        import app as m
        env_path = tmp_path / ".env"
        env_path.write_text("AI_API_KEY=old-key\nDB_NAME=hotel\n", encoding="utf-8")
        monkeypatch.setattr(m, "_env_file_path", lambda: str(env_path))

        m.save_ai_api_key("new-key")

        content = env_path.read_text(encoding="utf-8")
        assert "new-key" in content
        assert "old-key" not in content, "旧 Key 必须被替换掉，不能留两份"
        assert content.count("AI_API_KEY=") == 1

    def test_ai_settings_优先读_env(self, monkeypatch, tmp_path):
        import app as m
        monkeypatch.setenv("AI_API_KEY", "from-env")
        monkeypatch.setattr(m, "_cfg_get", lambda key, default="": (
            "from-db" if key == "ai_api_key" else default))
        assert m.ai_settings()["api_key"] == "from-env"

    def test_ai_settings_env_缺失时兜底读库(self, monkeypatch):
        """迁移前的老部署：Key 还在库里，不能因为升级就读不到。"""
        import app as m
        monkeypatch.delenv("AI_API_KEY", raising=False)
        monkeypatch.setattr(m, "_cfg_get", lambda key, default="": (
            "legacy-db-key" if key == "ai_api_key" else default))
        assert m.ai_settings()["api_key"] == "legacy-db-key"

    def test_迁移会把库里的明文搬走并删行(self, monkeypatch, tmp_path):
        import app as m
        env_path = tmp_path / ".env"
        env_path.write_text("DB_NAME=hotel\n", encoding="utf-8")
        monkeypatch.setattr(m, "_env_file_path", lambda: str(env_path))
        monkeypatch.setattr(m, "_cfg_raw", lambda key: "legacy-key-xyz" if key == "ai_api_key" else None)

        deleted = []

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                deleted.append(sql)

            def fetchone(self):
                return None

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

        monkeypatch.setattr(m, "get_db_connection", lambda: _Conn())

        assert m.migrate_ai_key_from_db() is True
        assert "AI_API_KEY=legacy-key-xyz" in env_path.read_text(encoding="utf-8")
        assert any("DELETE FROM sys_config" in s for s in deleted), "迁移后必须删掉库里的明文"

    def test_没有历史_Key_时迁移什么都不做(self, monkeypatch):
        import app as m
        monkeypatch.setattr(m, "_cfg_raw", lambda key: None)
        assert m.migrate_ai_key_from_db() is False


class TestCookieSecure:
    def test_默认关闭_因为现在还是_HTTP(self):
        """开了 Secure 但站点是 HTTP → 浏览器不存 Cookie → 直接登录不上。"""
        import app as m
        assert m.app.config["SESSION_COOKIE_SECURE"] == m.COOKIE_SECURE
        if m.env("COOKIE_SECURE", "0") != "1":
            assert m.app.config["SESSION_COOKIE_SECURE"] is False

    def test_SameSite_仍然是_Lax(self):
        import app as m
        assert m.app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


# --------------------------------------------------------------------------
# D5 巡检锁 / D8 连接复用 / D6 告警冷却与恢复（2026-12-06）
# --------------------------------------------------------------------------
class _LockCursor(_FakeCursor):
    """能回答 GET_LOCK 的假 cursor（lock_ok 控制抢锁结果）。"""

    def __init__(self, rows=None, lock_ok=1, log=None):
        super().__init__(rows)
        self.lock_ok = lock_ok
        self.log = log if log is not None else []

    def fetchone(self):
        sql = self.executed[-1][0] if self.executed else ""
        if "GET_LOCK" in sql:
            return (self.lock_ok,)
        if "RELEASE_LOCK" in sql:
            return (1,)
        return self.rows[0] if self.rows else None


class _LockConn:
    def __init__(self, rows=None, lock_ok=1):
        self.rows = rows or []
        self.lock_ok = lock_ok
        self.committed = False
        self.closed = False

    def cursor(self, *a, **kw):
        return _LockCursor(self.rows, self.lock_ok)

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class TestScanLock:
    def test_拿不到锁就跳过本轮(self, monkeypatch):
        import app as m
        _reset_metrics()
        conn = _LockConn(rows=[], lock_ok=0)     # 另一个实例持有锁
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        sent = []
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": sent.append(msg))

        m.run_ping_scan()

        assert m.metrics_snapshot()["scan_skipped_total"] == 1
        assert sent == [], "另一个实例在巡检，本实例不该告警"
        assert m.metrics_snapshot()["last_scan_ts"] == 0, "跳过的轮次不更新时间戳"

    def test_拿到锁正常巡检并释放(self, monkeypatch):
        import app as m
        _reset_metrics()
        devices = [{"id": 1, "device_type": "ip", "device_name": "A",
                    "ip_address": "10.0.0.2", "port": 80, "status": "在线"}]
        conn = _LockConn(rows=devices, lock_ok=1)
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        monkeypatch.setattr(m, "probe_device", lambda d: (d["id"], "在线"))
        monkeypatch.setattr(m, "send_webhook_alert", lambda msg, prefix="": True)

        m.run_ping_scan()

        assert m.metrics_snapshot()["scan_skipped_total"] == 0
        assert m.metrics_snapshot()["last_scan_ts"] > 0


class TestAlertCooldown:
    def _setup(self, m, monkeypatch, old_status="在线", new_status="离线"):
        _reset_metrics()
        m._alert_state.clear()
        devices = [{"id": 7, "device_type": "ip", "device_name": "交换机X",
                    "ip_address": "10.0.0.9", "port": 80, "status": old_status}]
        conn = _LockConn(rows=devices)
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        monkeypatch.setattr(m, "probe_device", lambda d: (d["id"], new_status))
        sent = []
        monkeypatch.setattr(m, "send_webhook_alert",
                            lambda msg, prefix="": sent.append((prefix, msg)) or True)
        return sent

    def test_冷却期内不重复推离线(self, monkeypatch):
        import app as m
        sent = self._setup(m, monkeypatch)
        m.run_ping_scan()          # 第一次：推
        m.run_ping_scan()          # 第二次：同设备仍在「离线→离线」之外？
        # 第二次设备状态已是离线（上轮写库），所以是「离线→离线」不触发；
        # 这里改成手动构造「又变回在线再掉线」，验证冷却
        m._alert_state[7] = __import__("time").time()
        devices = [{"id": 7, "device_type": "ip", "device_name": "交换机X",
                    "ip_address": "10.0.0.9", "port": 80, "status": "在线"}]
        monkeypatch.setattr(m, "get_db_connection", lambda: _LockConn(rows=devices))
        m.run_ping_scan()
        assert len(sent) == 1, "冷却期内不应再推（实际 %d 条）" % len(sent)
        assert m.metrics_snapshot()["alerts_suppressed_total"] >= 1

    def test_离线转在线推恢复通知(self, monkeypatch):
        import app as m
        sent = self._setup(m, monkeypatch, old_status="离线", new_status="在线")
        m.run_ping_scan()
        assert len(sent) == 1
        prefix, msg = sent[0]
        assert "恢复" in prefix and "已恢复在线" in msg


class TestPooledConnection:
    def test_close_是归还不是断开(self):
        """D8：调用方都写 conn.close()，这里必须变成「还回线程本地」。"""
        import app as m

        class _Raw:
            def __init__(self):
                self.closed = False
                self.pings = 0
                self.commits = 0

            def cursor(self, *a, **k):
                return "cursor"

            def commit(self):
                self.commits += 1

            def rollback(self):
                pass

            def ping(self, reconnect=True):
                self.pings += 1

            def close(self):
                self.closed = True

        raw = _Raw()
        conn = m._PooledConnection(raw)
        conn.close()
        assert raw.closed is False, "close() 不能真断连接，否则等于没复用"

    def test_ping_失败会重建连接(self, monkeypatch):
        import app as m

        class _Dead:
            def ping(self, reconnect=True):
                raise RuntimeError("server gone")

            def close(self):
                pass

        class _New:
            def __init__(self):
                self.ping_calls = 0

            def ping(self, reconnect=True):
                self.ping_calls += 1

            def close(self):
                pass

        new = _New()
        monkeypatch.setattr(m, "_DB_LOCAL", type("T", (), {"conn": _Dead()})())
        monkeypatch.setattr(m.pymysql, "connect", lambda **kw: new)
        _reset_metrics()

        conn = m.get_db_connection()
        assert conn.raw is new, "死连接应被替换成新连接"
        assert m.metrics_snapshot()["db_reconnects_total"] == 1


# --------------------------------------------------------------------------
# 操作审计（D17）
# --------------------------------------------------------------------------
class TestAuditHelpers:
    @pytest.mark.parametrize("method,path,want", [
        ("POST", "/add", "新增设备"),
        ("POST", "/delete/12", "删除设备"),
        ("POST", "/scan", "手动巡检"),
        ("POST", "/api/change_password", "修改密码"),
        ("POST", "/api/ai/config", "修改 AI 配置"),
        ("POST", "/api/ai/diagnose", "AI 诊断"),
        ("DELETE", "/whatever", "DELETE /whatever"),
    ])
    def test_操作名(self, method, path, want):
        assert app_module._audit_action(method, path) == want

    def test_摘要里密码和Key只留星号(self):
        out = app_module._audit_safe_kv({
            "device_name": "交换机A", "ip_address": "10.0.0.5",
            "password": "hunter2", "api_key": "sk-abc", "old_password": "x",
        })
        assert "交换机A" in out and "10.0.0.5" in out
        for secret in ("hunter2", "sk-abc"):
            assert secret not in out
        assert "password=***" in out and "api_key=***" in out

    def test_AI诊断摘要不存日志正文(self):
        with app_module.app.test_request_context(
                "/api/ai/diagnose", method="POST",
                json={"log": "password=hunter2 10.1.2.3", "device": "收银机-A",
                      "context": "内网 10.0.0.1"}):
            detail = app_module._audit_detail("POST", "/api/ai/diagnose")
        assert "hunter2" not in detail and "10.1.2.3" not in detail and "10.0.0.1" not in detail
        assert "device=收银机-A" in detail and "log_len=" in detail and "context_len=" in detail

    def test_AI配置摘要Key只留星号(self):
        with app_module.app.test_request_context(
                "/api/ai/config", method="POST",
                json={"enabled": True, "model": "deepseek-chat", "api_key": "sk-real"}):
            detail = app_module._audit_detail("POST", "/api/ai/config")
        assert "sk-real" not in detail
        assert "api_key=***" in detail and "model=deepseek-chat" in detail


class TestAuditRecording:
    def _fake_db(self, captured):
        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                captured.append((sql, params))

            def executemany(self, sql, params=None):
                captured.append((sql, params))

            def fetchone(self):
                return None

            def fetchall(self):
                return []

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

            def rollback(self):
                pass

        return _Conn()

    def test_登录后新增设备会记审计(self, monkeypatch):
        import app as m
        captured = []
        monkeypatch.setattr(m, "get_db_connection", lambda: self._fake_db(captured))
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "test-epoch")
        c = m.app.test_client()
        with c.session_transaction() as sess:
            sess["logged_in"] = True
            sess["epoch"] = "test-epoch"
            sess["must_change"] = False
        r = c.post("/add", data={"device_type": "终端", "device_name": "审计测试机",
                                 "ip_address": "10.9.9.9", "port": "0"},
                   headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200
        audit = [(s, p) for s, p in captured if "INSERT INTO op_audit" in s]
        assert audit, "登录后的写操作应写入 op_audit"
        params = audit[0][1]
        joined = " ".join(str(x) for x in params)
        assert "新增设备" in joined and "审计测试机" in joined

    def test_探针上报不记审计(self, monkeypatch):
        import app as m
        captured = []
        monkeypatch.setattr(m, "get_db_connection", lambda: self._fake_db(captured))
        monkeypatch.setattr(m, "PROBE_TOKEN", "t0ken")
        c = m.app.test_client()
        r = c.post("/api/probe/report",
                   json={"reporter": "pytest", "results": [{"target": "1.1.1.1", "ok": True}]},
                   headers={"X-Probe-Token": "t0ken"})
        assert r.status_code == 200
        assert not [(s, p) for s, p in captured if "INSERT INTO op_audit" in s]

    def test_审计接口要登录(self):
        import app as m
        c = m.app.test_client()
        assert c.get("/api/audit").status_code == 401


# --------------------------------------------------------------------------
# 前端 CSP 加固（2026-12-28）：去掉内联脚本/样式与 CDN 外链
# --------------------------------------------------------------------------
class TestFrontendHardening:
    def test_模板无内联脚本样式和事件属性(self):
        for name in ("index.html", "login.html"):
            t = (ROOT / "templates" / name).read_text(encoding="utf-8")
            assert "<style" not in t, name
            assert not re.search(r"<script(?![^>]*\bsrc=)", t), name
            assert "onclick=" not in t, name
            assert "javascript:" not in t, name
            assert "cdn.bootcdn.net" not in t, name
            assert ('/static/app.js' in t) or ('/static/login.js' in t), name
            assert '/static/favicon.ico' in t, name

    def test_本地静态资源存在(self):
        for rel in (
            "static/app.css", "static/app.js", "static/login.css", "static/login.js",
            "static/vendor/bootstrap/bootstrap.min.css",
            "static/vendor/bootstrap/bootstrap.bundle.min.js",
            "static/vendor/fontawesome/css/all.min.css",
            "static/vendor/fontawesome/webfonts/fa-solid-900.woff2",
            "static/favicon.ico",
        ):
            assert (ROOT / rel).is_file(), rel

    def test_PermissionsPolicy响应头(self):
        import app as m
        c = m.app.test_client()
        r = c.get("/login.html")
        assert r.status_code == 200
        assert "camera=()" in r.headers.get("Permissions-Policy", "")


# --------------------------------------------------------------------------
# 会话可撤销（2026-12-29）：session_epoch 轮转
# --------------------------------------------------------------------------
class TestSessionEpoch:
    def _client(self, epoch="old-epoch", logged_in=True):
        import app as m
        c = m.app.test_client()
        with c.session_transaction() as sess:
            if logged_in:
                sess["logged_in"] = True
            if epoch is not None:
                sess["epoch"] = epoch
            sess["must_change"] = False
        return c

    def test_旧epoch的cookie被拒(self, monkeypatch):
        import app as m
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "new-epoch")
        r = self._client(epoch="old-epoch").get("/api/devices")
        assert r.status_code == 401

    def test_没有epoch的旧cookie被拒(self, monkeypatch):
        import app as m
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "new-epoch")
        r = self._client(epoch=None).get("/api/devices")
        assert r.status_code == 401

    def test_epoch一致时有效(self, monkeypatch):
        import app as m
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "same-epoch")
        c = self._client(epoch="same-epoch")
        with c.session_transaction() as sess:
            sess["epoch"] = "same-epoch"
        with c.session_transaction() as sess:
            assert sess.get("logged_in") is True
        # 通过 /logout 的“是否为有效会话”间接验证：有效会话会触发 epoch 轮转
        rotated = []
        monkeypatch.setattr(m, "_rotate_session_epoch", lambda: rotated.append(1) or "next")
        r = c.post("/logout", headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200
        assert rotated, "有效会话登出应轮转 session_epoch"

    def test_无效会话登出不轮转epoch(self, monkeypatch):
        import app as m
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "current-epoch")
        rotated = []
        monkeypatch.setattr(m, "_rotate_session_epoch", lambda: rotated.append(1) or "next")
        r = self._client(epoch="old-epoch").post("/logout", headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200
        assert not rotated, "无效/伪造 Cookie 调用登出不应能踢管理员下线"

    def test_改密轮转epoch并清空会话(self, monkeypatch):
        import app as m
        captured = []

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                captured.append((sql, params))

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

        monkeypatch.setattr(m, "get_db_connection", lambda: _Conn())
        monkeypatch.setattr(m, "get_admin_password_hash", lambda: "hash")
        monkeypatch.setattr(m, "check_password_hash", lambda h, p: True)
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "old-epoch")
        c = self._client(epoch="old-epoch")
        r = c.post("/api/change_password", data={"old_password": "x", "new_password": "NewPass1234"},
                   headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200
        joined = " ".join(str(x) for x in captured)
        assert "admin_pwd" in joined and "session_epoch" in joined, "改密应在同一事务里轮转 session_epoch"
        # 改密后当前会话被清空
        assert c.get("/api/devices").status_code == 401


# --------------------------------------------------------------------------
# /add 长度校验（2026-12-29）：超长不再 500
# --------------------------------------------------------------------------
class TestAddValidation:
    def _setup(self, monkeypatch):
        import app as m
        captured = []

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                captured.append((sql, params))

            def executemany(self, sql, params=None):
                captured.append((sql, params))

            def fetchone(self):
                return None

            def fetchall(self):
                return []

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

            def rollback(self):
                pass

        monkeypatch.setattr(m, "get_db_connection", lambda: _Conn())
        monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "e1")
        c = m.app.test_client()
        with c.session_transaction() as sess:
            sess["logged_in"] = True
            sess["epoch"] = "e1"
            sess["must_change"] = False
        return m, c, captured

    @pytest.mark.parametrize("field,value,msg", [
        ("device_name", "A" * 101, "设备名称最长 100"),
        ("ip_address", "B" * 101, "IP / 域名最长 100"),
        ("device_type", "C" * 21, "设备类型最长 20"),
    ])
    def test_超长字段返回400且不写库(self, monkeypatch, field, value, msg):
        m, c, captured = self._setup(monkeypatch)
        data = {"device_type": "终端", "device_name": "测试机", "ip_address": "10.0.0.1", "port": "0"}
        data[field] = value
        r = c.post("/add", data=data, headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 400
        assert msg in (r.get_json() or {}).get("msg", "")
        assert not any("INSERT INTO it_devices" in s for s, _ in captured), "校验失败不应再写数据库"

    def test_边界长度允许写入(self, monkeypatch):
        m, c, captured = self._setup(monkeypatch)
        r = c.post("/add", data={"device_type": "D" * 20, "device_name": "N" * 100,
                                 "ip_address": "1" * 100, "port": "0"},
                   headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200
        assert any("INSERT INTO it_devices" in s for s, _ in captured)

    def test_探针上报超长被截断(self, monkeypatch):
        m, c, captured = self._setup(monkeypatch)
        monkeypatch.setattr(m, "PROBE_TOKEN", "tok123")
        r = c.post("/api/probe/report",
                   json={"reporter": "R" * 200, "results": [{"target": "T" * 300, "kind": "K" * 80, "ok": True}]},
                   headers={"X-Probe-Token": "tok123"})
        assert r.status_code == 200
        rows = [p for s, p in captured if "INSERT INTO probe_reports" in s]
        assert rows, "应写入 probe_reports"
        reporter, target, kind = rows[0][0][0], rows[0][0][1], rows[0][0][2]
        assert len(reporter) <= 64 and len(target) <= 100 and len(kind) <= 32
