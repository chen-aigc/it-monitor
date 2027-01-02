# -*- coding: utf-8 -*-
"""路由级单元测试（Flask test_client + 假 DB / mock，不连真库、不联网）。

补齐 test_units.py 没覆盖到的路由分支：
    /api/probe/report（探针上报）、/api/ai/config、/api/ai/diagnose、/api/ai/digests、
    /api/audit、/api/devices、/add、/delete/<id>、/scan、/login（锁定/成功/异常）
"""
import datetime
import time

import pytest

import app as app_module
import ai_service

XHR = {"X-Requested-With": "XMLHttpRequest"}
EPOCH = "unit-epoch"


class _Cur:
    def __init__(self, conn):
        self.conn = conn
        self.item = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.conn.queries.append((sql, params))
        self.item = self.conn.results.pop(0) if self.conn.results else []
        return self

    def executemany(self, sql, rows):
        self.conn.queries.append((sql, list(rows)))

    def fetchall(self):
        return self.item

    def fetchone(self):
        return self.item[0] if self.item else None


class _Conn:
    def __init__(self, results=None):
        self.results = list(results or [])
        self.queries = []
        self.closed = False
        self.committed = False

    def cursor(self, *a, **k):
        return _Cur(self)

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


def _login_client(monkeypatch):
    monkeypatch.setattr(app_module, "_get_session_epoch", lambda create=False: EPOCH)
    c = app_module.app.test_client()
    with c.session_transaction() as sess:
        sess["logged_in"] = True
        sess["must_change"] = False
        sess["epoch"] = EPOCH
    return c


# --------------------------------------------------------------------------- /api/probe/report
class TestProbeReportRoute:
    def test_disabled_when_no_token(self, monkeypatch):
        monkeypatch.setattr(app_module, "PROBE_TOKEN", "")
        r = app_module.app.test_client().post("/api/probe/report", json={"results": [{"target": "1.1.1.1"}]})
        assert r.status_code == 503

    def test_bad_token_and_body_token(self, monkeypatch):
        monkeypatch.setattr(app_module, "PROBE_TOKEN", "secret-token")
        c = app_module.app.test_client()
        r = c.post("/api/probe/report", json={"results": [{"target": "1.1.1.1"}]}, headers={"X-Probe-Token": "bad"})
        assert r.status_code == 401
        r2 = c.post("/api/probe/report", json={"token": "secret-token", "results": []})
        assert r2.status_code == 400 and "results" in r2.get_json()["msg"]

    def test_missing_results_or_invalid_rows(self, monkeypatch):
        monkeypatch.setattr(app_module, "PROBE_TOKEN", "secret-token")
        c = app_module.app.test_client()
        h = {"X-Probe-Token": "secret-token"}
        r = c.post("/api/probe/report", json={}, headers=h)
        assert r.status_code == 400
        r2 = c.post("/api/probe/report", json={"results": ["x", {"target": ""}]}, headers=h)
        assert r2.status_code == 400 and "没有有效结果" in r2.get_json()["msg"]

    def test_valid_rows_inserted_and_bad_latency_none(self, monkeypatch):
        monkeypatch.setattr(app_module, "PROBE_TOKEN", "secret-token")
        conn = _Conn()
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        c = app_module.app.test_client()
        r = c.post("/api/probe/report", json={
            "reporter": "agent-1",
            "results": [
                {"target": "10.0.0.1", "kind": "ping", "ok": True, "latency_ms": 3.2},
                {"target": "10.0.0.2", "ok": False, "latency_ms": "bad"},
                "not-a-dict",
            ],
        }, headers={"X-Probe-Token": "secret-token"})
        assert r.status_code == 200 and r.get_json() == {"status": "success", "count": 2}
        assert conn.committed and conn.closed
        sql, rows = conn.queries[0]
        assert "INSERT INTO probe_reports" in sql
        assert rows[0] == ("agent-1", "10.0.0.1", "ping", 1, 3.2)
        assert rows[1] == ("agent-1", "10.0.0.2", "ping", 0, None)


# --------------------------------------------------------------------------- /api/ai/config
class TestAiConfigRoute:
    def test_get_never_returns_key(self, monkeypatch):
        c = _login_client(monkeypatch)
        monkeypatch.setattr(app_module, "ai_settings", lambda: {
            "enabled": True, "base_url": "https://api.example.com/v1", "model": "m", "api_key": "sk-secret"})
        r = c.get("/api/ai/config")
        body = r.get_json()
        assert r.status_code == 200 and body["status"] == "ok" and body["has_key"] is True
        assert "sk-secret" not in str(body)

    def test_post_validation(self, monkeypatch):
        c = _login_client(monkeypatch)
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"api_key": "", "enabled": False, "base_url": "", "model": ""})
        r = c.post("/api/ai/config", json={"base_url": "ftp://bad"}, headers=XHR)
        assert r.status_code == 400
        r = c.post("/api/ai/config", json={"base_url": "https://" + "a" * 260}, headers=XHR)
        assert r.status_code == 400
        r = c.post("/api/ai/config", json={"model": "x" * 65}, headers=XHR)
        assert r.status_code == 400

    def test_post_success_saves(self, monkeypatch):
        c = _login_client(monkeypatch)
        sets, saved = [], []
        monkeypatch.setattr(app_module, "_cfg_set", lambda k, v: sets.append((k, v)))
        monkeypatch.setattr(app_module, "save_ai_api_key", lambda k: saved.append(k))
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"api_key": "sk-new", "enabled": True,
                                                                  "base_url": "https://api.example.com/v1", "model": "m1"})
        r = c.post("/api/ai/config", headers=XHR, json={
            "enabled": True, "base_url": "https://api.example.com/v1", "model": "m1", "api_key": "sk-new"})
        body = r.get_json()
        assert r.status_code == 200 and body == {"status": "success", "has_key": True}
        assert ("ai_enabled", "1") in sets
        assert ("ai_base_url", "https://api.example.com/v1") in sets
        assert ("ai_model", "m1") in sets
        assert saved == ["sk-new"]


# --------------------------------------------------------------------------- /api/ai/diagnose
class TestAiDiagnoseRoute:
    def test_disabled_no_key_and_empty_log(self, monkeypatch):
        c = _login_client(monkeypatch)
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"enabled": False, "api_key": "k", "base_url": "https://x", "model": "m"})
        assert c.post("/api/ai/diagnose", json={"log": "x"}, headers=XHR).status_code == 400
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"enabled": True, "api_key": "", "base_url": "https://x", "model": "m"})
        assert c.post("/api/ai/diagnose", json={"log": "x"}, headers=XHR).status_code == 400
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"enabled": True, "api_key": "k", "base_url": "https://x", "model": "m"})
        r = c.post("/api/ai/diagnose", json={"log": "  "}, headers=XHR)
        assert r.status_code == 400 and "日志内容为空" in r.get_json()["msg"]

    def test_success_sanitizes_and_saves_clean(self, monkeypatch):
        c = _login_client(monkeypatch)
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"enabled": True, "api_key": "k",
                                                                  "base_url": "https://x", "model": "m"})
        monkeypatch.setattr(app_module, "latest_digest", lambda: "摘要")
        saved, metrics = [], []
        monkeypatch.setattr(app_module, "save_diagnosis", lambda *a: saved.append(a))
        monkeypatch.setattr(app_module, "metric_add", lambda name: metrics.append(name))
        monkeypatch.setattr(app_module.ai_service, "chat", lambda *a, **k: {
            "content": "建议", "model": "m-test", "prompt_tokens": 10, "completion_tokens": 5})
        r = c.post("/api/ai/diagnose", headers=XHR, json={
            "log": "password=Secret123 连接 10.0.0.5 失败", "device": "交换机 10.0.0.6", "context": "背景"})
        body = r.get_json()
        assert r.status_code == 200 and body["status"] == "success" and body["advice"] == "建议"
        assert body["masked"] is True and body["prompt_tokens"] == 10 and body["completion_tokens"] == 5
        assert metrics == ["ai_diagnoses_total"]
        clean = saved[0][0]
        assert "Secret123" not in clean and "10.0.0.5" not in clean and "10.0.0.6" not in clean

    def test_ai_error_returns_502(self, monkeypatch):
        c = _login_client(monkeypatch)
        monkeypatch.setattr(app_module, "ai_settings", lambda: {"enabled": True, "api_key": "k",
                                                                  "base_url": "https://x", "model": "m"})
        monkeypatch.setattr(app_module, "latest_digest", lambda: "")

        def boom(*a, **k):
            raise ai_service.AIError("boom")

        monkeypatch.setattr(app_module.ai_service, "chat", boom)
        r = c.post("/api/ai/diagnose", json={"log": "x"}, headers=XHR)
        assert r.status_code == 502 and "boom" in r.get_json()["msg"]


# --------------------------------------------------------------------------- /api/ai/digests
class TestAiDigestsRoute:
    def test_dates_formatted(self, monkeypatch):
        c = _login_client(monkeypatch)
        conn = _Conn([[{"digest_date": datetime.datetime(2027, 1, 2), "summary": "s1"},
                       {"digest_date": None, "summary": "s2"}]])
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        r = c.get("/api/ai/digests")
        body = r.get_json()
        assert r.status_code == 200 and body["status"] == "ok"
        assert body["digests"][0]["digest_date"] == "2027-01-02"
        assert body["digests"][1]["digest_date"] is None
        assert conn.closed


# --------------------------------------------------------------------------- /api/audit
class TestAuditRoute:
    def test_filters_and_formatting(self, monkeypatch):
        c = _login_client(monkeypatch)
        conn = _Conn([
            [{"n": 2}],
            [{"id": 1, "created_at": datetime.datetime(2027, 1, 2, 3, 4, 5), "operator": "admin",
              "method": "POST", "path": "/delete/1", "action": "删除设备", "detail": "id=1",
              "status_code": 200, "ok": 1, "ip": "1.2.3.4", "duration_ms": 12},
             {"id": 2, "created_at": None, "operator": "admin", "method": "POST", "path": "/add",
              "action": "新增设备", "detail": "", "status_code": 200, "ok": 0, "ip": "1.2.3.4", "duration_ms": 1}],
            [{"action": "删除设备"}],
            [{"operator": "admin"}],
        ])
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        r = c.get("/api/audit?action=删除设备&method=post&operator=admin&q=50%25_x&limit=999")
        body = r.get_json()
        assert r.status_code == 200 and body["status"] == "ok" and body["total"] == 2
        assert body["items"][0]["created_at"] == "2027-01-02 03:04:05"
        assert body["items"][0]["ok"] is True and body["items"][1]["ok"] is False
        assert body["actions"] == ["删除设备"] and body["operators"] == ["admin"]
        count_sql, count_params = conn.queries[0]
        assert "action = %s" in count_sql and count_params[:3] == ("删除设备", "POST", "admin")
        # LIKE 通配符被转义；limit 被钳到 200
        assert conn.queries[1][1][-1] == 200
        assert "%50\\%\\_x%" in conn.queries[1][1]

    def test_bad_limit_falls_back(self, monkeypatch):
        c = _login_client(monkeypatch)
        conn = _Conn([[], [], [], []])
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        r = c.get("/api/audit?limit=abc")
        assert r.status_code == 200 and r.get_json()["total"] == 0
        assert conn.queries[1][1][-1] == 50


# --------------------------------------------------------------------------- /api/devices
class TestDevicesRoute:
    def test_lan_results_and_agents(self, monkeypatch):
        c = _login_client(monkeypatch)
        conn = _Conn([
            [{"id": 1, "device_type": "终端", "device_name": "甲", "ip_address": "10.0.0.1", "port": 0, "status": "在线"},
             {"id": 2, "device_type": "终端", "device_name": "乙", "ip_address": "10.0.0.2", "port": 0, "status": "离线"}],
            [{"reporter": "agent-1", "target": "10.0.0.1", "ok": 1, "latency_ms": 2.5,
              "created_at": datetime.datetime(2027, 1, 2, 3, 4, 5)},
             {"reporter": "agent-2", "target": "10.0.0.1", "ok": 0, "latency_ms": None,
              "created_at": datetime.datetime(2027, 1, 2, 3, 3, 0)}],
        ])
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        monkeypatch.setattr(app_module, "get_rca_diagnose", lambda: "诊断")
        monkeypatch.setattr(app_module, "PROBE_TOKEN", "tok")
        r = c.get("/api/devices")
        body = r.get_json()
        assert r.status_code == 200 and body["diagnose"] == "诊断" and body["probe_enabled"] is True
        assert body["lan_agents"] == ["agent-1", "agent-2"]
        d1, d2 = body["devices"]
        assert d1["lan_ok"] is True and d1["lan_latency"] == 2.5 and d1["lan_seen"] == "03:04:05" and d1["lan_reporter"] == "agent-1"
        assert d2["lan_ok"] is None and d2["lan_seen"] is None


# --------------------------------------------------------------------------- /add /delete /scan
class TestDeviceWriteRoutes:
    def test_add_validation_and_insert(self, monkeypatch):
        c = _login_client(monkeypatch)
        r = c.post("/add", data={"device_name": "", "ip_address": "1.2.3.4"}, headers=XHR)
        assert r.status_code == 400
        for form in (
            {"device_type": "x" * 21, "device_name": "a", "ip_address": "1.2.3.4"},
            {"device_name": "a" * 101, "ip_address": "1.2.3.4"},
            {"device_name": "a", "ip_address": "x" * 101},
        ):
            assert c.post("/add", data=form, headers=XHR).status_code == 400

        conn = _Conn()
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        r = c.post("/add", data={"device_type": "终端", "device_name": "甲", "ip_address": "10.0.0.1", "port": "70000"}, headers=XHR)
        assert r.status_code == 200 and r.get_json() == {"status": "success"}
        sql, params = conn.queries[0]
        assert "INSERT INTO it_devices" in sql and params == ("终端", "甲", "10.0.0.1", 65535)
        assert conn.committed

    def test_delete_and_scan_cooldown(self, monkeypatch):
        c = _login_client(monkeypatch)
        conn = _Conn()
        monkeypatch.setattr(app_module, "get_db_connection", lambda: conn)
        r = c.post("/delete/12", headers=XHR)
        assert r.status_code == 200 and r.get_json() == {"status": "success"}
        assert conn.queries[0][1] == (12,) and conn.committed

        calls = []
        monkeypatch.setattr(app_module, "run_ping_scan", lambda: calls.append(1))
        monkeypatch.setattr(app_module, "_last_scan", {})
        r1 = c.post("/scan", headers=XHR)
        r2 = c.post("/scan", headers=XHR)
        assert r1.status_code == 200 and r1.get_json() == {"status": "success"}
        assert r2.status_code == 429 and "过于频繁" in r2.get_json()["msg"]
        assert calls == [1]


# --------------------------------------------------------------------------- /login
class TestLoginRoute:
    def test_lockout_branch(self, monkeypatch):
        monkeypatch.setattr(app_module, "failed_attempts", {"127.0.0.1": (app_module.MAX_ATTEMPTS, time.time())})
        r = app_module.app.test_client().post("/login", data={"password": "x"}, headers=XHR)
        body = r.get_json()
        assert r.status_code == 200 and body["status"] == "error" and "密码错误过多" in body["msg"]

    def test_success_sets_session_and_must_change(self, monkeypatch):
        monkeypatch.setattr(app_module, "failed_attempts", {})
        monkeypatch.setattr(app_module, "get_admin_password_hash", lambda: "hash")
        monkeypatch.setattr(app_module, "check_password_hash", lambda h, p: p == "RightPass")
        monkeypatch.setattr(app_module, "_get_session_epoch", lambda create=False: EPOCH)
        monkeypatch.setattr(app_module, "_cfg_raw", lambda key: "1" if key == "must_change" else None)
        c = app_module.app.test_client()
        r = c.post("/login", data={"password": "RightPass"}, headers=XHR)
        assert r.status_code == 200 and r.get_json() == {"status": "success", "must_change": True}
        with c.session_transaction() as sess:
            assert sess["logged_in"] is True and sess["epoch"] == EPOCH and sess["must_change"] is True

    def test_wrong_password_and_db_error(self, monkeypatch):
        monkeypatch.setattr(app_module, "failed_attempts", {})
        monkeypatch.setattr(app_module, "get_admin_password_hash", lambda: "hash")
        monkeypatch.setattr(app_module, "check_password_hash", lambda h, p: False)
        c = app_module.app.test_client()
        r = c.post("/login", data={"password": "wrong"}, headers=XHR)
        assert r.status_code == 200 and r.get_json()["status"] == "error"
        assert app_module.failed_attempts["127.0.0.1"][0] == 1

        def boom():
            raise RuntimeError("db down")

        monkeypatch.setattr(app_module, "get_admin_password_hash", boom)
        r2 = app_module.app.test_client().post("/login", data={"password": "x"}, headers=XHR)
        assert r2.status_code == 200 and "数据库异常" in r2.get_json()["msg"]
