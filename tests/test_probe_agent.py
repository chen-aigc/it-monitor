# -*- coding: utf-8 -*-
"""内网探针 Agent 离线单测（不真的 ping / 不发网络请求 / 不写仓库文件）。"""
import io
import json
import socket
import subprocess
import sys
import urllib.error

import pytest

import probe_agent


# --------------------------------------------------------------------------- ping
def test_ping_windows_success(monkeypatch):
    monkeypatch.setattr(probe_agent, "IS_WINDOWS", True)
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        seen["kw"] = kw
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(probe_agent.subprocess, "run", fake_run)
    ok, lat = probe_agent.ping("10.0.0.1", timeout_ms=500)
    assert ok is True and lat is not None and lat >= 0
    assert seen["cmd"][:3] == ["ping", "-n", "1"]


def test_ping_non_windows_failure(monkeypatch):
    monkeypatch.setattr(probe_agent, "IS_WINDOWS", False)

    def fake_run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1)

    monkeypatch.setattr(probe_agent.subprocess, "run", fake_run)
    assert probe_agent.ping("10.0.0.1") == (False, None)


def test_ping_timeout_and_oserror(monkeypatch):
    monkeypatch.setattr(probe_agent, "IS_WINDOWS", True)

    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("ping", 1)

    monkeypatch.setattr(probe_agent.subprocess, "run", timeout)
    assert probe_agent.ping("10.0.0.1") == (False, None)

    def oserror(*a, **k):
        raise OSError("no ping")

    monkeypatch.setattr(probe_agent.subprocess, "run", oserror)
    assert probe_agent.ping("10.0.0.1") == (False, None)


# --------------------------------------------------------------------------- tcp_check
def test_tcp_check_port_zero_returns_true_without_socket(monkeypatch):
    assert probe_agent.tcp_check("10.0.0.1", 0) == (True, None)


def test_tcp_check_local_open_and_closed():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        ok, lat = probe_agent.tcp_check("127.0.0.1", port, timeout=1.0)
        assert ok is True and lat is not None and lat >= 0
    finally:
        srv.close()
    ok2, lat2 = probe_agent.tcp_check("127.0.0.1", port, timeout=0.2)
    assert ok2 is False and lat2 is None


# --------------------------------------------------------------------------- report
class _Resp:
    def __init__(self, status=200, body=b'{"status":"ok"}'):
        self.status = status
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=None):
        return self._body if n is None else self._body[:n]


def test_report_rejects_http_without_allow(monkeypatch):
    assert probe_agent.report({"server": "http://example.invalid", "token": "t"}, [])[0] is None
    assert "https" in probe_agent.report({"server": "http://example.invalid", "token": "t"}, [])[1]
    # 显式 allow_http 才允许本地自测
    called = {}

    def fake_urlopen(req, timeout=None):
        called["url"] = req.full_url
        called["headers"] = req.headers
        called["body"] = json.loads(req.data.decode("utf-8"))
        return _Resp()

    monkeypatch.setattr(probe_agent.urllib.request, "urlopen", fake_urlopen)
    status, body = probe_agent.report({"server": "http://127.0.0.1:8787", "token": "tok", "allow_http": True},
                                      [{"target": "1.1.1.1", "ok": True}])
    assert status == 200 and body == '{"status":"ok"}'
    assert called["url"] == "http://127.0.0.1:8787/api/probe/report"
    assert called["body"]["reporter"] == "lan-agent"
    assert called["body"]["results"] == [{"target": "1.1.1.1", "ok": True}]
    header_names = {k.lower(): v for k, v in called["headers"].items()}
    assert header_names.get("x-probe-token") == "tok"
    assert "it-monitor-lan-agent" in header_names.get("user-agent", "")


def test_report_invalid_scheme():
    st, msg = probe_agent.report({"server": "ftp://example.invalid", "token": "t"}, [])
    assert st is None and "http://" in msg


def test_report_http_error_and_exception(monkeypatch):
    def fake_http_error(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "forbidden", {}, io.BytesIO(b'{"msg":"bad token"}'))

    monkeypatch.setattr(probe_agent.urllib.request, "urlopen", fake_http_error)
    st, body = probe_agent.report({"server": "https://example.invalid", "token": "t"}, [])
    assert st == 403 and "bad token" in body

    def fake_exc(req, timeout=None):
        raise OSError("network unreachable")

    monkeypatch.setattr(probe_agent.urllib.request, "urlopen", fake_exc)
    st, body = probe_agent.report({"server": "https://example.invalid", "token": "t"}, [])
    assert st is None and "network unreachable" in body


# --------------------------------------------------------------------------- log
def test_log_writes_file_and_rotates(tmp_path, monkeypatch):
    log_path = tmp_path / "probe.log"
    monkeypatch.setattr(probe_agent, "LOG_PATH", str(log_path))
    monkeypatch.setattr(probe_agent, "LOG_MAX_BYTES", 50)
    probe_agent.log("hello")
    text = log_path.read_text(encoding="utf-8")
    assert "hello" in text and text.endswith("\n")

    # 超过阈值后写日志触发轮转：旧内容进 .1，新日志重新开始
    log_path.write_text("x" * 100, encoding="utf-8")
    probe_agent.log("after-rotate")
    assert (tmp_path / "probe.log.1").exists()
    assert "after-rotate" in log_path.read_text(encoding="utf-8")
    assert "x" * 100 in (tmp_path / "probe.log.1").read_text(encoding="utf-8")


def test_rotate_log_ignores_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(probe_agent, "LOG_PATH", str(tmp_path / "missing.log"))
    probe_agent._rotate_log()          # 不抛异常即可
    assert not (tmp_path / "probe.log.1").exists()


# --------------------------------------------------------------------------- run_once
def test_run_once_collects_gateway_internet_targets_and_ports(monkeypatch):
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    pings = {"gw": True, "1.1.1.1": True, "host1": True, "host2": False}

    def fake_ping(host, timeout_ms=1000):
        return pings[host], 10.0

    tcp_calls = []

    def fake_tcp(host, port, timeout=1.5):
        tcp_calls.append((host, port))
        return False, None

    reported = []
    monkeypatch.setattr(probe_agent, "ping", fake_ping)
    monkeypatch.setattr(probe_agent, "tcp_check", fake_tcp)
    monkeypatch.setattr(probe_agent, "report", lambda cfg, results: reported.append(results) or (200, "ok"))
    cfg = {"server": "https://x.invalid", "token": "t", "gateway": "gw", "internet": ["1.1.1.1"],
           "targets": ["host1", "host2"], "tcp_ports": {"host1": 554, "host2": 80}}
    assert probe_agent.run_once(cfg) is True
    assert tcp_calls == [("host1", 554)]        # host2 ping 不通就不再测端口
    res = reported[0]
    assert [r["target"] for r in res] == ["gw", "1.1.1.1", "host1", "host2"]
    assert [r["kind"] for r in res] == ["gateway", "internet", "ping+tcp:554", "ping"]
    assert [r["ok"] for r in res] == [True, True, False, False]


def test_run_once_report_failure_returns_false(monkeypatch):
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    monkeypatch.setattr(probe_agent, "report", lambda cfg, results: (500, "server error"))
    assert probe_agent.run_once({"server": "https://x.invalid", "token": "t"}) is False


def test_run_once_empty_cfg_reports_empty_list(monkeypatch):
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    seen = []
    monkeypatch.setattr(probe_agent, "report", lambda cfg, results: seen.append(results) or (200, "ok"))
    assert probe_agent.run_once({"server": "https://x.invalid", "token": "t"}) is True
    assert seen == [[]]


# --------------------------------------------------------------------------- load_config
def test_load_config_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(probe_agent, "CONFIG_PATH", str(tmp_path / "agent.json"))
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    with pytest.raises(SystemExit):
        probe_agent.load_config()


@pytest.mark.parametrize("cfg", [
    {"token": "t"},                                  # 缺 server
    {"server": "https://x.invalid"},                 # 缺 token
    {"server": "https://x.invalid", "token": "请填写你的token"},  # 占位符
])
def test_load_config_invalid(tmp_path, monkeypatch, cfg):
    p = tmp_path / "agent.json"
    p.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(probe_agent, "CONFIG_PATH", str(p))
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    with pytest.raises(SystemExit):
        probe_agent.load_config()


def test_load_config_valid(tmp_path, monkeypatch):
    p = tmp_path / "agent.json"
    p.write_text(json.dumps({"server": "https://x.invalid", "token": "real-token", "interval": 60}), encoding="utf-8")
    monkeypatch.setattr(probe_agent, "CONFIG_PATH", str(p))
    cfg = probe_agent.load_config()
    assert cfg["server"] == "https://x.invalid" and cfg["token"] == "real-token"


# --------------------------------------------------------------------------- main
def test_main_once_success(monkeypatch):
    monkeypatch.setattr(probe_agent, "load_config", lambda: {"server": "https://x.invalid", "token": "t"})
    monkeypatch.setattr(probe_agent, "run_once", lambda cfg: True)
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    monkeypatch.setattr(sys, "argv", ["probe_agent.py", "--once"])
    with pytest.raises(SystemExit) as ei:
        probe_agent.main()
    assert ei.value.code == 0


def test_main_once_failure_and_loop(monkeypatch):
    monkeypatch.setattr(probe_agent, "load_config", lambda: {"server": "https://x.invalid", "token": "t"})
    monkeypatch.setattr(probe_agent, "run_once", lambda cfg: False)
    monkeypatch.setattr(probe_agent, "log", lambda msg: None)
    monkeypatch.setattr(sys, "argv", ["probe_agent.py", "--once"])
    with pytest.raises(SystemExit) as ei:
        probe_agent.main()
    assert ei.value.code == 1

    # 非 --once：跑一轮后 sleep 抛 KeyboardInterrupt 退出循环
    calls = []
    monkeypatch.setattr(probe_agent, "run_once", lambda cfg: calls.append(1) or True)

    def sleep(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(probe_agent.time, "sleep", sleep)
    monkeypatch.setattr(sys, "argv", ["probe_agent.py"])
    with pytest.raises(KeyboardInterrupt):
        probe_agent.main()
    assert calls == [1]
