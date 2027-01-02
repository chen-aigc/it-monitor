# -*- coding: utf-8 -*-
"""补测 app.py 剩余核心函数（不连真库、不连外网）。

覆盖：env/load_dotenv/load_secret_key、_cfg_get/_cfg_set/_cfg_raw、_env_file_path、
会话 epoch 读写/轮转/校验、get_rca_diagnose、latest_digest/save_diagnosis、
build_daily_digest、_write_password_file。
"""
import os

import app as m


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

    def fetchone(self):
        return self.item[0] if self.item else None

    def fetchall(self):
        return self.item


class _Conn:
    def __init__(self, results=None):
        self.results = list(results or [])
        self.queries = []
        self.committed = False
        self.closed = False

    def cursor(self, *a, **k):
        return _Cur(self)

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class TestEnvAndSecret:
    def test_env_helper(self, monkeypatch):
        monkeypatch.setenv("ITM_X", "val")
        assert m.env("ITM_X") == "val"
        monkeypatch.setenv("ITM_X", "")
        assert m.env("ITM_X", "dft") == "dft"
        monkeypatch.delenv("ITM_X", raising=False)
        assert m.env("ITM_X", "dft") == "dft"

    def test_load_dotenv(self, tmp_path, monkeypatch):
        for k in ("ITM_A", "ITM_B", "ITM_C", "ITM_D"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("ITM_B", "already")
        p = tmp_path / ".env"
        p.write_text('# comment\n\nITM_A=hello\nITM_B=from-file\nITM_C="quoted"\nITM_D=\'single\'\nBADLINE\n',
                     encoding="utf-8")
        m.load_dotenv(str(p))
        assert os.environ["ITM_A"] == "hello"
        assert os.environ["ITM_B"] == "already"          # 已存在环境变量优先
        assert os.environ["ITM_C"] == "quoted" and os.environ["ITM_D"] == "single"

    def test_load_dotenv_missing(self, tmp_path):
        m.load_dotenv(str(tmp_path / "nope.env"))         # 不抛异常

    def test_load_secret_key_env_file_and_generate(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SECRET_KEY", "from-env")
        assert m.load_secret_key() == "from-env"
        monkeypatch.delenv("SECRET_KEY", raising=False)
        monkeypatch.setattr(m, "BASE_DIR", str(tmp_path), raising=False)
        assert m.load_secret_key()                            # 没文件 → 生成并写盘
        path = tmp_path / ".flask_secret"
        assert path.exists()
        generated = path.read_text(encoding="utf-8").strip()
        assert len(generated) == 64
        # 已有文件 → 直接读
        path.write_text("  existing-secret \n", encoding="utf-8")
        assert m.load_secret_key() == "existing-secret"
        # 空文件 → 重新生成
        path.write_text("\n", encoding="utf-8")
        new = m.load_secret_key()
        assert new and new != "existing-secret" and len(new) == 64

    def test_write_password_file(self, tmp_path, monkeypatch):
        monkeypatch.setattr(m, "BASE_DIR", str(tmp_path), raising=False)
        m._write_password_file("P@ssw0rd")
        p = tmp_path / ".admin_password"
        assert p.read_text(encoding="utf-8") == "P@ssw0rd\n"

        def boom(*a, **k):
            raise OSError("readonly")

        monkeypatch.setattr("builtins.open", boom)
        m._write_password_file("x")                        # 不抛异常


class TestConfigHelpers:
    def test_cfg_get_set_raw(self, monkeypatch):
        monkeypatch.setattr(m, "_env_file_path", lambda: "X/.env")
        assert m._env_file_path() == "X/.env"

        conn = _Conn([[("v1",)]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        assert m._cfg_get("k", "dft") == "v1"
        assert conn.closed and "SELECT config_value FROM sys_config" in conn.queries[0][0]

        conn2 = _Conn([])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn2)
        assert m._cfg_get("k", "dft") == "dft"

        def down():
            raise RuntimeError("db down")

        monkeypatch.setattr(m, "get_db_connection", down)
        assert m._cfg_get("k", "dft") == "dft"

        conn3 = _Conn()
        monkeypatch.setattr(m, "get_db_connection", lambda: conn3)
        m._cfg_set("ai_enabled", 1)
        sql, params = conn3.queries[0]
        assert "INSERT INTO sys_config" in sql and params == ("ai_enabled", "1") and conn3.committed and conn3.closed

        conn4 = _Conn([[("raw",)]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn4)
        assert m._cfg_raw("k") == "raw"
        conn5 = _Conn([])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn5)
        assert m._cfg_raw("k") is None


class TestSessionEpoch:
    def test_get_and_rotate(self, monkeypatch):
        ep = m._new_session_epoch()
        assert len(ep) == 32 and all(c in "0123456789abcdef" for c in ep)
        conn = _Conn([[("cur-epoch",)]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        assert m._get_session_epoch() == "cur-epoch"

        conn2 = _Conn([[]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn2)
        assert m._get_session_epoch(create=False) is None

        conn3 = _Conn([[]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn3)
        val = m._get_session_epoch(create=True)
        assert len(val) == 32 and conn3.committed
        assert "INSERT INTO sys_config" in conn3.queries[1][0] and conn3.queries[1][1][0] == "session_epoch"

        conn4 = _Conn()
        monkeypatch.setattr(m, "get_db_connection", lambda: conn4)
        val2 = m._rotate_session_epoch()
        assert len(val2) == 32 and conn4.committed and conn4.queries[0][1][0] == "session_epoch"

    def test_session_epoch_valid(self, monkeypatch):
        with m.app.test_request_context("/"):
            assert m._session_epoch_valid() is False                   # 无 epoch
            from flask import session as f_session
            f_session["epoch"] = "old"
            monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "new")
            assert m._session_epoch_valid() is False
            monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "old")
            assert m._session_epoch_valid() is True
            monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "old")
            # 大小写/时序比较走 hmac，相同才 True
            monkeypatch.setattr(m, "_get_session_epoch", lambda create=False: "OLD")
            assert m._session_epoch_valid() is False

            def boom(create=False):
                raise RuntimeError("db down")

            monkeypatch.setattr(m, "_get_session_epoch", boom)
            assert m._session_epoch_valid() is False


class TestDiagnosticsAndDigests:
    def test_get_rca_diagnose(self, monkeypatch):
        def down():
            raise RuntimeError("db down")

        monkeypatch.setattr(m, "get_db_connection", down)
        assert "诊断引擎不可用" in m.get_rca_diagnose()

        cases = [
            ([{"device_type": "外网", "status": "离线"}, {"device_type": "网关", "status": "在线"}], "公司内网正常，但外网断了"),
            ([{"device_type": "外网", "status": "离线"}, {"device_type": "网关", "status": "离线"}], "内网网关和外网全断"),
            ([{"device_type": "外网", "status": "在线"}, {"device_type": "网关", "status": "离线"}], "内部网关宕机"),
            ([{"device_type": "外网", "status": "在线"}, {"device_type": "网关", "status": "在线"}], "全局网络链路健康"),
            ([], "全局网络链路健康"),
        ]
        for rows, want in cases:
            conn = _Conn([rows])
            monkeypatch.setattr(m, "get_db_connection", lambda c=conn: c)
            assert want in m.get_rca_diagnose()

    def test_latest_digest_and_save_diagnosis(self, monkeypatch):
        conn = _Conn([[("昨日摘要",)]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        assert m.latest_digest() == "昨日摘要"
        conn2 = _Conn([[]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn2)
        assert m.latest_digest() is None

        def down():
            raise RuntimeError("x")

        monkeypatch.setattr(m, "get_db_connection", down)
        assert m.latest_digest() is None

        conn3 = _Conn()
        monkeypatch.setattr(m, "get_db_connection", lambda: conn3)
        m.save_diagnosis("日志", "建议", "model-x", True)
        sql, params = conn3.queries[0]
        assert "INSERT INTO ai_diagnoses" in sql and params == ("日志", "建议", "model-x", 1)
        assert conn3.committed and conn3.closed
        conn4 = _Conn()
        monkeypatch.setattr(m, "get_db_connection", lambda: conn4)
        m.save_diagnosis("日志", "建议", "m", False)
        assert conn4.queries[0][1][-1] == 0

    def test_build_daily_digest_paths(self, monkeypatch):
        cfg_off = {"enabled": False, "api_key": "", "base_url": "", "model": ""}
        monkeypatch.setattr(m, "ai_settings", lambda: cfg_off)
        monkeypatch.setattr(m, "get_db_connection", lambda: (_ for _ in ()).throw(AssertionError("不应连库")))
        assert m.build_daily_digest() is None

        cfg_on = {"enabled": True, "api_key": "k", "base_url": "https://x", "model": "m"}
        monkeypatch.setattr(m, "ai_settings", lambda: cfg_on)
        conn = _Conn([[]])
        monkeypatch.setattr(m, "get_db_connection", lambda: conn)
        monkeypatch.setattr(m.ai_service, "chat", lambda *a, **k: (_ for _ in ()).throw(AssertionError("没记录不该调模型")))
        assert m.build_daily_digest() is None

        # 有记录但 AIError → 不写库
        conn2 = _Conn([[("log1", "advice1"), ("log2", None)]])

        def chat_fail(*a, **k):
            raise m.ai_service.AIError("api down")

        monkeypatch.setattr(m, "get_db_connection", lambda: conn2)
        monkeypatch.setattr(m.ai_service, "chat", chat_fail)
        assert m.build_daily_digest() is None
        assert len(conn2.queries) == 1

        # 成功：第二次连接写摘要
        conn3 = _Conn([[("q", "a")]])
        conn4 = _Conn()
        seq = iter([conn3, conn4])
        captured = {}

        def fake_chat(messages, **kw):
            captured["messages"] = messages
            captured["kw"] = kw
            return {"content": "每日摘要"}

        monkeypatch.setattr(m, "get_db_connection", lambda: next(seq))
        monkeypatch.setattr(m.ai_service, "chat", fake_chat)
        assert m.build_daily_digest() is None
        assert "INSERT INTO ai_digests" in conn4.queries[0][0] and conn4.queries[0][1] == ("每日摘要",)
        assert conn4.committed
        assert "每日归档" in captured["messages"][0]["content"]
        assert captured["kw"]["max_tokens"] == 400 and captured["kw"]["timeout"] == 90
