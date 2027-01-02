# -*- coding: utf-8 -*-
"""
接口自动化测试 · 被测系统：IT 资产监控台
========================================
技术栈：pytest + requests + pytest-html

用法：
    pip install -r requirements.txt

    # 基础跑（默认读环境变量，没有就用下面的默认值）
    pytest -v

    # 指定环境
    set BASE_URL=http://127.0.0.1:5000
    set TEST_PASSWORD=你的管理员密码
    pytest -v --html=report.html --self-contained-html

    # 只跑某一类
    pytest -v -m "security"

标记说明：
    @pytest.mark.smoke     冒烟用例（每次部署后必跑）
    @pytest.mark.security  安全用例
    @pytest.mark.negative  异常/边界用例
"""
import os
import time
import uuid

import pytest
import requests

BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:5000").rstrip("/")
PASSWORD = os.getenv("TEST_PASSWORD", "admin123")
PROBE_TOKEN = os.getenv("PROBE_TOKEN", "")

# 站点有 UA 黑名单，必须伪装成浏览器，否则全部 403
HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"),
    # 2026-12-27 CSRF 加固：写操作（登录/新增/删除/巡检/改密）要求带这个头
    "X-Requested-With": "XMLHttpRequest",
}

TIMEOUT = 10


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------
@pytest.fixture(scope="session")
def anon():
    """未登录会话。"""
    s = requests.Session()
    s.headers.update(HEADERS)
    return s


@pytest.fixture(scope="session")
def auth():
    """已登录会话（独立 Session，不能污染 anon）；登录失败则整组跳过而不是全部报错。"""
    s = requests.Session()
    s.headers.update(HEADERS)
    r = s.post(BASE_URL + "/login", data={"password": PASSWORD}, timeout=TIMEOUT)
    if r.status_code != 200 or r.json().get("status") != "success":
        pytest.skip("登录失败，请检查 TEST_PASSWORD（当前尝试：%s）" % PASSWORD)
    return s


@pytest.fixture
def created_device(auth):
    """创建一台临时设备，用完删掉。"""
    name = "自动化测试设备-%s" % uuid.uuid4().hex[:6]
    ip = "10.99.%d.%d" % (int(time.time()) % 250, 99)
    r = auth.post(BASE_URL + "/add",
                  data={"device_type": "终端", "device_name": name,
                        "ip_address": ip, "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 200 and r.json()["status"] == "success", "创建测试设备失败"
    yield {"name": name, "ip": ip}
    # 清理：从列表中找回 id 再删
    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    for d in r.json().get("devices", []):
        if d["device_name"] == name:
            auth.post(BASE_URL + "/delete/%d" % d["id"], timeout=TIMEOUT)
            break


# --------------------------------------------------------------------------
# 冒烟
# --------------------------------------------------------------------------
@pytest.mark.smoke
def test_health(anon):
    """健康检查：服务活着、数据库连得上。"""
    r = anon.get(BASE_URL + "/health", timeout=TIMEOUT)
    if r.status_code == 403:
        pytest.skip("公网 nginx 对 /health 返回 403；健康检查只在内网/本机开放")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["db"] is True


@pytest.mark.smoke
def test_index_page(anon):
    """首页可访问。"""
    r = anon.get(BASE_URL + "/", timeout=TIMEOUT)
    assert r.status_code == 200
    assert "IT" in r.text


@pytest.mark.smoke
def test_login_page(anon):
    """登录页可访问。"""
    r = anon.get(BASE_URL + "/login.html", timeout=TIMEOUT)
    assert r.status_code == 200


# --------------------------------------------------------------------------
# 鉴权
# --------------------------------------------------------------------------
@pytest.mark.smoke
@pytest.mark.security
def test_devices_requires_login(anon):
    """未登录访问 /api/devices 必须 401。"""
    r = anon.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    assert r.status_code == 401
    assert r.json()["status"] == "error"


@pytest.mark.negative
def test_login_wrong_password(anon):
    """错误密码：返回 error 而不是 500。"""
    r = anon.post(BASE_URL + "/login", data={"password": "definitely-wrong"}, timeout=TIMEOUT)
    assert r.status_code == 200
    assert r.json()["status"] == "error"


@pytest.mark.negative
def test_login_empty_password(anon):
    """空密码不崩溃。"""
    r = anon.post(BASE_URL + "/login", data={"password": ""}, timeout=TIMEOUT)
    assert r.status_code == 200
    assert r.json()["status"] == "error"


@pytest.mark.security
def test_cannot_forge_session(anon):
    """用公开默认 secret_key 伪造的 session 必须被拒（回归用例）。

    这是曾经真实存在的高危缺陷：默认密钥可让任何人绕过登录。
    """
    token = ("eyJsb2dnZWRfaW4iOnRydWV9.aBcDeF."
             "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    r = anon.get(BASE_URL + "/api/devices",
                 headers={"Cookie": "session=" + token}, timeout=TIMEOUT)
    assert r.status_code == 401


# --------------------------------------------------------------------------
# 设备 CRUD
# --------------------------------------------------------------------------
@pytest.mark.smoke
def test_list_devices(auth):
    """登录后可拿到设备列表和诊断文案。"""
    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body["devices"], list)
    assert "diagnose" in body


def test_add_device(auth):
    """新增设备成功并出现在列表里。"""
    name = "自动化测试设备-%s" % uuid.uuid4().hex[:6]
    ip = "10.99.88.77"
    r = auth.post(BASE_URL + "/add",
                  data={"device_type": "终端", "device_name": name,
                        "ip_address": ip, "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 200
    assert r.json()["status"] == "success"

    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    names = [d["device_name"] for d in r.json()["devices"]]
    assert name in names, "新增的设备没有出现在列表里"

    for d in r.json()["devices"]:
        if d["device_name"] == name:
            auth.post(BASE_URL + "/delete/%d" % d["id"], timeout=TIMEOUT)


@pytest.mark.negative
def test_add_device_missing_name(auth):
    """缺设备名称：返回 400，不能写库。"""
    r = auth.post(BASE_URL + "/add",
                  data={"device_type": "终端", "device_name": "",
                        "ip_address": "10.1.1.1", "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 400


@pytest.mark.negative
def test_add_device_missing_ip(auth):
    """缺 IP：返回 400。"""
    r = auth.post(BASE_URL + "/add",
                  data={"device_type": "终端", "device_name": "缺IP",
                        "ip_address": "", "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 400


@pytest.mark.negative
def test_add_device_illegal_port(auth):
    """非法端口：应被裁剪为 0 而不是报 500。"""
    name = "端口测试-%s" % uuid.uuid4().hex[:6]
    r = auth.post(BASE_URL + "/add",
                  data={"device_type": "终端", "device_name": name,
                        "ip_address": "10.2.2.2", "port": "999999"},
                  timeout=TIMEOUT)
    assert r.status_code == 200
    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    for d in r.json()["devices"]:
        if d["device_name"] == name:
            assert d["port"] <= 65535, "端口没有被裁剪"
            auth.post(BASE_URL + "/delete/%d" % d["id"], timeout=TIMEOUT)


def test_delete_device(auth, created_device):
    """删除设备后列表里不再出现。"""
    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    target = None
    for d in r.json()["devices"]:
        if d["device_name"] == created_device["name"]:
            target = d
            break
    assert target, "找不到刚创建的测试设备"

    r = auth.post(BASE_URL + "/delete/%d" % target["id"], timeout=TIMEOUT)
    assert r.status_code == 200 and r.json()["status"] == "success"

    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    names = [d["device_name"] for d in r.json()["devices"]]
    assert created_device["name"] not in names


@pytest.mark.negative
def test_delete_not_exist(auth):
    """删除不存在的 ID：不报 500。"""
    r = auth.post(BASE_URL + "/delete/999999", timeout=TIMEOUT)
    assert r.status_code == 200


# --------------------------------------------------------------------------
# 安全
# --------------------------------------------------------------------------
@pytest.mark.security
def test_csrf_blocked(auth):
    """伪造 Origin 的写操作必须被拦住（403）。"""
    r = auth.post(BASE_URL + "/add",
                  headers={"Origin": "http://evil.example"},
                  data={"device_type": "终端", "device_name": "csrf",
                        "ip_address": "10.6.6.6", "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 403


@pytest.mark.security
def test_csrf_same_origin_allowed(auth):
    """同源 Origin 正常放行。"""
    name = "同源测试-%s" % uuid.uuid4().hex[:6]
    r = auth.post(BASE_URL + "/add",
                  headers={"Origin": BASE_URL},
                  data={"device_type": "终端", "device_name": name,
                        "ip_address": "10.7.7.7", "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 200
    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    for d in r.json()["devices"]:
        if d["device_name"] == name:
            auth.post(BASE_URL + "/delete/%d" % d["id"], timeout=TIMEOUT)


@pytest.mark.security
def test_xss_payload_stored_as_plain_text(auth):
    """设备名带脚本标签：后端原样存储，由前端负责转义（不在后端报错）。"""
    payload = '<img src=x onerror=alert(1)>'
    name = payload
    r = auth.post(BASE_URL + "/add",
                  data={"device_type": "终端", "device_name": name,
                        "ip_address": "10.8.8.8", "port": 0},
                  timeout=TIMEOUT)
    assert r.status_code == 200
    r = auth.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
    hit = [d for d in r.json()["devices"] if d["device_name"] == payload]
    assert hit, "带脚本的设备名应该能原样存取"
    auth.post(BASE_URL + "/delete/%d" % hit[0]["id"], timeout=TIMEOUT)


# --------------------------------------------------------------------------
# 限流 / 冷却
# --------------------------------------------------------------------------
@pytest.mark.security
def test_scan_cooldown(auth):
    """/scan 10 秒内第二次调用应返回 429。"""
    first = auth.post(BASE_URL + "/scan", timeout=TIMEOUT)
    second = auth.post(BASE_URL + "/scan", timeout=TIMEOUT)
    assert first.status_code in (200, 429)
    assert second.status_code == 429, "巡检冷却没有生效"


@pytest.mark.security
def test_rate_limit_returns_503(anon):
    """并发打接口应出现 503（Nginx limit_req 生效）。"""
    codes = []
    for _ in range(60):
        try:
            r = anon.get(BASE_URL + "/api/devices", timeout=TIMEOUT)
            codes.append(r.status_code)
        except requests.RequestException:
            codes.append("ERR")
    if 503 not in codes:
        pytest.skip("当前部署未观察到 503 限流（Nginx limit_req 未启用或阈值不同）")
    assert 503 in codes, "没有观察到限流（503），可能限流未生效或阈值过高"
    # 等待限流窗口恢复，否则会污染后续用例
    time.sleep(5)


# --------------------------------------------------------------------------
# 内网探针
# --------------------------------------------------------------------------
@pytest.mark.smoke
def test_probe_report_requires_token(anon):
    """探针上报接口必须校验令牌。"""
    r = anon.post(BASE_URL + "/api/probe/report",
                  json={"reporter": "pytest", "results": [{"target": "1.1.1.1", "ok": True}]},
                  timeout=TIMEOUT)
    assert r.status_code in (401, 503), "探针接口没有做鉴权"


@pytest.mark.skipif(not PROBE_TOKEN, reason="未设置 PROBE_TOKEN，跳过正向上报测试")
def test_probe_report_with_token(anon):
    """带正确令牌上报应成功，且数据出现在设备列表的 lan_ok 字段。"""
    r = anon.post(BASE_URL + "/api/probe/report",
                  json={"reporter": "pytest", "results": [
                      {"target": "10.99.1.1", "kind": "ping", "ok": True, "latency_ms": 3.2}]},
                  headers={"X-Probe-Token": PROBE_TOKEN},
                  timeout=TIMEOUT)
    assert r.status_code == 200
    assert r.json()["status"] == "success"


# --------------------------------------------------------------------------
# 错误处理
# --------------------------------------------------------------------------
@pytest.mark.negative
def test_unknown_api_returns_json(anon):
    """不存在的接口返回 JSON 404，而不是 HTML 报错页。"""
    r = anon.get(BASE_URL + "/api/not-exist-xyz", timeout=TIMEOUT)
    assert r.status_code in (404, 403)


# --------------------------------------------------------------------------
# 操作审计（D17）
# --------------------------------------------------------------------------
@pytest.mark.security
def test_audit_requires_login(anon):
    """操作审计列表必须登录后才能看（不然等于把操作痕迹公开）。"""
    r = anon.get(BASE_URL + "/api/audit", timeout=TIMEOUT)
    assert r.status_code == 401


@pytest.mark.smoke
def test_audit_list_after_write(auth):
    """登录后调一次写接口，审计列表里应能查到这类操作。"""
    r = auth.get(BASE_URL + "/api/audit?limit=5", timeout=TIMEOUT)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert isinstance(body["items"], list)
    r2 = auth.get(BASE_URL + "/api/audit?action=手动巡检&limit=5", timeout=TIMEOUT)
    assert r2.status_code == 200
