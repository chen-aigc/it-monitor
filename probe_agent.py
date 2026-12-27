#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
内网探针 Agent
==============
部署在**客户内网**的任意一台机器（旧电脑 / 树莓派 / NAS / 常开的小主机），
定时探测内网网关、内网设备、公网出口，把结果上报到云端监控台。

配合云端的「外网探针」，就能区分：
    云端通 + 内网通  → 全部正常
    云端通 + 内网不通 → 内网交换机 / AP 故障
    云端不通 + 内网通 → 宽带 / 运营商故障
    两者都不通       → 路由器 / 断电

零依赖：只用 Python 标准库，不需要 pip install。

用法：
    1. 把本文件和 agent.json 放到内网机器上（同一目录）
    2. 编辑 agent.json，填 server / token / 要探测的目标
    3. python probe_agent.py            # 前台跑，看日志
       python probe_agent.py --once     # 只跑一轮，用于测试

Windows 想双击运行：把本文件改名为 probe_agent.pyw 后双击（无黑窗）。
"""

import json
import os
import platform
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "agent.json")

IS_WINDOWS = platform.system().lower().startswith("win")


LOG_PATH = os.path.join(BASE_DIR, "probe.log")
LOG_MAX_BYTES = 1024 * 1024      # 1 MB 后轮转成 probe.log.1


def _rotate_log():
    """超过 1MB 就滚一份旧日志，避免长期运行把磁盘写满。"""
    try:
        if os.path.getsize(LOG_PATH) > LOG_MAX_BYTES:
            backup = LOG_PATH + ".1"
            if os.path.exists(backup):
                os.remove(backup)
            os.replace(LOG_PATH, backup)
    except OSError:
        pass


def log(msg):
    """同时写控制台和 probe.log。

    为什么探针要自己写文件：
        常驻运行时窗口是最小化的，出问题只能看文件；
        让 shell 做 tee 会遇到编码/兼容问题（PowerShell 5.1 的 Tee-Object 没有 -Encoding），
        自己写最稳，也方便用户在页面报「内网不通」时先查日志。
    """
    line = "[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    try:
        _rotate_log()
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass          # 日志写不了不能影响探测本身


# --------------------------------------------------------------------------
# 探测
# --------------------------------------------------------------------------
def ping(host, timeout_ms=1000):
    """返回 (ok, latency_ms)。"""
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout_ms / 1000))), host]
    start = time.time()
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=timeout_ms / 1000 + 2)
        if r.returncode == 0:
            return True, round((time.time() - start) * 1000, 1)
        return False, None
    except (subprocess.SubprocessError, OSError):
        return False, None


def tcp_check(host, port, timeout=1.5):
    if not port:
        return True, None
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.time()
    try:
        sock.connect((host, int(port)))
        return True, round((time.time() - start) * 1000, 1)
    except OSError:
        return False, None
    finally:
        sock.close()


# --------------------------------------------------------------------------
# 上报
# --------------------------------------------------------------------------
def report(cfg, results):
    server = str(cfg.get("server") or "").strip().rstrip("/")
    # 令牌在请求头里：生产必须走 HTTPS。老配置如果是 http:// 会被拒绝，
    # 只有本地纯内网自测可在 agent.json 里显式写 "allow_http": true。
    if server.lower().startswith("http://") and not cfg.get("allow_http"):
        return None, "server 必须用 https://（本地自测可在 agent.json 加 \"allow_http\": true）"
    if not server.lower().startswith(("http://", "https://")):
        return None, "server 必须以 http:// 或 https:// 开头"
    url = server + "/api/probe/report"
    body = json.dumps({
        "reporter": cfg.get("reporter", "lan-agent"),
        "results": results,
    }, ensure_ascii=False).encode("utf-8")

    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json; charset=utf-8")
    req.add_header("X-Probe-Token", cfg.get("token", ""))
    req.add_header("User-Agent", "it-monitor-lan-agent/1.0")

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(200).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return None, repr(e)


# --------------------------------------------------------------------------
# 一轮探测
# --------------------------------------------------------------------------
def run_once(cfg):
    results = []

    gw = cfg.get("gateway")
    if gw:
        ok, lat = ping(gw)
        results.append({"target": gw, "kind": "gateway", "ok": ok, "latency_ms": lat})
        log("网关 %-16s %s %s" % (gw, "OK " if ok else "FAIL", lat if lat else ""))

    for host in cfg.get("internet", []) or []:
        ok, lat = ping(host)
        results.append({"target": host, "kind": "internet", "ok": ok, "latency_ms": lat})
        log("公网 %-16s %s %s" % (host, "OK " if ok else "FAIL", lat if lat else ""))

    ports = cfg.get("tcp_ports") or {}
    for host in cfg.get("targets", []) or []:
        ok, lat = ping(host)
        kind = "ping"
        port = int(ports.get(host, 0) or 0)
        if ok and port:
            port_ok, port_lat = tcp_check(host, port)
            ok = port_ok
            kind = "ping+tcp:%d" % port
            if port_lat:
                lat = port_lat
        results.append({"target": host, "kind": kind, "ok": ok, "latency_ms": lat})
        log("设备 %-16s %s %s" % (host, "OK " if ok else "FAIL", lat if lat else ""))

    status, body = report(cfg, results)
    if status == 200:
        log("上报成功：%d 条" % len(results))
    else:
        log("上报失败：status=%s body=%s" % (status, body))
    return status == 200


def load_config():
    if not os.path.exists(CONFIG_PATH):
        log("找不到配置文件：%s" % CONFIG_PATH)
        log("请参考同目录的 agent.json.example 创建 agent.json")
        sys.exit(1)
    with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    for key in ("server", "token"):
        if not cfg.get(key):
            log("配置缺少必填项：%s" % key)
            sys.exit(1)
    if "请填写" in str(cfg.get("token")):
        log("请先把 agent.json 里的 token 改成服务器 .env 中的 PROBE_TOKEN")
        sys.exit(1)
    return cfg


def main():
    cfg = load_config()
    interval = max(10, int(cfg.get("interval", 60)))
    log("探针启动 | 服务器=%s | 上报标识=%s | 间隔=%ds"
        % (cfg["server"], cfg.get("reporter", "lan-agent"), interval))

    if "--once" in sys.argv:
        ok = run_once(cfg)
        sys.exit(0 if ok else 1)

    while True:
        try:
            run_once(cfg)
        except Exception as exc:  # noqa: BLE001
            log("本轮异常：%r" % (exc,))
        time.sleep(interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("手动停止")
