# -*- coding: utf-8 -*-
"""单元测试的公共前置：把 import 需要的环境变量填上假值。

为什么需要：
    app.py 在 import 时就会读取配置并在缺 DB_PASSWORD 时直接 raise
    （这是有意的安全设计：宁可起不来，也不要用空密码连库）。
    但单元测试根本不连库（全部用 monkeypatch 假 DB），
    所以这里先塞一套假配置，让模块能 import。

    注意：只设「假值」，不会真的连任何数据库 —— 测试里没有一处真连。
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 让 app.py 能 import（值都是假的，不指向真实库）
os.environ.setdefault("DB_HOST", "127.0.0.1")
os.environ.setdefault("DB_PORT", "3306")
os.environ.setdefault("DB_USER", "unit_test")
os.environ.setdefault("DB_PASSWORD", "unit-test-not-a-real-password")
os.environ.setdefault("DB_NAME", "unit_test_db")
os.environ.setdefault("HOST", "127.0.0.1")
os.environ.setdefault("PORT", "5000")
os.environ.setdefault("ENABLE_SCHEDULER", "0")

# 固定 secret，避免 import 时在仓库里生成 .flask_secret 文件
os.environ.setdefault("SECRET_KEY", "unit-test-secret-do-not-use-in-prod")
