@echo off
chcp 65001 >nul
title IT 监控 · 内网探针（每 60 秒上报）
cd /d "%~dp0"

rem ============================================================
rem 内网探针常驻启动脚本
rem
rem   probe_agent.py 自己会把日志写进 probe.log（1MB 轮转），
rem   所以这里不需要任何 shell 中转 —— 控制台看得见、文件也留得下。
rem
rem   关掉这个窗口 = 停止上报。
rem   开机自启：本文件快捷方式已在 shell:startup 里。
rem ============================================================

set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1

set PY=python
where python >nul 2>nul || set PY=py

echo.
echo ==========================================
echo   内网探针启动中（每 60 秒一轮）
echo   关掉这个窗口 = 停止上报
echo   日志：%~dp0probe.log
echo ==========================================
echo.

:loop
%PY% probe_agent.py
echo.
echo [%date% %time%] 探针退出（code=%errorlevel%），10 秒后重启...
timeout /t 10 /nobreak >nul
goto loop