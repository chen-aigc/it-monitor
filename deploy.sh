#!/bin/bash
# 任何一步失败就停（原来看不出备份/重启失败，会继续往下跑）
# 注意：把「预期可能失败」的命令显式写成 cmd || true
set -euo pipefail
# 备份目录里有 .env（DB 密码 / AI Key / Webhook）：发布备份一律仅属主可读
umask 077
# ==========================================================
# IT 资产监控台 · 部署与回滚脚本
# ==========================================================
# 用法：
#   ./deploy.sh              备份当前版本 → 重启 → 健康检查 → 失败自动回滚
#   ./deploy.sh --no-restart 只备份，不重启（改代码前先跑一次）
#   ./deploy.sh --list       查看所有备份
#   ./deploy.sh --rollback   手动回滚到上一个版本
#   ./deploy.sh --rollback 20260101_120000   回滚到指定版本
#
# 设计原则：
#   1. 先备份再动手，任何操作都可撤销
#   2. 用 /health 的 db:true 作为唯一判定标准，不靠肉眼
#   3. 检查失败自动回滚，不需要人值守
# ==========================================================

APP_DIR=/opt/it-monitor
BACKUP_DIR=/var/backups/it-monitor/releases
HEALTH_URL=http://127.0.0.1:5000/health
KEEP_BACKUPS=10
HEALTH_WAIT=5

set -o pipefail

red()   { echo -e "\033[31m$*\033[0m"; }
green() { echo -e "\033[32m$*\033[0m"; }
yellow(){ echo -e "\033[33m$*\033[0m"; }

# ---------- 健康检查 ----------
health_ok() {
    local body
    body=$(curl -s --max-time 5 "$HEALTH_URL" 2>/dev/null) || true
    if echo "$body" | grep -q '"db":true'; then
        return 0
    fi
    echo "  健康检查返回：${body:-<无响应>}" >&2
    return 1
}

# ---------- 备份 ----------
do_backup() {
    local ts dest
    ts=$(date +%Y%m%d_%H%M%S)
    dest="$BACKUP_DIR/$ts"
    mkdir -p "$dest"

    if [ -f "$APP_DIR/app.py" ]; then cp -p "$APP_DIR/app.py" "$dest/" 2>/dev/null || true; fi
    if [ -f "$APP_DIR/ai_service.py" ]; then cp -p "$APP_DIR/ai_service.py" "$dest/" 2>/dev/null || true; fi
    if [ -f "$APP_DIR/probe_agent.py" ]; then cp -p "$APP_DIR/probe_agent.py" "$dest/" 2>/dev/null || true; fi
    if [ -d "$APP_DIR/templates" ]; then cp -a "$APP_DIR/templates" "$dest/" 2>/dev/null || true; fi
    if [ -f "$APP_DIR/.env" ]; then cp -p "$APP_DIR/.env" "$dest/" 2>/dev/null || true; fi

    # 只保留最近 N 个
    ls -1dt "$BACKUP_DIR"/*/ 2>/dev/null | tail -n +$((KEEP_BACKUPS + 1)) | xargs -r rm -rf || true

    green "[备份] $dest" >&2
    echo "$ts"
}

# ---------- 恢复 ----------
do_restore() {
    local src="$1"
    if [ ! -d "$src" ]; then
        red "[错误] 备份不存在：$src"
        return 1
    fi

    yellow "[回滚] 从 $src 恢复"

    if [ -f "$src/app.py" ]; then cp -p "$src/app.py" "$APP_DIR/app.py" || true; fi
    if [ -f "$src/ai_service.py" ]; then cp -p "$src/ai_service.py" "$APP_DIR/ai_service.py" || true; fi
    if [ -f "$src/probe_agent.py" ]; then cp -p "$src/probe_agent.py" "$APP_DIR/probe_agent.py" || true; fi
    if [ -d "$src/templates" ]; then cp -a "$src/templates/." "$APP_DIR/templates/" || true; fi
    if [ -f "$src/.env" ]; then cp -p "$src/.env" "$APP_DIR/.env" || true; fi

    systemctl restart it-monitor
    sleep "$HEALTH_WAIT"

    if health_ok; then
        green "[回滚完成] 服务已恢复"
        return 0
    else
        red "[回滚后仍异常] 请检查：systemctl status it-monitor"
        return 1
    fi
}

# ---------- 参数处理 ----------
case "$1" in
    --list)
        echo "可用备份（最新在前）："
        ls -1dt "$BACKUP_DIR"/*/ 2>/dev/null | head -20 || echo "  （无备份）"
        exit 0
        ;;
    --rollback)
        if [ -n "$2" ]; then
            do_restore "$BACKUP_DIR/$2"
        else
            PREV=$(ls -1dt "$BACKUP_DIR"/*/ 2>/dev/null | sed -n 2p) || true
            if [ -z "$PREV" ]; then red "[错误] 没有可回滚的备份"; exit 1; fi
            do_restore "$PREV"
        fi
        exit $?
        ;;
    --no-restart)
        echo "[模式] 仅备份，不重启"
        do_backup > /dev/null
        exit 0
        ;;
esac

# ---------- 正常部署流程 ----------
echo "=========================================="
echo "  部署开始 $(date '+%F %T')"
echo "=========================================="

# 1. 备份当前版本
TS=$(do_backup | tail -1)
PREV=$(ls -1dt "$BACKUP_DIR"/*/ 2>/dev/null | sed -n 2p) || true

# 2. 重启
echo "[部署] 重启 it-monitor ..."
systemctl restart it-monitor
sleep "$HEALTH_WAIT"

# 3. 健康检查
if health_ok; then
    green "[成功] 健康检查通过（db:true）"
    echo "        本次备份：$BACKUP_DIR/$TS"
    exit 0
fi

# 4. 失败自动回滚
red "[失败] 健康检查未通过，开始自动回滚"
if [ -z "$PREV" ]; then
    red "[警告] 没有上一个版本可回滚，请手动排查"
    systemctl status it-monitor --no-pager -n 20 || true
    exit 1
fi

yellow "        回滚目标：$PREV"
do_restore "$PREV"
exit $?
