#!/bin/bash
# ==========================================================
# 数据库每日备份
# ==========================================================
# 用法：./backup_db.sh
# 建议：加到 crontab，每天凌晨 3 点自动执行
#       0 3 * * * /opt/it-monitor/backup_db.sh >> /opt/it-monitor/backup_db.log 2>&1
# ==========================================================

APP_DIR=/opt/it-monitor
BACKUP_DIR=/var/backups/it-monitor/db
KEEP_DAYS=7

set -o pipefail

# 从 .env 读取数据库配置，避免密码写死在脚本里
if [ -f "$APP_DIR/.env" ]; then
    DB_USER=$(grep '^DB_USER=' "$APP_DIR/.env" | cut -d= -f2-)
    DB_PASS=$(grep '^DB_PASSWORD=' "$APP_DIR/.env" | cut -d= -f2-)
    DB_NAME=$(grep '^DB_NAME='  "$APP_DIR/.env" | cut -d= -f2-)
fi

DB_USER=${DB_USER:-app_db}
DB_NAME=${DB_NAME:-app_db}

if [ -z "$DB_PASS" ]; then
    echo "[$(date '+%F %T')] 错误：.env 中没有 DB_PASSWORD"
    exit 1
fi

mkdir -p "$BACKUP_DIR"
STAMP=$(date +%Y%m%d_%H%M%S)
OUT="$BACKUP_DIR/${DB_NAME}_${STAMP}.sql.gz"

# --no-tablespaces 必须加，否则普通用户会因缺 PROCESS 权限报错
if mysqldump -u "$DB_USER" -p"$DB_PASS" --no-tablespaces --single-transaction \
     "$DB_NAME" 2>/dev/null | gzip > "$OUT"; then
    SIZE=$(du -h "$OUT" | cut -f1)
    echo "[$(date '+%F %T')] 备份成功：$OUT ($SIZE)"
else
    echo "[$(date '+%F %T')] 备份失败"
    rm -f "$OUT"
    exit 1
fi

# 清理过期备份
find "$BACKUP_DIR" -name "*.sql.gz" -mtime +$KEEP_DAYS -delete
echo "[$(date '+%F %T')] 已清理 $KEEP_DAYS 天前的备份"
