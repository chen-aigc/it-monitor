#!/bin/bash
# ==========================================================================
# MySQL 升级 8.0 之前的预检（D4）
# ==========================================================================
# 用法：bash check_mysql_upgrade.sh
#      只读检查，不改任何东西。
#
# 为什么需要预检：
#   5.7 → 8.0 变了三件事，踩了就起不来：
#   ① 默认认证插件 mysql_native_password → caching_sha2_password
#      （PyMySQL 1.x 支持，但如果你还在用 0.9 就会连不上）
#   ② 保留字新增（比如 rank / groups / system），老 SQL 可能直接报错
#   ③ 默认字符集 utf8mb4_0900_ai_ci（排序规则不同，唯一键可能冲突）
# ==========================================================================
set -uo pipefail

DB_USER="${DB_USER:-root}"
DB_NAME="${DB_NAME:-app_db}"

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
grn()  { printf '\033[32m%s\033[0m\n' "$*"; }
yel()  { printf '\033[33m%s\033[0m\n' "$*"; }

echo "===== 1) 当前版本 ====="
VER=$(mysql -u"$DB_USER" -p -N -e "SELECT VERSION();" 2>/dev/null)
if [ -z "$VER" ]; then
  red "连不上 MySQL（检查 DB_USER / 密码）"
  exit 1
fi
echo "  $VER"
case "$VER" in
  5.7.*) grn "  → 可升级到 8.0" ;;
  8.*)   yel "  → 已经是 8.x，无需升级" ;;
  *)     yel "  → 未预期的版本，先确认来源" ;;
esac

echo
echo "===== 2) 用户认证插件（8.0 默认 caching_sha2_password）====="
mysql -u"$DB_USER" -p -e \
  "SELECT user, host, plugin FROM mysql.user WHERE user NOT LIKE 'mysql.%';" 2>/dev/null

echo
echo "===== 3) 库表字符集/排序规则 ====="
mysql -u"$DB_USER" -p -e \
  "SELECT table_name, table_collation FROM information_schema.tables
   WHERE table_schema='$DB_NAME' LIMIT 20;" 2>/dev/null

echo
echo "===== 4) 可能踩到 8.0 保留字的列名 ====="
mysql -u"$DB_USER" -p -e \
  "SELECT table_name, column_name FROM information_schema.columns
   WHERE table_schema='$DB_NAME'
     AND column_name IN ('rank','groups','system','window','cume_dist','resource');" 2>/dev/null \
  | tail -n +2 | while read -r line; do yel "  注意: $line"; done

echo
echo "===== 5) 应用侧驱动版本 ====="
python3 - <<'PY' 2>/dev/null || echo "  （没装 python3，跳过）"
import pymysql
print("  PyMySQL", pymysql.__version__, "（>=1.0 才稳支持 caching_sha2_password）")
PY

echo
echo "===== 6) 备份是否就绪（升级前必须有一次可回滚的备份）====="
if [ -d /var/backups/it-monitor/db ]; then
  ls -1t /var/backups/it-monitor/db | head -3 | sed 's/^/  /'
  grn "  → 有备份目录，确认最新一份是今天备份的"
else
  red "  → 没有 /var/backups/it-monitor/db，先跑一次 backup_db.sh"
fi

echo
echo "预检完成。下一步：docs/MySQL升级8.0.md"
