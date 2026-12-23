#!/bin/bash
# ==========================================================================
# 系统安全更新后的验收脚本（D19）
# ==========================================================================
# 用法：bash post_upgrade_check.sh
#      只读检查，不改任何东西。全部通过返回 0，有问题返回 1。
#
# 为什么需要：
#   dnf upgrade-minimal --security 可能升级内核 / glibc / openssl，
#   这些一升就要重启，重启后「服务没自启」「MySQL 起不来」「nginx 配置被重置」
#   都很常见。靠肉眼一条条看容易漏，脚本一次过完。
# ==========================================================================
set -uo pipefail

HOST_IP="${HOST_IP:-127.0.0.1}"
ok=0
bad=0

pass() { printf '  \033[32m✅ %s\033[0m\n' "$*"; ok=$((ok+1)); }
fail() { printf '  \033[31m❌ %s\033[0m\n' "$*"; bad=$((bad+1)); }
warn() { printf '  \033[33m⚠️  %s\033[0m\n' "$*"; }

echo "=========================================="
echo "  系统更新后验收（$(date '+%Y-%m-%d %H:%M:%S')）"
echo "=========================================="

echo
echo "【1】系统版本与内核"
echo "  系统：$(grep -E '^PRETTY_NAME' /etc/os-release | cut -d'"' -f2)"
echo "  内核：$(uname -r)"

echo
echo "【2】还剩多少待装安全更新"
LEFT=$(dnf -q check-update --security 2>/dev/null | grep -c '^[a-zA-Z0-9]' || true)
if [ "${LEFT:-0}" -eq 0 ]; then
  pass "已无待装安全更新"
else
  warn "还有 $LEFT 个安全更新（可能要求等下一个窗口）"
fi

echo
echo "【3】关键服务状态"
for svc in it-monitor mysqld nginx bt; do
  if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
    if systemctl is-active --quiet "$svc"; then
      pass "$svc 运行中（开机自启：$(systemctl is-enabled "$svc" 2>/dev/null || echo '?')）"
    else
      fail "$svc 未运行"
    fi
  fi
done

echo
echo "【4】应用健康检查"
BODY=$(curl -s --max-time 5 "http://${HOST_IP}:5000/health" 2>/dev/null || echo "")
if echo "$BODY" | grep -q '"status":"ok"'; then
  pass "应用健康：$BODY"
elif echo "$BODY" | grep -q '"status":"degraded"'; then
  fail "应用降级（多半是数据库连不上）：$BODY"
else
  fail "应用无响应：${BODY:-（空）}"
fi

echo
echo "【5】指标与巡检"
MET=$(curl -s --max-time 5 "http://${HOST_IP}:5000/metrics" 2>/dev/null || echo "")
if [ -z "$MET" ]; then
  fail "取不到 /metrics"
else
  TOTAL=$(echo "$MET" | awk '/^it_monitor_scan_total /{print $2}')
  STALE=$(echo "$MET" | awk '/^it_monitor_scan_stale /{print $2}')
  AGE=$(echo "$MET" | awk '/^it_monitor_scan_age_seconds /{print $2}')
  RECON=$(echo "$MET" | awk '/^it_monitor_db_reconnects_total /{print $2}')
  echo "  巡检轮次=$TOTAL  停摆标记=$STALE  距上次=${AGE}s  断连重建=$RECON"
  if [ "${TOTAL:-0}" -gt 0 ] && [ "${STALE:-1}" -eq 0 ]; then
    pass "定时巡检正常（重启后已恢复）"
  else
    fail "巡检异常：总轮次=$TOTAL 停摆=$STALE"
  fi
fi

echo
echo "【6】Nginx 配置"
if nginx -t >/dev/null 2>&1; then
  pass "nginx -t 通过"
else
  fail "nginx 配置有错（跑 nginx -t 看详情）"
fi

echo
echo "【7】磁盘与内存（更新后常见问题是 /boot 被旧内核占满）"
echo "  根分区：$(df -h / | awk 'NR==2{print $3" / "$2" ("$5")"}')"
echo "  /boot ：$(df -h /boot 2>/dev/null | awk 'NR==2{print $3" / "$2" ("$5")"}' || echo '无独立分区')"
MEM=$(free -m | awk 'NR==2{printf "%sM / %sM", $3, $2}')
echo "  内存：$MEM"

echo
echo "【8】应用日志近 2 分钟有无异常"
if command -v journalctl >/dev/null 2>&1; then
  ERRS=$(journalctl -u it-monitor --since "2 min ago" --no-pager 2>/dev/null | grep -cE "Traceback|ERROR|CRITICAL" || true)
  if [ "${ERRS:-0}" -eq 0 ]; then
    pass "近 2 分钟无 ERROR/Traceback"
  else
    fail "近 2 分钟有 $ERRS 条错误（journalctl -u it-monitor -n 50 看详情）"
  fi
fi

echo
echo "=========================================="
if [ "$bad" -eq 0 ]; then
  printf '  结果：\033[32m✅ 全部通过（%d 项）\033[0m\n' "$ok"
  echo "=========================================="
  exit 0
else
  printf '  结果：\033[31m❌ %d 项异常 / %d 项通过\033[0m\n' "$bad" "$ok"
  echo "=========================================="
  exit 1
fi
