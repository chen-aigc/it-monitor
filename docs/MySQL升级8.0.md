# MySQL 8.0 升级手册（缺陷 D4）

**为什么升**：MySQL 5.7 已停止官方支持，不再有安全补丁；遇到 CVE 只能靠运气。
**风险等级**：中高（要停机窗口、要回滚预案、可能踩认证插件/字符集/保留字）。
**预计耗时**：30~60 分钟（含备份与验证）。

> 自动化工具只能修改代码与编写文档，**升级必须在服务器上人工执行**。
> 下面每一步都能验证，出问题按「回滚」章节退回 5.7。

---

## 一、升级前（预检 + 备份）

```bash
cd /opt/it-monitor
bash deploy/check_mysql_upgrade.sh        # 只读预检：版本/插件/字符集/保留字
/opt/it-monitor/backup_db.sh                # 必须有一次当天备份
ls -lh /var/backups/it-monitor/db | head -3
```

**预检要重点看三件事**：

| 检查项 | 期望 | 不符合怎么办 |
|---|---|---|
| 用户认证插件 | `mysql_native_password` 或已迁移 | 升级后 8.0 默认 `caching_sha2_password`，PyMySQL ≥1.0 支持；老驱动要升级 |
| 表排序规则 | `utf8mb4_general_ci` / `utf8mb4_unicode_ci` | 8.0 默认 `utf8mb4_0900_ai_ci`，唯一键可能冲突 → 升级时显式 `--default-collation` |
| 保留字列名 | 无 `rank/groups/system/window` 等 | 有就先改列名（或升级后用反引号） |

## 二、升级步骤（停机窗口内）

```bash
# 1. 停应用（避免升级过程中写入）
systemctl stop it-monitor

# 2. 再备份一次库（升级前的最终快照）
mysqldump -u<user> -p --single-transaction --routines --triggers <db> \
  > /var/backups/it-monitor/db/pre-8.0-$(date +%Y%m%d_%H%M).sql

# 3. 装 8.0（宝塔：软件商店 → MySQL 8.0；命令行：包管理器对应 mysql-server-8.0）
#    注意不要同时卸 5.7 —— 让安装器做原地升级

# 4. 启动并升级系统表
systemctl start mysqld
mysql_upgrade -u<user> -p       # 8.0 会自动跑，但手动跑一次确认

# 5. 验证版本
mysql -u<user> -p -e "SELECT VERSION();"
```

## 三、升级后验证（按顺序）

```bash
# ① 表都还在、行数对得上
mysql -u<user> -p -e "SELECT table_name, table_rows FROM information_schema.tables
                      WHERE table_schema='<db>';"

# ② 应用能连上（认证插件兼容性）
cd /opt/it-monitor && python3 -c "import app; print('import ok')"

# ③ 服务起来且健康检查含 db:true
systemctl start it-monitor
curl -s http://127.0.0.1:5000/health      # 期望 {"status":"ok","db":true}

# ④ 冒烟用例全过
export BASE_URL=http://127.0.0.1 TEST_PASSWORD=<密码>
pytest -m smoke -v

# ⑤ 观察 10 分钟：巡检是否照常 1 分钟一轮
curl -s http://127.0.0.1:5000/metrics | grep -E "scan_total|scan_age"
```

## 四、回滚（升级失败时）

```bash
systemctl stop it-monitor
systemctl stop mysqld

# 装回 5.7（宝塔软链切换 / 包管理器对应版本）
systemctl start mysqld

# 用升级前的快照恢复
mysql -u<user> -p <db> < /var/backups/it-monitor/db/pre-8.0-<时间戳>.sql

systemctl start it-monitor
curl -s http://127.0.0.1:5000/health
```

**回滚的前提**：升级前那份 `pre-8.0-*.sql` 必须成功（检查文件大小 > 0）。

## 五、升级完成后要改的东西

```
· requirements.txt 里 PyMySQL 保持 >=1.0（现在锁 1.2.4，兼容）
· .env 里如果写了旧的连接参数（如 ssl_mode），确认 8.0 下仍然有效
· docs/缺陷清单.md 把 D4 标成已修
· docs/水平评估.md 的「已知风险」删掉 MySQL EOL 那条
```

## 六、为什么不能「顺手升级」

```
· 8.0 默认认证插件变了 → 老驱动连不上，服务直接 500
· 默认排序规则变了   → 唯一键/联合索引可能冲突
· 有保留字列名       → 老 SQL 直接报语法错
任何一条踩中，都是在停机窗口里才发现，所以先预检、先备份、留回滚。
```
