# IT 资产监控台

面向中小微企业的设备与网络监控系统。部署在云端，配合内网探针，**自动发现设备离线并推送钉钉告警**；内置 **AI 日志诊断**，把报错日志转成可执行的排障建议。

![IT 资产监控台 系统架构](docs/architecture.png)

## 系统架构

> 6 层：客户端 / 数据来源（浏览器、安卓 App、内网探针）→ 接入层 Nginx → 应用层 Flask（鉴权与安全 / 巡检与双探针比对 / AI 日志诊断 / 告警三层兜底 / 可观测性）→ 数据层 MySQL 5.7 → 外部服务（钉钉机器人、OpenAI 兼容大模型）→ 运维保障（systemd、fail2ban、deploy.sh 自动回滚、备份、CI）。
> 可编辑源：`docs/architecture.html`（2000×1600 浅色版式，改完用浏览器打开截图即可；`docs/architecture.png` 为 2× 高清 4000×3200）。

---

## 文档在哪

| 想知道 | 看哪个文件 |
|---|---|
| 每个文件/目录干什么 | docs/文件说明.md |
| 怎么发布、怎么回滚、出故障怎么查 | docs/运维手册.md |
| 安全做了什么、还剩什么风险 | docs/安全说明.md |
| AI 诊断的脱敏规则与提示词 | AI诊断-说明.md |
| 安卓 App 在 Android 15 上白屏 | docs/安卓App-Android15修复记录.md |
| 已知缺陷与修复顺序 | docs/缺陷清单.md |
| 这个项目现在什么水平 | docs/水平评估.md |
| 这轮整改为什么这么做 | docs/整改复盘.md |

> 路径相对本项目根目录；不做跳转链接（在浏览器里点相对链接会打不开）。

---

## 它解决什么问题

中小微企业的网络断线、设备离线往往无人知晓，通常要等员工报修才发现，平均滞后数小时。

这个系统做的事：**每分钟巡检一次，设备掉线 1 分钟内推送到手机**。

---

## 核心能力

### 监控

- **双探针**：云端探针（ICMP + TCP）+ 内网 Agent（零依赖 Python 脚本），两路结果对比
- **每分钟定时巡检**，支持手动一键巡检（10 秒冷却）
- **RCA 故障域诊断**：按外网 / 网关 / 终端分类，推断是「宽带断了」还是「交换机挂了」

> 单点监控分不清「对方挂了」还是「本端不可见」。双探针的价值在于：
>
> | 云端 | 内网 | 结论 |
> |---|---|---|
> | 通 | 通 | 全部正常 |
> | 通 | 不通 | 内网交换机 / AP 故障 |
> | 不通 | 通 | 宽带 / 运营商故障，或设备只是从公网不可达 |
> | 不通 | 不通 | 路由器 / 断电 |

### 告警

- 设备状态由在线变离线时推送钉钉群
- Webhook 地址存在 `.env`，不写死在代码里

### AI 日志诊断

- 粘贴报错日志，输出「可能原因 / 如何验证 / 处理建议 / 还缺什么信息」四段式建议
- **多类数据脱敏**：发送前抹掉私网 / 公网 IPv4、IPv6、邮箱、口令 / Token（`key=值` 与 JSON 写法都认）、Bearer / 裸 API Key、数据库连接串、库名与库用户；设备名与补充背景同样脱敏；入库只存脱敏后的片段
- **模型热切换**：后台界面切换模型 / 接口地址 / Key，保存后立即生效
- **多服务商兼容**：OpenAI 兼容协议，DeepSeek / Kimi / 通义 / 本地 Ollama 只需改配置
- **每日滚动摘要**：每天 02:30 压缩前 24 小时诊断，保证上下文长度恒定

> **安全边界**：模型的输出只渲染为文本，不解析为命令，不具备任何执行能力。
> 底线是「AI 输出只进人的眼睛，不进 shell」。

### 安全

| 措施 | 说明 |
|---|---|
| 会话密钥随机化 | 启动时生成随机 `secret_key` 写入 0600 文件，杜绝默认密钥伪造登录 |
| CSRF 同源校验 | 写操作要么 `Origin`/`Referer` 与 `Host` 同源，要么带 `X-Requested-With: XMLHttpRequest`；缺头默认 403（网页 / App 的 fetch 统一带头；探针接口用令牌鉴权豁免） |
| 初始密码 | 随机生成写 0600 `.admin_password`（已加入 `.gitignore`），首次登录强制改密，改密成功后删除该文件 |
| XSS 防护 | 前端数据全部用 `textContent` 渲染；Bootstrap / Font Awesome 自托管在 `static/vendor/`（SRI 校验一致）；HTML 无内联脚本 / 样式 / `onclick`；CSP 收紧为 `script-src 'self'; style-src 'self'`（无 `'unsafe-inline'`、无 CDN 外链） |
| 安全响应头 / HTTPS | 301 强制 HTTPS、HSTS、nosniff、X-Frame-Options、Referrer-Policy、CSP、Permissions-Policy；`.env.example` 的 `COOKIE_SECURE` 默认 1 |
| 接口限流 | Nginx `limit_req` + `limit_conn`，单 IP 10r/s、突发 20 |
| SSH 防爆破 | fail2ban + ipset 联动封禁 |
| 服务仅监听回环 | 应用只监听 `127.0.0.1:5000`，统一走 Nginx 反代 |
| 登录失败锁定 | 连续失败达阈值临时锁定 |
| 会话可撤销 | 登录时把服务端随机版本号（`sys_config.session_epoch`）写进签名 Cookie；登出、改密都轮转版本号 → 旧 Cookie 立即失效；无效/伪造 Cookie 调 `/logout` 不会误踢管理员 |
| 输入长度校验 | `/add` 按表结构校验 `device_type ≤20`、`device_name ≤100`、`ip_address ≤100`，超长返回 400；AI 配置 `base_url ≤255`、`model ≤64`；探针上报超长截断 |
| AI 接口地址校验 | 只允许 `http(s)`，禁止云元数据 / 链路本地地址（本地 Ollama 放行） |
| 密钥与备份 | AI Key 只写 `.env`（0600）且去换行；发布 / 数据库备份 `umask 077`；mysqldump 用临时 option 文件，不把密码放命令行 |
| 操作审计 | 登录后的写操作落 `op_audit`（时间 / 操作 / 方法 / 路径 / 结果 / 耗时 / IP / 摘要），`/api/audit` 与后台面板可查；改密视图清 session 前先记操作人，审计失败不影响业务 |

### 可观测性

- `/metrics` 暴露 15 个 Prometheus 指标（巡检轮次/耗时/最后巡检时间/设备在线离线数/
  告警成败/断连重建/落盘积压…），默认只允许 127.0.0.1 抓取
- **自检任务**每 5 分钟判断「巡检是否停摆」（阈值 300 秒），停摆推告警、恢复推通知；
  这个检查独立于巡检本身 —— 否则巡检停了它也不会执行
- 告警三层兜底：主渠道重试 → 备用渠道 → 落盘后每 5 分钟补发（上限 500 条）
- **操作审计**：登录后的写操作（新增 / 删除设备、巡检、改密、AI 配置 / 诊断）统一写入 `op_audit`；
  后台「操作审计」可按操作类型 / 方法 / 关键词（路径、摘要、IP）筛选；摘要里密码 / Key 只留 `***`，AI 日志只记长度不记正文

### 运维

- `/health` 同时检查服务与数据库连通性
- systemd 托管：开机自启、崩溃自动重启
- **一键发布 `deploy`**：备份 → 重启 → 健康检查 → **失败自动回滚**
- 数据库每天 03:00 自动备份，保留 7 天

---

## 快速开始

### 1. 准备

```bash
git clone <repo>
cd <repo>
pip install -r requirements.txt
```

### 2. 配置

复制环境变量模板并填写：

```bash
cat > .env <<'EOF'
DB_HOST=127.0.0.1
DB_USER=your_user
DB_PASSWORD=your_password
DB_NAME=your_db
HOST=127.0.0.1
PORT=5000
COOKIE_SECURE=0   # 本地纯 HTTP 调试用 0；线上 HTTPS 必须设 1
EOF
chmod 600 .env
```

`SECRET_KEY` 首次启动会自动生成到 `.flask_secret`，无需手填。

### 3. 启动

```bash
python app.py
# 或者用 systemd（推荐）：
sudo cp deploy/it-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now it-monitor
```

### 4. 配置内网探针（可选）

在客户内网的任意机器上：

```bash
cp agent.json.example agent.json
# 编辑 agent.json，填 server / token / 要探测的目标
python probe_agent.py --once   # 测一轮
python probe_agent.py          # 常驻，每 60 秒一轮
```

`token` 需与服务器 `.env` 中的 `PROBE_TOKEN` 一致；`server` 生产必须 `https://`（示例默认就是），
本地纯 HTTP 自测才在 `agent.json` 里加 `"allow_http": true`；`agent.json` 权限建议 `chmod 600`。

### 5. 配置 AI 诊断（可选）

登录后台 → 页面底部「AI 日志诊断」→「模型设置」：

| 字段 | 示例 |
|---|---|
| 接口地址 | `https://api.deepseek.com/v1` |
| 模型名称 | `deepseek-chat` |
| API Key | 用户 Key |

保存后立即生效，无需重启。

---

## 运维命令

```bash
deploy              # 部署（备份 → 重启 → 检查 → 失败自动回滚）
deploy --list       # 查看所有备份
deploy --rollback   # 回滚到上一个版本
deploy --no-restart # 只备份不重启
backup-db           # 手动备份数据库
```

---

## 技术栈

| 层次 | 选型 |
|---|---|
| 应用 | Flask + APScheduler |
| 数据 | MySQL 5.7 |
| 接入 | Nginx（反代 / 限流 / 静态资源） |
| 部署 | 阿里云轻量应用服务器 + systemd |
| 多端 | Web 响应式 + HBuilderX 打包安卓 App |

---

## 项目结构

```
├── app.py                  # 主应用（路由、巡检、告警、AI 接口）
├── ai_service.py           # AI 服务层（脱敏、模型调用、提示词）
├── probe_agent.py          # 内网探针 Agent（零依赖）
├── deploy.sh               # 一键发布（含自动回滚）
├── backup_db.sh            # 数据库备份
├── templates/              # 前端页面
├── static/                 # 本地前端资源：app.css / app.js / login.* + vendor（Bootstrap 5.3.0、Font Awesome 6.0.0）
├── deploy/                 # systemd / nginx 配置参考
├── tests/test_api.py       # 24 条接口集成用例（打真实服务）
├── tests/test_units.py     # 119 条单元用例（不连库，CI 自动跑）
├── .github/workflows/ci.yml # GitHub Actions：每次提交跑单测
├── LICENSE                 # MIT
├── THIRD_PARTY_NOTICES.md  # 第三方组件与图标署名（Bootstrap / Font Awesome）
├── AI诊断-说明.md           # AI 功能详细说明
└── docs/architecture.png   # 系统架构图（README 顶部引用；源文件 docs/architecture.html）
```

---

## 测试

```bash
pip install -r requirements.txt

# 单元测试（不连库、不打服务，CI 里跑的就是这些）
pytest tests/test_units.py tests/test_probe_agent.py tests/test_routes_units.py tests/test_app_extra_units.py -q

# 集成测试（要一台部署好的服务 + 真 MySQL）
export BASE_URL=http://your-host
export TEST_PASSWORD=your-admin-password

pytest -v --html=report.html --self-contained-html

# 分组执行
pytest -m smoke -v      # 冒烟
pytest -m security -v   # 安全
pytest -m negative -v   # 异常/边界
```

共 **24 条集成 + 169 条单元** 用例：

- 集成（`test_api.py`）：鉴权校验、设备 CRUD、CSRF 拦截、限流触发、探针令牌、XSS 存储
- 单元（`test_units.py`）：多类脱敏（IPv4/IPv6/JSON/Key）、探活判定、巡检告警、自检状态机、告警三层兜底、Key 存储、连接复用、巡检锁、AI 接口地址校验、操作审计、前端 CSP 加固、会话版本撤销、输入长度校验
- 探针 Agent（`test_probe_agent.py`，20 条）：ping/TCP 探测、上报请求与令牌头、HTTP 错误/网络异常、日志轮转、`run_once` 结果汇总、配置校验与 `--once` 入口（全 mock，不联网）
- 路由级（`test_routes_units.py`，19 条）：探针上报、AI 配置读写/校验、AI 诊断与脱敏入库、每日摘要、操作审计筛选、设备列表/新增/删除、巡检冷却、登录锁定/成功/异常（Flask test_client + 假 DB）
- 配置/摘要/会话（`test_app_extra_units.py`，11 条）：env/dotenv/secret_key、sys_config 读写、会话 epoch 读写/轮转/校验、根因诊断、每日摘要生成与失败降级、初始密码文件
- CI：GitHub Actions 每次提交跑单元测试（不依赖数据库）
- 最近本机验证（2027-01-02）：单元/探针/路由/配置 `pytest tests/test_units.py tests/test_probe_agent.py tests/test_routes_units.py tests/test_app_extra_units.py -q` → **169 passed**；三个核心文件覆盖率实测 **89%**（`app.py` 90%、`ai_service.py` 63%、`probe_agent.py` 93%）；对接已部署服务的 `tests/test_api.py`（`BASE_URL=https://chen-itops.cn` + `TEST_PASSWORD`/`PROBE_TOKEN`）实跑 → **23 passed / 1 skipped**（仅 `/health` 因公网 nginx 返回 403 跳过）。

---

## 已知限制

- 单机部署，无高可用；规模上去需要应用多副本 + 云数据库主从
- ~~业务站目前是 HTTP~~ → **已上 HTTPS**（`monitor.example.com`，Let's Encrypt 自动续期，强制跳转 + HSTS + 安全响应头 + Cookie Secure）
- ~~前端仍引用 bootcdn 的 CDN 资源~~ → **已本地化（2026-12-28）**：Bootstrap / Font Awesome 放在 `static/vendor/`，CSP 去掉 `'unsafe-inline'` 与 CDN 外链，补 `Permissions-Policy`，直接 IP 访问跳域名
- MySQL 5.7 已停止官方支持。评估过升级 8.0：本机 896MB 内存不足以跑双实例或稳妥升级，决定暂不升（触发条件：有外部客户 / 换 2C4G / 迁云数据库），详见 `docs/缺陷清单.md` 的 D4
- AI 诊断不支持流式输出，单次日志上限 6000 字符

## 规划中

- 企业知识库（RAG）：历史工单与排障经验向量化后注入提示词
- AI 主动探测工具：在严格白名单下允许模型调用 ping / 端口探测
- 多可用区部署

---

## 脱敏说明

开源版本已做脱敏：真实域名统一写成 `monitor.example.com`，公网 IP 写成文档保留地址 `203.0.113.10`，内网示例改成 `192.168.1.x`，服务器目录改成通用路径（`/opt/it-monitor`、`/var/backups/it-monitor`、`/var/log/nginx`）。
部署时按实际环境替换即可；`.env`、`agent.json`、探针日志与数据库备份均不入库。

## 许可证

本项目按 **MIT** 许可证发布（见 LICENSE）。
第三方组件与图标署名见 THIRD_PARTY_NOTICES.md（图标 Font Awesome Free，CC BY 4.0）。

---

本项目为个人独立完成的实践项目，用于学习运维全流程：
从功能开发、部署上线、安全加固，到监控告警、自动化发布与质量保障。
