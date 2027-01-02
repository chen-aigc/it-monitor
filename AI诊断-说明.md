# AI 日志诊断 · 功能说明

## 一、能做什么

在监控台页面粘贴一段报错日志，点「开始诊断」，返回结构化的排障建议：

```
### 可能原因（按可能性从高到低，最多 3 条）
### 如何验证（只读命令或检查点）
### 处理建议
### 还需要补充的信息
```

支持任意 **OpenAI 兼容协议**的服务商，切模型只改配置、**不用重启**：

| 服务商 | 接口地址 | 模型名 |
|---|---|---|
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| Kimi | `https://api.moonshot.cn/v1` | `moonshot-v1-8k` |
| 通义千问 | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| 本地 Ollama | `http://127.0.0.1:11434/v1` | `qwen2.5:7b` |

## 二、安全设计（重点）

### 1. 发送前强制脱敏

日志在离开服务器之前，会被正则替换掉：

| 类型 | 例子 | 脱敏后 |
|---|---|---|
| 私网 / 保留 IPv4 | `192.168.1.50`、`10.1.2.3`、`172.16.8.9` | `192.168.X.X`、`10.1.X.X`、`172.16.X.X` |
| 公网 IP | `203.0.113.45` | `X.X.X.X` |
| IPv6 | `fe80::1ff:fe23:4567:890a` | `<IPv6>` |
| 邮箱 | `admin@company.com` | `<邮箱>` |
| 口令 / Token（`key=值` 或 JSON `"key": "值"` 都认） | `password=your_password`、`{"token": "abcd1234"}` | `password=<已隐藏>` |
| 连接串 | `mysql://root:abc@ip:3306/db` | `<数据库连接串>` |
| 库名 / 库用户 | `app_db` | `<已隐藏>` |
| 裸 Key / Authorization | `Authorization: Bearer sk-abc…`、`sk-…` | `Bearer <已隐藏>`、`<API Key>` |

实测以上敏感项全部被抹掉，页面会显示「已脱敏后发送」。

**不只日志正文**：`device`（设备名）与 `context`（补充背景）也会过同一套 `sanitize()` 后才进 prompt；
诊断记录落库的 `log_excerpt` 存的是**脱敏后**的 `clean` 片段（不是原始输入），
所以密码 / IP 不会以明文进 MySQL 和备份。

### 2. AI 只读，绝不执行

代码层面的落点：

- `ai_service.chat()` **只返回文本**，没有任何 `subprocess` / `os.system` 调用
- 前端用 `textContent` 渲染模型输出，不解析 HTML、不执行脚本
- 系统提示词里明确要求「不要输出可直接执行的危险命令」

**底线：AI 的输出只进人的眼睛，不进 shell。**
将来若要加「一键执行建议」，等于把服务器的执行权交给了概率模型——不要加。

## 三、配置方式

### 方式 A：后台界面（推荐）

页面 →「AI 日志诊断」卡片 → 右上角 **模型设置** → 填接口地址、模型名、API Key → 勾选「启用」→ 保存。

**立即生效，无需重启**（开关 / 接口地址 / 模型存 `sys_config` 表，每次请求现读；API Key 只写 `.env` 的 `AI_API_KEY`，不存数据库）。

API Key 保存后不会回显，接口只返回 `has_key: true/false`。

### 方式 B：环境变量

```bash
cd /opt/it-monitor
cat >> .env <<'EOF'
AI_ENABLED=1
AI_BASE_URL=https://api.deepseek.com/v1
AI_MODEL=deepseek-chat
AI_API_KEY=sk-<API_KEY>
EOF
chmod 600 .env
systemctl restart it-monitor
```

优先级：**Key 以 `.env` 的 `AI_API_KEY` 优先**（`.env` 无 Key 时兼容读取历史 `sys_config.ai_api_key`，启动迁移会删除该行）；其它项（开关 / 模型 / 接口地址）**数据库配置 > 环境变量 > 内置默认值**。

## 四、接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/ai/config` | 读配置（不返回 key） |
| POST | `/api/ai/config` | 改配置（`enabled` / `base_url` / `model` / `api_key`） |
| POST | `/api/ai/diagnose` | 诊断，body：`{"log": "...", "device": "可选"}` |
| GET | `/api/ai/digests` | 最近 7 天每日摘要 |

## 五、每日摘要（防上下文爆炸）

`ai_diagnoses` 记录每次诊断，每天 **02:30** 由定时任务把前 24 小时的诊断压成一条 200 字摘要存进 `ai_digests`。

下次诊断时，摘要会作为背景一起发给模型——**上下文长度恒定**，不会因为历史越积越多而爆 token。

## 六、数据表

```sql
ai_diagnoses(id, log_excerpt, advice, model, masked, created_at)
ai_digests(digest_date, summary, created_at)
```

## 七、成本

DeepSeek 约 ¥1 / 百万 token。单次诊断约 1~2k token，**每天诊断 20 次，月成本不到 2 元**。

## 八、已知限制

- 不支持流式输出（一次性返回，等待 5~20 秒）
- 单次日志上限 6000 字符，超出部分截断
- 摘要任务依赖服务常驻；服务停机会跳过当天
- 模型输出质量取决于所选模型，建议用中文能力强的（DeepSeek / 通义）

## 九、面试可以这么讲

> 「AI 诊断这块，真正难的不是调 API，是**三个工程问题**：
> 一是脱敏——日志里有内网拓扑、口令、IP v4/v6 和 Key，发出去之前必须结构化抹掉，并且设备名 / 补充背景同样处理、入库只存脱敏后的片段；
> 二是上下文——历史故障会越积越多，用『每日滚动摘要』把上下文压到恒定长度；
> 三是安全——AI 输出只渲染不执行，从代码结构上就不给它碰系统的能力。
> 模型本身可替换，切 DeepSeek/通义只改配置，不重启。」
