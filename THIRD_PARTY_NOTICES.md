# 第三方组件与许可证声明（IT 资产监控台）

本项目自身按 **MIT** 许可证发布（见 `LICENSE`）。
下面列出运行时使用的第三方组件及各自许可证。前端通过 CDN 加载，未在仓库内分发文件。

## 前端（CDN）

| 组件 | 版本 | 许可证 | 使用位置 | 义务 |
|---|---|---|---|---|
| [Bootstrap](https://getbootstrap.com/) | 5.3.0 | MIT | `templates/index.html`、`templates/login.html` | 保留版权与许可声明 |
| [Font Awesome Free](https://fontawesome.com/license/free) | 6.0.0 | 代码 MIT / 图标 **CC BY 4.0** / 字体 **SIL OFL 1.1** | 同上 | **图标需署名**（已在页面页脚与 README 注明） |

> 本项目**未打包任何字体文件**。页面使用的字体是系统字体
> （`sans-serif`；Windows 上通常渲染为微软雅黑，macOS 上为苹方），
> CSS 里只是引用用户机器上已安装的字体，不涉及字体分发。

## 后端（Python）

| 组件 | 版本 | 许可证 | 用途 |
|---|---|---|---|
| [Flask](https://flask.palletsprojects.com/) | 3.1.3 | BSD-3-Clause | Web 框架 |
| [Werkzeug](https://werkzeug.palletsprojects.com/) | 3.1.9 | BSD-3-Clause | WSGI / 安全函数 |
| [PyMySQL](https://github.com/PyMySQL/PyMySQL) | 1.2.4 | MIT | MySQL 驱动 |
| [APScheduler](https://github.com/agronholm/apscheduler) | 3.11.3 | MIT | 定时巡检 / 每日摘要 |
| [requests](https://requests.readthedocs.io/) | 2.34.2 | Apache-2.0 | 告警 webhook |
| [python-dotenv](https://github.com/theskumar/python-dotenv) | 1.2.4 | BSD-3-Clause | 读取 `.env` |

## 开发/测试

| 组件 | 版本 | 许可证 |
|---|---|---|
| [pytest](https://pytest.org/) | 9.2.0 | MIT |

## 运行时外部服务

| 服务 | 说明 |
|---|---|
| 阿里云 ECS / Nginx / MySQL | 阿里云服务与各自开源组件（Nginx BSD-2-Clause、MySQL GPLv2） |
| Let's Encrypt | 证书签发（免费，证书本身无版权限制） |
| 钉钉群机器人 Webhook | 告警推送（阿里云/钉钉服务条款） |
| 模型 API（可选，如 DeepSeek） | AI 日志诊断，默认关闭 |

## 署名

图标来自 **Font Awesome Free**，按 CC BY 4.0 要求署名：

> Icons by [Font Awesome Free](https://fontawesome.com) (CC BY 4.0)

更新日期：2026-12-07
