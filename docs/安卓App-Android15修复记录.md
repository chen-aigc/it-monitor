# 安卓 App 在 Android 15 上打不开的排查与修复

> 记录 2026-12-04 的一次真实故障：Web 端一切正常，手机 App 打开只显示
> 「We're sorry … 请求的页面 `file:///data/user/0/plus.XXX/files/apps/XXX/var/www/html/index.html` 无法打开」。

---

## 一、故障现象

```
手机：vivo V2171A / OriginOS 15（Android 15）/ 内核 5.10.233
App：资产监控（HBuilderX 5+App 打的壳，加载 http://<服务器公网IP>/）
表现：Web 端、手机浏览器都正常；只有 App 打开报错
       报错页是 5+ 运行时自带的错误页，不是业务代码出错
```

**关键判断：浏览器能开 → 服务端没问题，问题在 App 外壳。**

---

## 二、排查过程（按顺序，每一步都排除了一个可能）

| 步骤 | 动作 | 结果 | 结论 |
|---|---|---|---|
| 1 | 清 App 数据后重开 | 仍报错 | 不是「数据被清理」 |
| 2 | 重装同版本 APK | 仍报错 | 不是「安装包损坏」 |
| 3 | 解包看 `assets/data/dcloud_control.xml` | `appid="H507D1ACE"`，`<hbuilder version="1.9.9.82692">` | 发现 APPID 不是当前账号的 |
| 4 | 查 DCloud 控制台 | 账号下只有 `H51F8574`（5+应用） | APPID 与工程不一致 |
| 5 | 改 manifest 的 `id` 为账号的 APPID → 云打包 | 仍报「AppID 无效」 | 手改文件绕不过绑定，必须走 IDE「重新获取」 |
| 6 | IDE 点「重新获取」→ 生成 `H5CC0EFC9` → 云打包 | 打包成功，装上一看**还是报错** | APPID 修好了，但故障没解决 |
| 7 | 解包对比新旧包 | 运行时字段仍是 `1.9.9.82692`，体积都是 4.96 MB、4 个 so | **纯 5+App 模板停更了，云打包换不掉引擎** |
| 8 | 确认手机系统 | Android 15 | 老运行时（2019 年，targetSdk 老）在 Android 10+ 分区存储、14+ targetSdk 强制要求下解压资源包失败 |
| 9 | 改用 uni-app 外壳重新打包 | 新包 14.15 MB / 15 个 so / 8 个 weex 库 / 含 `app-service.js` | 引擎换成了 uni-app 运行时 |
| 10 | 装机验证 | 正常进入监控台 | ✅ 修复 |

---

## 三、根因

**不是代码错，也不是配置错，是「用了停更的运行时」。**

```
5+App（HBuilder 老项目）的运行时最后一次更新是 2019 年（1.9.9.x）。
它的启动流程是：
  App 启动 → 把 APK 里的 assets/apps/<APPID>/www/ 解压到
  /data/user/0/plus.<APPID>/files/apps/<APPID>/www/
  → 再加载这个本地文件

Android 10 起分区存储（Scoped Storage）收紧，
Android 14/15 进一步限制 + targetSdk 强制要求，
老引擎的解压这一步被系统拦掉 → 文件不存在 → 报 file:/// 无法打开。

而 HBuilderX 云打包纯 5+App 项目时，套用的仍然是那个老模板，
所以「重新打包」根本不会换引擎 —— 这是路线问题，不是操作问题。
```

---

## 四、修复方案：迁移到 uni-app 外壳

**新工程：`D:\HBuilderX\HBuilderX\AssetMonitorUni`**

```
AssetMonitorUni\
├── manifest.json          uni-app 配置（Vue3 / targetSdk 34 / 联网权限）
├── pages.json             单页面路由（无标题栏，全屏）
├── main.js                Vue3 入口（createSSRApp）
├── App.vue                应用生命周期
├── index.html             H5 模板
├── pages\index\index.vue  核心：全屏 web-view 加载远程监控台
└── README.md              打包步骤
```

**核心代码就是全屏 `<web-view>`：**

```html
<web-view v-if="url" :src="url" @error="onError"></web-view>
```

**外加一层兜底界面**（加载失败时显示原因 + 重新加载按钮 + 目标地址，
而不是让用户面对白屏）—— 这比单纯 web-view 多写的几十行，是故障时唯一能自救的地方。

### manifest 关键配置

```json
{
  "appid": "__UNI__0F75532",
  "name": "资产监控",
  "versionName": "1.1.0",
  "versionCode": "110",
  "vueVersion": "3",
  "app-plus": {
    "distribute": {
      "android": {
        "targetSdkVersion": 34,        // Android 14/15 必需
        "minSdkVersion": 21,
        "permissions": [
          "INTERNET", "ACCESS_NETWORK_STATE"
        ]
      }
    }
  }
}
```

### 打包步骤

```
1. HBuilderX → 文件 → 打开目录 → 选 AssetMonitorUni（不是 pages 子目录）
2. 双击 manifest.json → 基础配置 → 应用标识（AppID）→「重新获取」
   （会创建 uni-app 类型的应用，与旧的 5+应用 不是同一类）
3. 发行 → 原生App-云打包 → Android → 正式版 → 使用云端证书
4. 下载 APK → 手机先卸载旧版（包名变了）→ 装新版
```

---

## 五、结果对比

| 项 | 旧包（5+App） | 新包（uni-app） |
|---|---|---|
| 大小 | 4.96 MB | 14.15 MB |
| .so 数量 | 4 | 15 |
| weex 引擎 so | 0 | 8 |
| uni-app 资源 | 无 | app-service.js / app-config.js |
| targetSdk | 老 | 34 |
| Android 15 | ❌ 打不开 | ✅ 正常 |

---

## 六、经验（比修复本身更有用）

1. **「重新打包」不等于「修好了」** —— 先确认运行时有没有变，体积、so 数量是最快的判断依据。
2. **错误页的归属要看清楚** —— 「We're sorry」是运行时错误页，不是业务代码抛的，
   说明还没进到你的页面，别去查业务逻辑。
3. **技术选型要看更新状态** —— 5+App（HBuilder 老模板）已停更，
   同门产品 uni-app 是它在维护中的替代品；选型时先看「还在不在更新」。
4. **外壳 App 必须能兜底** —— web-view 白屏时用户毫无信息；
   加一个「加载失败 + 地址 + 重试」的界面，故障排查成本会低很多。
5. **APPID 与账号绑定要走 IDE** —— 手改 manifest 的 id 绕不过云打包校验，
   必须用 IDE 的「重新获取」建立绑定。

---

## 七、遗留说明

```
· 旧工程 D:\HBuilderX\HBuilderX\HotelMonitorAPP 保留作参考，
  但已废弃（不再用于打包），里面仍是 2019 年的 5+App 模板。
· 新包包名与旧包不同（APPID 变了），安装时需先卸载旧版。
· 手机上的旧 App 可以删了。
```

---

## 证书口径：一直用 DCloud 云端证书（别换）

**怎么确认的**：从 `资产监控_uni版_v1.1.0_20261204.apk` 里解出签名块（`META-INF/*.RSA`）看证书主体：

```
subject = C=CN, O=Android, OU=Android, CN=N18J9L8Km...（一长串随机串）
```

`O=Android` + 随机长串 CN 是 **DCloud 云端证书**的特征（自建证书的 CN 是你自己填的名字）。
另外工程里的 `unpackage/cache/cloudcertificate/package.keystore` 只是**云端证书的本地缓存**，
不是自有证书的存放位置 —— 这点容易误判。

**结论**：

```
· 后续所有版本继续选「使用云端证书」（HBuilderX 会复用 DCloud 账号下那一份）
· 换证书 = 换签名 → 覆盖安装失败（提示「应用未安装」/ 签名冲突）→ 只能卸载重装
· 本项目是自用 + 演示，不上应用商店，云端证书足够，还省掉「keystore 密码丢失」的风险
  （自有证书更适合要上架的场景）
```

---

## 1.1.1（2026-12-07）：更换 App 图标

```
图标设计：深蓝底 + 白色机柜 + 青色 270° 断点弧 + 左侧网络拓扑
源图 2048×1832（非正方形）→ 中心裁切 1832×1832 → 1024×1024 母版
生成档位：72 / 96 / 144 / 192（hdpi~xxxhdpi）+ 1024 商店图
落位：unpackage/res/icons/；manifest.json 写入 app-plus.distribute.icons
版本号：1.1.0 (110) → 1.1.1 (111)，提高 versionCode 才能覆盖安装
```

**装完图标没变？** 那是 launcher 缓存：长按图标 → 应用信息 → 清除缓存，或重启桌面。

### 1.1.1 构建记录（2026-12-07）

`
构建产物：unpackage/release/apk/__UNI__0F75532__20261207170039.apk
版本    ：1.1.1 (versionCode 111)
大小    ：15.16 MB（比 1.1.0 的 14.15 MB 大 1 MB，原因是把 1024 母版图标放进了 static/，
          会随包发布；已把母版移到工程根目录 icon-source-1024.png，下次构建可回到 ~14.2 MB）
签名    ：DCloud 云端证书，证书主体与 1.1.0 **完全一致** → 可直接覆盖安装
图标    ：res/drawable-{hdpi,xhdpi,xxhdpi,xxxhdpi}/icon.png 已替换为新设计（192px 档验证通过）
已归档  ：deploy/android/资产监控_uni版_v1.1.1_20261207.apk（APK 被 .gitignore 排除，不进版本库）
`

**安装建议**：直接覆盖安装（签名一致）。若桌面图标仍是旧的，属 launcher 缓存：
长按图标 → 应用信息 → 存储 → 清除缓存，或重启桌面。
