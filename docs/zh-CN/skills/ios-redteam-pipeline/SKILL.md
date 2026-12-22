---
name: ios-redteam-pipeline
description: End-to-end iOS red-team pipeline — IPA acquisition (App Store extraction, TestFlight, enterprise/ad-hoc sideload), class-dump/Hopper/Ghidra static analysis, Info.plist + entitlements + Keychain secret extraction, App Transport Security (ATS) misconfig + certificate-pinning bypass (frida-ios-dump, objection, SSL Kill Switch 2), URL-scheme / Universal Link hijack, exported-service enumeration, Frida runtime instrumentation. Companion to apk-redteam-pipeline for the iOS side of a mobile app catalogue. Use when target has an iOS app (App Store listing, TestFlight link, enterprise MDM distribution), when an IPA URL is found hosted on a web server, or when post-recon mentions "iOS app" / "mobile app" in scope alongside an Apple developer account.
sources: public_research, frida_docs, objection_docs, owasp_mastg
report_count: 0
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/ios-redteam-pipeline/SKILL.md](../../../../skills/ios-redteam-pipeline/SKILL.md)

## 何时使用本技能

触发条件：

- 侦察发现目标所属的 Apple Developer / App Store 发布者页面下有 1 个以上应用
- 发现 TestFlight 公开链接或企业/Ad-Hoc 分发的 `.ipa`/`manifest.plist`（OTA 安装）
- 面向客户的应用、经销商/合作伙伴门户，或员工移动端配套应用以 iOS 形式发布
- 漏洞赏金项目的范围内包含 iOS
- `apk-redteam-pipeline` 已经发现了 Android 的端点/机密 —— iOS 构建往往部署了*不同的*后端版本，值得做 diff（见 `hunt-shadow-api`）

不要用于：

- 纯 Android 目标 —— 那属于 `apk-redteam-pipeline`
- React Native / Flutter 应用，其在 Web 侧已通过 JS bundle 分析完全覆盖
- 仅服务端评估、范围内没有移动客户端的场景

---

## Stage 0 —— 清点组织拥有的所有 iOS 应用

```bash
# App Store search API (no auth, no scraping needed)
curl -s "https://itunes.apple.com/search?term=<brand>&country=us&entity=software&limit=50" | python3 -m json.tool

# Pull the full metadata for a known bundle ID (once you have one)
curl -s "https://itunes.apple.com/lookup?bundleId=com.<brand>.app&country=us"
```

提取：`trackId`、`bundleId`、`sellerName`（开发者账户 —— 可据此转向寻找同系列应用）、`version`、
`releaseNotes`（更新日志常常提及已弃用/已移除的 API 行为 —— 可提供给 `hunt-shadow-api`）。

与 Android APK 清单中发现的其他同系列应用 bundle ID 交叉比对（同一
多品牌集团通常会在两个平台上复用 `com.<corp>.<sub-brand>` 命名）。

---

## Stage 1 —— 获取 IPA

### 主要途径：从你控制的真实设备（购买/免费应用无需越狱）

```bash
# Install the app on a real device via Apple Configurator 2 or Xcode, then pull the .ipa
# Apple Configurator 2 (macOS): Devices > select device > right-click installed app > "Save to..."
# Or via libimobiledevice:
brew install libimobiledevice ideviceinstaller
ideviceinstaller -l              # list installed apps + bundle IDs
```

### 次要途径：TestFlight（如果项目公开分发 beta 版）

打开公开的 TestFlight 链接，通过 TestFlight 应用安装，然后按上述方式提取。
TestFlight 构建的加固程度常常**低于** App Store 发行版（调试日志仍然开启，
staging API 主机被硬编码）—— 如果两者都存在，始终优先选择 TestFlight 构建而非商店构建。

### 第三途径：企业 / Ad-Hoc 分发（OTA 安装）

```bash
# itms-services:// links embed a manifest.plist with a direct .ipa URL
curl -s "https://<target>/manifest.plist" | plutil -convert xml1 -o - -
# Look for <key>software-package</key> — that URL is a directly downloadable, unencrypted IPA
curl -sk -L "<software-package-url>" -o target.ipa
```

企业/Ad-Hoc IPA **没有 FairPlay 加密** —— 无需越狱或解密工具，
这一点与从设备中拉出的 App Store 二进制不同。

### 解密源自 App Store 的二进制（仅当从越狱设备提取时）

App Store 二进制在磁盘上经 FairPlay 加密；从越狱设备复制出来的二进制
需要运行时解密（`frida-ios-dump`、`bagbak` 或 `flexdecrypt`），静态工具才能
有效读取它：

```bash
pip install --break-system-packages frida-tools
# with frida-server running on the jailbroken device and the app in foreground:
python3 dump.py <bundle_id>          # frida-ios-dump — outputs a decrypted .ipa
```

---

## Stage 2 —— 解包与静态分析

```bash
# An IPA is just a zip
unzip -o target.ipa -d extracted_target/
cd extracted_target/Payload/*.app

# Info.plist — bundle ID, URL schemes, ATS config, entitlements hint
plutil -convert xml1 -o - Info.plist

# Entitlements — codesign reads the .app bundle (or the Mach-O binary), NOT Info.plist
codesign -d --entitlements :- Payload/<AppName>.app 2>/dev/null || \
  security cms -D -i embedded.mobileprovision | plutil -convert xml1 -o - -

# class-dump for Objective-C symbol/class recovery (compiled binary, not the .app bundle)
brew install class-dump
class-dump -H <AppBinaryName> -o headers/

# Swift binaries: class-dump won't show much — use Hopper, Ghidra, or `nm`/`strings` instead
nm -a <AppBinaryName> | grep -i swift | head -50
strings -a <AppBinaryName> > strings_target.txt
```

如果没有反汇编器、只想做一次快速研判，仅 strings dump 通常就能暴露
Stage 3 所要寻找的大部分内容。

---

## Stage 3 —— 机密 grep（与 apk-redteam-pipeline 相同的目录，加入 iOS 特有来源）

```bash
# URL grep — owned-domain references
grep -oE 'https?://[a-zA-Z0-9.-]+\.(target1|target2|target3)\.(com|io|net)[a-zA-Z0-9./_?=&%-]*' strings_target.txt | sort -u

# Cloud credentials (same 60-pattern catalog as Android — reuse verbatim)
grep -oE 'AKIA[A-Z0-9]{16}'                             # AWS Access Key
grep -oE 'AIza[A-Za-z0-9_-]{35}'                        # Google API key
grep -oE 'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*' strings_target.txt   # JWT

# iOS-specific: GoogleService-Info.plist (Firebase config bundled per-platform)
find extracted_target -iname "GoogleService-Info.plist" -exec plutil -convert xml1 -o - {} \;
# Look for API_KEY, PROJECT_ID, STORAGE_BUCKET, GCM_SENDER_ID, GOOGLE_APP_ID — same Firebase
# public-read tests as apk-redteam-pipeline Stage 6.

# iOS-specific: hardcoded config plists shipped in the bundle
find extracted_target -iname "*.plist" ! -iname "Info.plist" -exec sh -c 'echo "=== {} ==="; plutil -convert xml1 -o - "{}"' \;

# App Transport Security exceptions (Info.plist) — tells you if arbitrary/insecure loads are allowed
plutil -extract NSAppTransportSecurity xml1 -o - Info.plist 2>/dev/null
```

### 备份中遗留的 Keychain 条目（如果你有设备备份，无论是否加密）

```bash
pip install --break-system-packages iphone_backup_decrypt   # for encrypted local backups
# keychain-dumper (run ON a jailbroken device) for live keychain contents:
./keychain-dumper -e   # -e also decodes entitlements per item, showing which app owns which secret
```

---

## Stage 4 —— App Transport Security（ATS）配置错误 + 证书固定绕过

### 检查是否一刀切禁用了 ATS（最常见的 iOS 网络配置错误）

```bash
plutil -extract NSAppTransportSecurity xml1 -o - Info.plist
```

输出中的危险信号：

- 顶层的 `NSAllowsArbitraryLoads = true` —— 整个应用范围内任意位置都允许 HTTP（明文）。
- 针对承载认证令牌的域名设置了 `NSExceptionAllowsInsecureHTTPLoads = true`。
- `NSAllowsArbitraryLoadsInWebContent = true` —— WKWebView 流量被豁免，常见的盲区。

一刀切的 ATS 例外 + 一个网络位置（流氓 AP、ARP 欺骗、恶意 VPN 配置）=
完全不用碰固定就能拦截明文凭证/令牌。

### 证书固定绕过（当固定确实存在且配置正确时）

```bash
pip install --break-system-packages frida-tools objection
objection --gadget <bundle_id> explore
# inside objection:
ios sslpinning disable
```

如果你想要一个 Frida 脚本而不是 objection，不要自己手写 —— 使用一个维护中的通用绕过
（例如广泛使用的 `frida-ios-pinning`/`ios-ssl-bypass` 社区脚本）。现代 iOS TLS 走
**BoringSSL**，因此可靠的通用 hook 会在原生层针对 `SSL_CTX_set_custom_verify` /
`SSL_get_psk_identity` 下手，并强制校验回调返回 "OK" —— 这样可一次性覆盖
`URLSession`、`AFNetworking`、`Alamofire` 和 `TrustKit`，而基于委托的
Objective-C hook（如已弃用的 `NSURLConnection` 委托）会漏掉它们：

```bash
# Pull a maintained universal BoringSSL-layer bypass and run it:
frida -U -f <bundle_id> -l ios-ssl-bypass.js --no-pause
```

实践中，优先使用 **SSL Kill Switch 2**（越狱设备，以 tweak 形式安装）或
**objection 的 `ios sslpinning disable`**，而不是任何手写脚本 —— 两者都覆盖常见的
固定实现（`NSURLSession`、`AFNetworking`、`TrustKit`），无需逐应用调优。

---

## Stage 5 —— URL scheme / Universal Link 枚举

```bash
# Custom URL schemes (CFBundleURLTypes) — anything can invoke these via Safari/another app
plutil -extract CFBundleURLTypes xml1 -o - Info.plist

# Universal Links / Associated Domains (applinks:) — requires a matching apple-app-site-association
plutil -extract com.apple.developer.associated-domains xml1 -o - Info.plist 2>/dev/null
curl -s "https://<domain>/.well-known/apple-app-site-association" | python3 -m json.tool
```

对找到的每个自定义 scheme（例如 `myapp://`）：

- 从 Safari/备忘录触发它，观察应用如何处理参数：
  `myapp://reset-password?token=x&redirect=https://evil.com` —— 应用是否信任
  攻击者提供的 `redirect`/`url`/`callback` 参数并在 WebView 中加载它（开放重定向 →
  WebView-XSS 利用链），或者用它绕过认证界面？
- 如果该 scheme 也被设备上的另一个应用注册（scheme 抢注），恶意
  应用可以拦截原本发给合法应用的流量 —— 检查 `CFBundleURLName` 的唯一性。
- 当 AASA 校验失败或缺失时，Universal Link 会降级到自定义 scheme ——
  对相同的参数注入面测试这两条路径。

---

## Stage 6 —— 运行时插桩（Frida / objection）

需要越狱设备（较旧 iOS 用 checkra1n/palera1n，或一台 Corellium 虚拟设备）——
与 Android 不同，iOS 没有实用的已 root 模拟器等价物。

```bash
# Setup
pip install --break-system-packages frida-tools objection
# Install frida-server on the jailbroken device via Cydia/Sileo (frida repo), matching the
# host frida-tools version exactly — version skew is the #1 cause of "failed to attach" errors.

# Full interactive exploration
objection --gadget <bundle_id> explore
# Inside objection:
ios hooking watch class <ClassName>
ios hooking watch class_method <Class>.<method> --dump-args --dump-return
ios keychain dump
ios plist dump
ios cookies get
```

### 网络流量捕获（在固定被绕过之后）

```bash
mitmproxy --listen-port 8080
# Set the device Wi-Fi proxy to host:8080, install the mitmproxy CA via http://mitm.it on-device
# (Settings > General > VPN & Device Management > trust the cert, then enable full trust under
# Certificate Trust Settings — iOS requires this second step, unlike Android)
```

---

## 决策树 —— 根据发现采取下一步

| 发现项                                                    | 下一步动作                                                                                                   |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `NSAllowsArbitraryLoads = true`                           | 确认某个令牌/凭证确实经 HTTP 传输 —— 利用它需要网络位置，但它本身就是真实的发现项（配置层面，报告无需 MITM） |
| strings dump 中有硬编码 JWT / API key                     | 与 Android 相同 —— 针对 API 主机测试，关联到 `hunt-api-misconfig`                                            |
| 存在 GoogleService-Info.plist                             | 测试 Firestore/RTDB/Storage 的公开读取（与 apk-redteam-pipeline Stage 6 相同）                               |
| 自定义 URL scheme 接受 `redirect`/`url` 参数              | 测试开放重定向 → WebView 加载链；检查其他已安装应用是否抢注了该 scheme                                       |
| Universal Link 的 AASA 缺失/配置错误                      | 确认 scheme 回退仍然携带相同的可注入参数                                                                     |
| Entitlements 显示 `keychain-access-groups` 与其他应用共享 | 跨应用 Keychain 读取 —— 被攻陷的同系列应用可读取本应用的机密                                                 |
| 引用了较旧的 API 版本，而当前 Web 应用调用的是另一个版本  | 移交给 `hunt-shadow-api` 做版本 diff                                                                         |

---

## 反模式

- **不要假设 App Store = FairPlay 加密，因此需要越狱** —— TestFlight 和企业/Ad-Hoc
  构建通常**没有**加密，完全不需要解密步骤。在伸手去拿 `frida-ios-dump` 之前，先检查分发
  渠道。
- **不要因为 class-dump 什么都看不到就跳过 Swift 二进制** —— `strings` 和 `nm` 仍然有效；
  一个真正支持 Swift 的反汇编器（Hopper、带 Swift demangling 的 Ghidra）能恢复其余部分。
- **不要把“存在固定”当作发现项就停下** —— 固定是一种缓解措施，不是漏洞；
  发现项是你在绕过它之后能做什么（或者是让固定形同虚设的 ATS 配置错误）。
- **不要忽略 WKWebView 加载的内容** —— `NSAllowsArbitraryLoadsInWebContent` 是一个独立、
  经常被忽视的例外，与顶层 ATS 设置不同。
- **不要针对个人/生产 Apple ID 的设备运行 Frida 插桩** —— 使用一台
  专用的越狱测试设备或 Corellium 实例。

---

## 工具安装（一次性）

```bash
brew install libimobiledevice ideviceinstaller class-dump
pip install --break-system-packages frida-tools objection iphone_backup_decrypt
# Jailbroken test device (checkra1n/palera1n) or a Corellium virtual iOS device for runtime work
# frida-server installed on-device via the Frida Cydia/Sileo repo
```

---

## 相关技能与利用链

- **`apk-redteam-pipeline`** —— Android 对应版本；当目标同时发布在两个
  平台时，两者都要运行。同系列 bundle ID 和共享后端端点在跨平台时经常浮现。
- **`hunt-shadow-api`** —— 移动构建（iOS 与 Android 皆然）常常硬编码比当前 Web 应用更旧的
  API 版本。利用链：IPA 暴露 `/v1/*` 端点 → `hunt-shadow-api`
  将 `/v1/` 与当前 `/v3/` 做 diff，寻找认证/校验回归。
- **`cloud-iam-deep`** —— IPA 机密提取经常产出可用的 AWS/GCP/Azure 凭证
  或 Firebase 配置。利用链：strings grep 产出一个 AWS key → `cloud-iam-deep`
  权限分析。
- **`hunt-api-misconfig`** —— 这里提取出的硬编码 JWT/API key 可直接输入到那里的
  JWT 算法混淆和批量赋值测试中。
- **`evidence-hygiene`** —— 提取出的 Keychain 条目和机密在纳入报告前需要
  脱敏。
- **`offensive-osint`** —— App Store 开发者页面枚举属于更广泛的组织侦察
  图谱；可搭配同一品牌的证书透明度查询。
