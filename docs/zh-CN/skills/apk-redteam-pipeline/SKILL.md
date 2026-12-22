---
name: apk-redteam-pipeline
description: End-to-end Android APK red-team pipeline — automated APK acquisition (Play Store + apkpure + apkmirror fallback), jadx decompilation, secret/URL/JWT/Firebase grep, pinned-cert extraction, exported-component enumeration, Frida runtime instrumentation templates, intent-injection probes. Built from an authorized external red-team engagement where 7 APKs were pulled manually, 4 download attempts truncated, and a hardcoded JWT + 30 internal API endpoints were recovered from one of the apps. Use when target has a mobile app catalogue (Play Store developer page), when you find an APK URL hosted on a web server, or when post-recon mentions "mobile app" in scope.
sources: authorized-engagement
report_count: 1
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/apk-redteam-pipeline/SKILL.md](../../../../skills/apk-redteam-pipeline/SKILL.md)

## 何时使用本技能

触发条件：

- 侦察发现目标开发者名称下存在 1 个及以上移动应用（Play Store 开发者页面）
- 某个 Web 应用直接托管 `*.apk` 文件（例如在一次评估项目中于某个子域上发现了 `Recruitz.apk`）
- 通过窃密（stealer）日志泄露的 APK 包 ID（例如窃密转储格式中的 `com.<brand>.app`、`com.<brand>.<sub-brand>` 模式）
- 面向客户的应用、经销商/合作伙伴门户，或员工移动端配套应用在范围内
- 漏洞赏金项目将 Android 列入范围

不要用于：

- 仅限 iOS 的目标（流程不同：IPA 逆向、MobSF、frida-ios-dump）
- 已由 JS 包分析覆盖的 React Native / Flutter Web 应用
- 仅针对服务端的评估

---

## Stage 0 —— 清点组织拥有的所有应用

### Play Store 开发者页面抓取

```bash
# Find developer page from the target's brand name
curl -sk -A "Mozilla/5.0" "https://play.google.com/store/apps/developer?id=<Brand+Name>" -o /tmp/dev.html

# Extract package IDs
grep -oE 'id=[a-zA-Z0-9._]+' /tmp/dev.html | sort -u
```

示例输出（已匿名化 —— 多品牌集团通常约 7 个包）：
```
com.events.<brand>build
com.<corp>.<sub-brand-1>
com.<corp>.<sub-brand-2>
com.<corp>.<flagship>
com.<corp>.<product-line-1>
com.<corp>.<product-line-2>
com.<corp>.<sub-brand-3>
```

### 与窃密日志交叉比对

窃密日志格式包含类似 `*@com.<corp>.<app>` 这样的包名 —— 如果你有泄露转储，就从 `creds_userpass.txt` 中提取这些包名。

### 品牌排列组合猜测（多品牌集团模式）

```
com.<brand>.app
com.<brand>.mobile  
com.<brand>.android
com.<brand>connect.app
in.<brand>.dealer
in.co.<brand>.app
```

---

## Stage 1 —— APK 获取

### 主要途径：APKPure 直连（无需认证）

```bash
# Follow 302 redirects to actual download
curl -sk -L --max-time 60 \
  "https://d.apkpure.net/b/APK/<package_id>?version=latest" \
  -o "<package_id>.apk"

# Or via the legacy d-XX.winudf.com mirror chain (we saw this work)
```

### 次要途径：APKMirror 搜索

```bash
curl -sk -A "Mozilla/5.0" "https://www.apkmirror.com/?post_type=app_release&searchtype=apk&s=<brand>" \
  | grep -oE 'href="[^"]+\.apk[^"]*"' | sort -u
```

### 第三途径：APKPure Web 搜索

```bash
curl -sk "https://apkpure.com/search?q=<brand>" | grep -oE 'data-dt-app="[^"]+"'
```

### XAPK 与 APK

- `.xapk` = 一个 zip，内含多个拆分 APK（base + config.armeabi-v7a + config.en 等）
- 先解压外层，再解压内层的 `base.apk` 或 `<package>.apk`
- 部分 apkpure 下载会返回缺少 EOCD 签名的截断 XAPK —— 这是 CDN 限流的症状；轮换 IP 后重试，或使用比 `unzip` 更宽容的 `7z x`

```bash
# Standard unzip (works for clean APK)
unzip -o <package>.apk -d extracted_<package>/

# For truncated/repaired XAPK
7z x -y <package>.apk -o"extracted_<package>"

# For nested XAPK
for inner in extracted_<package>/*.apk; do
  mkdir -p "extracted_<package>/$(basename "$inner" .apk)"
  unzip -o "$inner" -d "extracted_<package>/$(basename "$inner" .apk)"
done
```

---

## Stage 2 —— DEX 反编译（jadx）

```bash
# Install
brew install jadx          # macOS
# or
wget https://github.com/skylot/jadx/releases/latest/download/jadx-1.5.x.zip

# Decompile
jadx -d decompiled_<package>/ <package>.apk

# For XAPK that contains multiple APKs
for inner in extracted_<package>/*.apk; do
  jadx -d decompiled_<package>_$(basename "$inner" .apk)/ "$inner"
done
```

如果只需快速完成一次“仅 strings”提取而无需完整反编译：
```bash
find extracted_<package> -name "classes*.dex" -exec strings -8 {} \; > strings_<package>.txt
```

---

## Stage 3 —— 机密信息 grep（60 种模式目录）

```bash
# URL grep — owned-domain references
grep -oE 'https?://[a-zA-Z0-9.-]+\.(target1|target2|target3)\.(com|io|net|in)[a-zA-Z0-9./_?=&%-]*' strings_<package>.txt | sort -u

# Internal IP / port URLs
grep -oE 'https?://(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.)[0-9.]+(:[0-9]+)?[a-zA-Z0-9./_?=&-]*' strings_<package>.txt

# Cloud credentials
grep -oE 'AKIA[A-Z0-9]{16}'                            # AWS Access Key
grep -oE 'aws_secret_access_key[\s:=]+[A-Za-z0-9/+=]{40}' # AWS Secret
grep -oE 'AIza[A-Za-z0-9_-]{35}'                       # Google API key
grep -oE 'ya29\.[A-Za-z0-9_-]+'                        # Google OAuth refresh token
grep -oE 'gh[ps]_[A-Za-z0-9]{36}'                      # GitHub PAT
grep -oE 'glpat-[A-Za-z0-9_-]{20}'                     # GitLab PAT
grep -oE 'xox[pbar]-[A-Za-z0-9-]+'                     # Slack token
grep -oE 'sk-[A-Za-z0-9]{48}'                          # OpenAI API key
grep -oE 'sk-ant-[A-Za-z0-9_-]{90,}'                   # Anthropic API key
grep -oE 'AC[a-f0-9]{32}'                              # Twilio Account SID
grep -oE 'sk_live_[A-Za-z0-9]{24}'                     # Stripe live key
grep -oE 'pk_live_[A-Za-z0-9]{24}'                     # Stripe publishable
grep -oE 'mailgun-[A-Za-z0-9-]{40}'                    # Mailgun
grep -oE 'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'    # SendGrid

# JWT (any algorithm)
grep -oE 'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*' strings_<package>.txt

# Firebase
grep -oE '"(api_key|project_id|database_url|storage_bucket|client_id|mobilesdk_app_id|google_app_id|gcm_defaultSenderId)"\s*:\s*"[^"]+"' \
  extracted_<package>/res/values/strings.xml \
  extracted_<package>/google-services.json \
  decompiled_<package>/resources/AndroidManifest.xml 2>/dev/null

# OAuth client secrets
grep -oE 'client_secret["\s:=]+[A-Za-z0-9_-]{24,}' strings_<package>.txt

# Hardcoded passwords (heuristic — many false positives, manual review)
grep -oE '"password"\s*:\s*"[^"]+"|password\s*=\s*"[^"]+"' decompiled_<package>/sources/**/*.java 2>/dev/null
```

### 真实案例发现（已匿名化 —— 来自一次已授权评估）

```
# Customer-facing APK shipped a hardcoded URL of this shape:
https://api.<client>.example/<path-token>/<resource-token>?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.<payload>.<sig>

# Decoded JWT payload: {"sid":<int>,"iat":<unix-ts>,"exp":<unix-ts>}
# Expired ~8 years earlier — but path tokens + 30 /v1/* endpoints still useful intel
```

---

## Stage 4 —— 固定证书（pinned certificate）提取

```bash
# Find .cer / .der / .pem files in assets/
find extracted_<package>/assets -iname "*.cer" -o -iname "*.der" -o -iname "*.pem" -o -iname "*.crt" 2>/dev/null

# Or in network_security_config.xml
find extracted_<package> -name "network_security_config.xml" -exec cat {} \;

# For each cert, extract subject + SAN (might reveal new internal API hosts)
for cert in $(find extracted_<package>/assets -iname "*.cer"); do
  echo "=== $cert ==="
  openssl x509 -in "$cert" -noout -subject -issuer -dates 2>/dev/null
  openssl x509 -in "$cert" -noout -text 2>/dev/null | grep -E 'Subject:|DNS:|Issuer:|Validity'
done
```

### 真实案例

一次已授权评估中，某个面向客户的 APK 包含 `assets/api_<service>_<domain>_com.cer` —— 这揭示了一个在被动侦察中从未浮出水面的 `api.<service>.<domain>.example` 资产的存在。

---

## Stage 5 —— 导出组件枚举

AndroidManifest.xml 列出各组件。导出的组件（尤其是声明了 `android:exported="true"` 或通过 intent-filter 隐式导出的组件）可被其他应用触发 —— 构成潜在的 intent 注入攻击面。

```bash
# Decode binary AndroidManifest if needed
apktool d <package>.apk -o decoded_<package>/    # apktool decodes binary manifest

# Or read directly from jadx output
cat decompiled_<package>/resources/AndroidManifest.xml | grep -E '<(activity|service|receiver|provider)' | head -50

# Filter exported
grep -E 'android:exported="true"' decompiled_<package>/resources/AndroidManifest.xml
```

对每个导出组件，检查：

- 它是否接收会流入 WebView 的 extras（intent → WebView → XSS / file://）
- 它是否接收 URI extras（可能通过深度链接造成 SSRF）
- 它是否将 extras 传递给其他 Activity（intent 重定向）

---

## Stage 6 —— Firebase / 云服务配置检查

```bash
# google-services.json — full Firebase config
find extracted_<package> -name "google-services.json" -exec cat {} \; | python3 -m json.tool

# Look for:
#   project_id   → can guess Firestore / RTDB URL: https://<project_id>.firebaseio.com/.json
#   storage_bucket → can guess GCS bucket: gs://<bucket>
#   web_api_key  → can use to enumerate Firebase tenant config

# Test if Firestore is publicly readable
curl -s "https://firestore.googleapis.com/v1/projects/<project_id>/databases/(default)/documents/users"

# Test if Realtime DB is publicly readable
curl -s "https://<project_id>.firebaseio.com/.json"

# Test if Storage Bucket is publicly listable
curl -s "https://firebasestorage.googleapis.com/v0/b/<bucket>/o"
```

---

## Stage 7 —— 运行时插桩（Frida）

当静态分析不够用时 —— 你想在运行时转储令牌、绕过证书固定或跟踪 API 调用。

### 环境准备

```bash
pip install --break-system-packages frida-tools objection
adb devices  # ensure device/emulator connected
# Push frida-server to device (root required, or use rooted emulator like Genymotion / x86_64 AVD)
```

### 证书固定绕过（通用）

```javascript
// frida-script-pinning-bypass.js
Java.perform(function() {
    // OkHttp
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function() {
            console.log('[+] OkHttp pinning bypassed for: ' + arguments[0]);
            return;
        };
    } catch (e) {}
    // HttpsURLConnection
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function(chain) {
            console.log('[+] TrustManagerImpl verifyChain bypassed');
            return chain;
        };
    } catch (e) {}
});
```
```bash
frida -U -l frida-script-pinning-bypass.js -f <package_id> --no-pause
```

### 拦截 HTTP 请求

```javascript
Java.perform(function() {
    var OkHttpClient = Java.use('okhttp3.OkHttpClient');
    var Request = Java.use('okhttp3.Request');
    var Call = Java.use('okhttp3.Call');
    
    OkHttpClient.newCall.implementation = function(req) {
        var url = req.url().toString();
        var headers = req.headers().toString();
        console.log('[REQ] ' + url);
        console.log('[HDRS] ' + headers);
        return this.newCall(req);
    };
});
```

### 通过 objection 快速提取令牌

```bash
objection --gadget com.target.app explore
# Inside:
android hooking watch class_method <class>.<method> --dump-args --dump-return
```

---

## Stage 8 —— 网络流量捕获（通过 mitmproxy）

在绕过证书固定后，用于更深入的 API 发现。

```bash
# Run mitmproxy on host
mitmproxy --listen-port 8080

# Configure Android device proxy to host:8080
# Install mitmproxy CA cert on device:
#   - Pull from http://mitm.it on the device, or
#   - Push to /system/etc/security/cacerts/ on rooted device

# Use the Frida pinning bypass script while traffic flows through mitmproxy
# All API calls visible in mitmproxy UI
```

---

## 决策树 —— 发现各类结果后的下一步

| 发现项                             | 下一步动作                                                                             |
| ---------------------------------- | -------------------------------------------------------------------------------------- |
| 有效 JWT（未过期）                 | 对 API 主机进行测试 —— 它是否授予访问权？尝试操纵 sid                                  |
| 过期 JWT                           | 检查路径令牌 / API 端点结构 —— 这是进入 VPN 后阶段的有用情报                           |
| AWS 访问密钥                       | 用 `awscli` 测试：`aws sts get-caller-identity` —— 许多泄露的密钥仍有权限              |
| Firebase project_id + web_api_key  | 测试 Firestore/RTDB/Storage 是否可公开读取                                             |
| Google API 密钥（AIza*）           | 对 `https://www.googleapis.com/customsearch/v1` 等端点测试 —— 查明该密钥启用了哪些 API |
| 硬编码的 HTTP URL（http://）       | 如果缺少证书固定，可能通过降级实施 MITM                                                |
| 内部主机的固定证书                 | 新资产发现 —— 该主机确实存在                                                           |
| 带 WebView 的导出 Activity         | 测试 intent 注入 → URL 加载滥用                                                        |
| 堆栈跟踪痕迹（Stack Overflow URL） | 识别开发者提过的问题 → 推断架构                                                        |
| 硬编码凭据                         | 立即喷洒（遵守相关技能中的任何上限）                                                   |

---

## 反模式

- **不要只 grep "password"** —— 大多数机密具有特定的高信噪比模式（AKIA、AIza、eyJ 等）。通用词 grep 会产生太多噪音。
- **不要跳过 XAPK 内的拆分 APK** —— config.armeabi 拆分与 config.<lang> 拆分有时包含不同的代码路径。
- **不要把过期 JWT 当作“死情报”** —— 路径结构、端点列表和签名算法仍然有用。上文那个过期 8 年的 JWT 示例就说明了这一点。
- **不要只逆向最新版本** —— 旧版 APK（可通过 APKMirror 版本历史获取）有时包含在新版中已移除但服务端仍然有效的机密。
- **不要因为应用看起来“简单”就忽略 Firebase** —— Firebase 规则配置错误（Firestore 公开读取）极为常见。
- **不要在生产设备上运行 Frida** —— 只在已 root 的模拟器或测试设备上运行。

---

## 工具安装（一次性）

```bash
brew install jadx p7zip
pip install --break-system-packages frida-tools objection
# Genymotion or AVD for rooted Android emulator
```

为方便下载 APK，可以添加一个 `download-apk` shell 函数：
```bash
download-apk() {
  local pkg="$1"
  curl -sk -L --max-time 60 "https://d.apkpure.net/b/APK/$pkg?version=latest" -o "$pkg.apk"
  echo "Downloaded $(wc -c < "$pkg.apk") bytes"
  file "$pkg.apk"
}
```

---

## 与相邻技能的衔接

- `offensive-osint` —— Play Store / APKMirror 枚举属于更广泛 OSINT 的一部分
- `hunt-cloud-misconfig` —— 发现之后，Firebase 公开读取正是该技能专长所在
- `hunt-api-misconfig` —— 拿到算法和示例令牌后即可进行 JWT 操纵
- `evidence-hygiene` —— 提取出的机密在写入报告前需要脱敏
- `redteam-mindset` —— 在评估项目第 1 天就做 APK 逆向，而不是事后才补

---

## 真实发现模板（已匿名化 —— 已授权评估）

**发现：面向客户的 APK 中存在硬编码 JWT 与 30+ 个内部 API 端点**

- 主题：旧版移动端构建中的硬编码产物暴露内部 API 面
- 观察结果：对 `com.<client>.<app>` 的反编译暴露出内嵌 JWT（约 8 年前过期）以及 30+ 条针对 `api2.<client>.example`（对外仅限内部）的 `/v1/*` 端点路径
- 描述：APK 随包携带了开发者构建产物。路径令牌属于“security-by-obscurity”；API 端点清单则已达到侦察级情报。
- 影响：通过凭据失陷进入 VPN 之后，攻击者无需逆向二进制即可获得完整 API 面图谱。若能（通过 SSRF/LFI）恢复 HS256 密钥，便可伪造任意令牌。
- 修复建议：轮换 HS256 密钥、迁移到 RS256、从构建中移除硬编码 URL、审计组织内所有 APK。
- 证据：提取的字符串、解码后的 JWT、端点清单

---

## 相关技能与利用链

- **`cloud-iam-deep`** —— APK 机密提取经常产出有效的 AWS/GCP/Azure 凭据。利用原语：jadx 字符串 grep 得到 AWS Access Key ID + Secret → `cloud-iam-deep` `aws sts get-caller-identity` → 角色/策略枚举 → IAM 提权路径（24 种已记录的 AWS 提权模式之一）→ 云控制面接管。同样的流程适用于从 APK 资源中提取的 GCP 服务账号 JSON 与 Azure 共享访问签名令牌。
- **`hunt-api-misconfig`** —— APK 端点清单几乎白送了整个 API 面；批量赋值（mass-assignment）、JWT 和 CORS 漏洞都很典型。利用原语：APK 泄露 `/v1/users/me` 与 `/v1/admin/users` → 用 `hunt-api-misconfig` 的批量赋值探测（`{is_admin:true}`）打 `/v1/users/me` → 管理员角色提升 → 访问 `/v1/admin/users`。
- **`hunt-rce`** —— 从 APK 中提取的硬编码 JWT 签名密钥（HS256）可用于伪造任意令牌。利用原语：APK 字符串给出 HS256 密钥 → 伪造管理员令牌 → 访问管理 API → 若该 API 存在 eval/模板/sink → 借 `hunt-rce` 打到服务器。此外：若应用已在本地安装，带有 intent 注入 sink 的导出组件可能触达 `Runtime.exec`。
- **`offensive-osint`** —— APK 只是组织侦察图谱中的一个节点；应结合泄露语料库与证书透明度日志。利用原语：APK 泄露内部 API 主机名 `api2.example.com` → `offensive-osint` 的证书透明度查询 → 发现兄弟子域 → 扩大攻击面。
- **`redteam-report-template`** —— APK 发现项需要清晰的“这个二进制到底泄露了什么”的叙事框架，因为客户方工程师常把移动端静态分析发现当作“混淆问题”而不予理会。利用原语：已验证的发现项（提取出令牌/URL/机密）→ `triage-validation` 的 7-Question Gate（特别是：“该凭据如今仍能通过认证吗？”）→ `redteam-report-template` 打包，并明确标注二进制版本 + 提取复现步骤。
