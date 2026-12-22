---
name: hunt-aspnet
description: Hunt ASP.NET-specific surface — ViewState deserialization (signed-only vs encrypted), machineKey recovery, dual-parser MAC-bypass anti-pattern, request-validator bypass, trace.axd/elmah.axd disclosure, load-balanced ViewState cross-node failures, SafeControl enumeration via reflection, customErrors mode=Off stack-trace leaks, classic Webforms .aspx/.asmx/.svc surface. Built for ASP.NET Webforms + WCF + SharePoint farms.
sources: github, authorized-engagement
report_count: 5
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-aspnet/SKILL.md](../../../../skills/hunt-aspnet/SKILL.md)

## 皇冠明珠目标

ASP.NET 反序列化漏洞在达到 RCE 时属于漏洞赏金中赔付最高的类别之一。即使已被修补，披露层级的发现项（仅签名的 ViewState、双解析器差异、请求验证器怪癖）也能稳定获得 Low-Medium 级别的赏金。

**价值最高的目标：**

- **SharePoint 场**（任意版本 — 2013/2016/2019/SE）— 仅签名 ViewState + 宽松的 ToolPane.aspx + 匿名 FormDigest 构成了 CVE-2025-53770 ToolShell 前置条件链
- **Telerik UI for ASP.NET AJAX** — 当密钥泄露时，`Telerik.Web.UI.WebResource.axd` 是有记录的 RCE 汇聚点（CVE-2017-11317、CVE-2017-11357、CVE-2019-18935）
- **经典 ASP.NET Webforms 企业应用** — 仍运行在 .NET Framework 4.x 上的银行门户、经销商门户、HR 系统
- **WCF 服务**（`*.svc?WSDL`）— 常被遗忘的管理端点，认证有时比主应用更宽松
- **Sitecore CMS** — ViewState + Sitecore 特有的反序列化链（CVE-2021-42237）
- **DotNetNuke (DNN)** — 历史上的 ViewState RCE 链
- **Umbraco CMS** — ViewState + 自定义反序列化汇聚点

**赔付最高的资产类型：** 可从互联网访问的 ASP.NET Webforms 应用 > WCF 管理服务 > 集成 Telerik 的站点 > 带 VSF 的经典 ASP.NET MVC（非常罕见）

---

## 攻击面信号

**表明 ASP.NET 的响应头：**

```
X-AspNet-Version: 4.0.30319          (classic — disclosure on its own)
X-Powered-By: ASP.NET
X-AspNetMvc-Version: 5.2
Server: Microsoft-IIS/10.0
Set-Cookie: ASP.NET_SessionId=...
Set-Cookie: .ASPXAUTH=...            (Forms auth cookie)
Set-Cookie: .ASPXFORMSAUTH=...
Set-Cookie: ASP.NET_SessionId=...; SameSite=None  (suggests cross-origin embedding)
```

**正文信号（表单 HTML 中）：**

```
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="..." />
<input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="..." />
<input type="hidden" name="__VIEWSTATEENCRYPTED" id="__VIEWSTATEENCRYPTED" value="" />
                                        ↑ EMPTY = signed-only, not encrypted = exploitable if key leaks
<input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="..." />
<input type="hidden" name="__REQUESTDIGEST" id="__REQUESTDIGEST" value="0x...,...">
                                        ↑ SharePoint CSRF token; if anon-issued, see hunt-sharepoint
```

**要探测的 URL 模式：**

```
/trace.axd                            (per-app trace viewer; sometimes anon-accessible)
/elmah.axd                            (ELMAH error log viewer)
/elmah.axd/?id=...                    (ELMAH RCE / stack-trace leak)
/*.svc                                (WCF services)
/*.svc?wsdl                           (WCF WSDL)
/*.svc/mex                            (Metadata Exchange)
/*.asmx                               (legacy SOAP)
/*.asmx?WSDL                          (legacy SOAP description)
/*.asmx?disco                         (legacy discovery)
/Telerik.Web.UI.WebResource.axd       (Telerik AJAX components)
/ChartImg.axd                         (DataVisualization controls; historic deserialization)
/ScriptResource.axd                   (script resource handler; sometimes leaks paths)
/WebResource.axd                      (web resource handler)
/_vti_bin/*                           (SharePoint Web Service Forwarder)
/api/                                 (Web API 2.x is ASP.NET on classic framework)
/signin                               (often FedAuth / WS-Federation)
```

**技术栈信号：**

- `Server: Microsoft-IIS/10.0`（或 `/8.5`、`/7.5`）— 确认为 Windows + IIS
- `X-AspNet-Version` 响应头 — 经典 .NET Framework (4.x)；.NET Core/5+ 不会发出此头
- 带有 `ASP.NET_SessionId`、`.ASPXAUTH`、`FedAuth` 的 Cookie — Forms 或声明式认证
- 表单正文中的 `__VIEWSTATE` — Webforms（不是 MVC，不是 Razor Pages，不是 Blazor）
- `MicrosoftSharePointTeamServices` 响应头（有时被 ELB 剥离，但会在 `start.aspx` 正文中泄露）— SharePoint

---

## 逐步挖掘方法论

1. **识别框架版本。** 触发任意 500 错误（重复提交过期的 ViewState POST 是一种可靠方法），然后在错误正文中寻找 `Version Information: Microsoft .NET Framework Version:X.X.XXXXX; ASP.NET Version:X.X.XXXX.X`。该横幅会同时泄露运行时版本和 ASP.NET 特定补丁级别。.NET 4.0.30319 + ASP.NET 4.8.x 是最常见的现代组合。

2. **定位每个包含 `__VIEWSTATE` 的表单。** 爬取目标并 grep `name="__VIEWSTATE"`。如果 MAC / 加密可被绕过，每一个都是反序列化攻击的候选汇聚点。

3. **检查 `__VIEWSTATEENCRYPTED` 值。** 为空（`value=""`）意味着 ViewState 仅通过 `<machineKey>` 签名但未加密。恢复验证密钥 → 任意反序列化。非空（`value="something"`）意味着 ViewState 同时被签名和加密；伪造需要两个密钥。

4. **测试 ViewState 解析器错误差异**（双解析器反模式）。发送 7 种以上 ViewState 形态并分类响应：
   - 简单的垃圾数据（`AAAA`）→ `"Validation of viewstate MAC failed"`
   - 来自当前页面的真实前缀 → `"Validation of viewstate MAC failed"`
   - 翻转位的真实 ViewState → `"Validation of viewstate MAC failed"`
   - 超大（`A * 100000`）→ `"Validation of viewstate MAC failed"`
   - XML 形态（`<xss/>`）→ **"The state information is invalid for this page and might be corrupted"** ← 不同的解析器路径
   - LosFormatter 风格前缀（`/wEPDwUKMTcxNzgyOTQwMmRkkz9p4lzA...`）→ **"The state information is invalid for this page and might be corrupted"**

   这种差异证明存在**两个不同的反序列化入口点**，其中某个入口点会对某些 payload 形态在 MAC 校验**之前**进行分派。历史上，这使得 MAC 先于解析绕过的利用成为可能。

5. **寻找负载均衡下跨节点 ViewState MAC 失败。** 如果 POST 得到 500 并包含 `"Validation of viewstate MAC failed. If this application is hosted by a Web Farm or cluster, ensure that <machineKey> configuration specifies the same validationKey..."`，则说明该场有多个 WFE 但未同步 machineKey，或没有粘性会话亲和。在运维上这会破坏正常用户体验；从安全角度看，它确认了场拓扑。

6. **探测 `trace.axd` 和 `elmah.axd`。** 如果任一者可匿名返回 200，就是一个 Critical 发现项（trace 泄露每个请求 + 响应头 + 表单数据；ELMAH 泄露每个服务器错误，包括堆栈跟踪）。

7. **枚举 WCF 服务（`.svc`）。** 对每个服务获取 `?wsdl` 和 `?mex`（元数据交换）。MEX 端点有时会返回完整的服务契约，包括管理操作。

8. **测试请求验证器绕过。** ASP.NET 的请求验证器默认阻止查询字符串中的 `<`。可能仍然能通过的绕过类别：
   - HTML 实体编码的 payload（`&lt;script&gt;` — 但这些不会执行）
   - 编码在 JSON / XML POST 正文内部（不同 content-type ≠ 同一验证器）
   - 在路径段中（而非查询字符串）— 验证器范围取决于框架版本
   - 在 Cookie / Referer 响应头中（因版本而异）
   - 在 `<%@ ... %>` ASP 指令内部，如果通过 WebDAV PUT 到达（罕见）

9. **检查 `customErrors` 模式。** 如果 500 暴露完整堆栈跟踪、框架版本、文件路径、内部方法名 → 说明设置了 `customErrors mode="Off"`。生产环境应为 `RemoteOnly`。

10. **寻找 Telerik 组件。** `Telerik.Web.UI.WebResource.axd?type=rau` 是历史上传到 RCE 的链（CVE-2017-11317）。`dialogParametersHolder` 参数链（CVE-2019-18935）需要加密密钥，但除此之外就是 RCE。

11. **SharePoint 特有的反序列化路径** — 参见 `hunt-sharepoint` 技能中的 ToolPane.aspx + 匿名 FormDigest + 未加密 ViewState 链。

12. **通过反射枚举 SafeControl。** SharePoint 的 `Picker.aspx?PickerDialogType=<TypeName>`（以及 DNN 的等价端点）接受类名，并对“类型存在但未列入白名单”与“类型不存在”返回不同的错误消息。输入一个 `Microsoft.SharePoint.*.WebControls.*` 类型的词表即可枚举 SafeControl 列表 — 对 CVE-2019-0604 家族挖掘很有用。

---

## Payload 与检测模式

**堆栈跟踪指纹（通过过期 ViewState POST 触发）：**

```bash
curl -sk -X POST "https://target.example/page.aspx" \
  --data "__VIEWSTATE=AAAA&__VIEWSTATEGENERATOR=AAAA"
# Inspect body for:
#  - "Validation of viewstate MAC failed" → confirms signed ViewState
#  - "The state information is invalid for this page" → confirms ALTERNATE parser path
#  - "Version Information: Microsoft .NET Framework Version:X.X.XXXXX" → exact patch level
#  - "Microsoft.SharePoint.Client.ServerStub..." → SharePoint farm
```

**ViewState 解析器错误差异探测（Python）：**

```python
import requests, re, json
S = requests.Session(); S.verify = False
# Get fresh form
r = S.get("https://target.example/path/page.aspx")
real_vs = re.search(r'__VIEWSTATE" id="__VIEWSTATE" value="([^"]+)', r.text).group(1)
real_vsg = re.search(r'__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="([^"]+)', r.text).group(1)

# Test 7 payload shapes
for label, vs in [
    ("trivial",      "AAAA"),
    ("real",         real_vs),
    ("flipped-bit",  real_vs[:50] + "X" + real_vs[51:]),
    ("oversize",     "A" * 100000),
    ("base64",       "VGVzdE1hcmtlcjY3OFhZWg=="),
    ("xml-shaped",   "<xss/>"),
    ("losformatter", "/wEPDwUKMTcxNzgyOTQwMmRkkz9p4lzA" + "A"*50),
]:
    r = S.post("https://target.example/path/page.aspx",
               data={"__VIEWSTATE": vs, "__VIEWSTATEGENERATOR": real_vsg})
    title = re.search(r'<title>([^<]+)</title>', r.text)
    title = title.group(1)[:100] if title else "—"
    print(f"  [{label:14s}] {r.status_code}  {title}")
```

**`trace.axd` 匿名访问检查：**

```bash
curl -sk -o /dev/null -w "%{http_code}\n" "https://target.example/trace.axd"
# 200 = full trace dump exposed → Critical
# 403 = mod set to localhost-only → check via X-Forwarded-For: 127.0.0.1
```

**WCF 服务枚举：**

```bash
# Find all .svc files
curl -sk "https://target.example/" -o body.html
grep -oE '/[a-zA-Z0-9/_-]+\.svc' body.html | sort -u
# For each found:
curl -sk "https://target.example/Service.svc?wsdl" | xmllint --format - | head -60
```

**请求验证器绕过类别：**

```
# Default: <script>alert(1)</script> in ?q= → "Potentially dangerous Request.QueryString value detected"
# Bypasses that sometimes work:
?q=%3cscript%3e            (URL-encoded — depends on validator config)
?q=<svg/onload=alert(1)>  (depends on validator version)
?q=<%00script>             (NUL-byte; older validators)
?q=javascript:alert(1)     (no < at all — passes validator)
Cookie: foo=<script>       (cookie body not validated by default)
Referer: http://x.com/<script>  (referer not validated in classic ASP.NET)
```

**Telerik 利用闸门（CVE-2019-18935 — 需要加密密钥）：**

```bash
# Fingerprint Telerik
curl -sk "https://target.example/Telerik.Web.UI.WebResource.axd?type=rau" -X POST
# If response is RadAsyncUploadHandler-style → Telerik present; try keys
# Public exploits require leaked machineKey AND telerikEncryptionKey
```

---

## 常见根因

1. **`viewStateEncryption="Auto"` 在不含敏感 ViewState 数据的页面上默认仅签名。** 许多 SharePoint 页面就是这样配置的。当 `__VIEWSTATEENCRYPTED` 为空时，ViewState 仅签名 — 仅恢复 `validationKey` 就能伪造。

2. **Web 场中的 `<machineKey>` 使用 AutoGenerate。** 每个 WFE 首次启动时生成不同密钥；一个 WFE 签发的 ViewState 在另一个 WFE 上无法通过 MAC 校验。运维上会产生 500；安全上则暴露了拓扑（错误消息会指出集群）。

3. **`<customErrors mode="Off">` 从开发环境遗留下来。** 完整方法名、文件路径、版本横幅等堆栈跟踪暴露给匿名互联网用户。

4. **`trace.axd` / `elmah.axd` 在生产环境仍保持启用。** 常被遗忘在 `<system.web><trace enabled="true">` 块中。

5. **被遗忘的 WCF `.svc` 管理端点。** 为内部管理工具构建，主应用面向互联网暴露时却从未禁用。

6. **双解析器反模式：`ObjectStateFormatter`（旧式）与 `LosFormatter`（现代）相对于 MAC 校验以不同顺序反序列化。** 某些 payload 形态会在 MAC 校验**之前**命中旧式解析器。

7. **请求验证器只作用于 URL 编码的正文和查询字符串。** 响应头、Cookie、XML/JSON 正文和 multipart 字段默认不受验证。开发者误以为验证器是通用的；事实并非如此。

8. **`<machineKey>` 被提交到源码仓库。** 提交到 GitHub 的配置经常泄露验证/解密密钥。结合 `hunt-misc` 的源码侦察来寻找 Telerik / SharePoint / DNN 密钥。

9. **`SafeControls` web.config 条目被信任为反序列化的闸门。** SharePoint 的 `<SafeControl>` 列表决定 Picker.aspx 可以实例化哪些类。当继承检查是唯一闸门时存在绕过（CVE-2019-0604 家族）。

---

## 绕过技术

| 防御                                   | 绕过                                                                                                                                                                          |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `__VIEWSTATEENCRYPTED` 非空（已加密）  | 从任意源码泄露 / 配置泄露 / VS 伪造原语中恢复解密密钥和验证密钥；没有密钥就无法触发反序列化                                                                                   |
| 请求验证器阻止查询字符串中的 `<`       | 将 payload 移到 Cookie / Referer / JSON 正文 / multipart 文件名 — 在经典 ASP.NET 中验证器不会触达这些上下文                                                                   |
| 强制 `EnableViewStateMac="true"`       | 从 web.config 泄露中恢复 `validationKey` 或对 `<machineKey>` AutoGenerate 进行指纹识别（ysoserial.net 的 `--minify --islegacy` 模式生成的 ViewState 可绕过某些 MAC 校验缺口） |
| `trace.axd` 仅限 localhost             | 如果 trace 模式为 `localOnly` 且校验使用 Request.UserHostAddress，则设置 `X-Forwarded-For: 127.0.0.1`（有些应用改用 Forwarded-For）                                           |
| WCF `.svc` 匿名访问返回 401            | 先尝试 `?wsdl` 和 `?mex`；即使服务操作需要认证，元数据有时仍可匿名枚举                                                                                                        |
| Telerik 上传已修补                     | 检查 Telerik 版本：任何 2017Q1 之前（build 2017.1.118 或更早）都是最初的 RAU RCE。检查 2017Q3 - 2019Q3 以寻找 CVE-2019-18935                                                  |
| 强制 `SafeControl` 白名单              | 在已修补的 SP 上，继承闸门（`instanceof PickerDialog`）就是闸门 — 绕过需要找到一个带有反序列化汇聚点的 SafeControl 子类；通过 Picker.aspx 枚举                                |
| `customErrors mode="On"`（无堆栈跟踪） | 强制走不同的错误路径：无效的 Content-Length、格式错误的 ViewState，触发位于 customErrors 处理器之下的解析器级异常                                                             |

---

## Gate 0 验证

在撰写报告之前，确认：

1. **攻击者现在能用所披露的信息做什么？**
   - `trace.axd` 返回 200 并带有完整请求转储 → **Critical**（PII / 会话 Cookie / Authorization 响应头暴露）
   - `elmah.axd` 返回 200 并带有错误日志 → **High**（堆栈跟踪 + 内部路径 + 有时包含凭据）
   - `__VIEWSTATEENCRYPTED` 为空 + 通过单独发现项可恢复 machineKey → **通往 RCE 的 Critical 链**
   - `__VIEWSTATEENCRYPTED` 为空但无法恢复密钥 → **Low-Medium**（存在原语，本身不可利用）
   - 500 中的堆栈跟踪 → **Low**，除非包含凭据 / 连接字符串

2. **你是复现了完整攻击链并达到攻击者可获得的实际影响，还是只验证了原语？**
   - 对照 `triage-validation` 的 Pre-Severity Gate。“已确认原语”在攻击链最终造成实际影响之前不算 Critical。

3. **研判人员能否在 10 分钟内根据你的报告复现？**
   - 每一步都是可复制粘贴的 curl / Python。
   - 对于 RCE 链：链接公开利用工具（ysoserial.net、viewgen、telerik-revda）和具体的 gadget 链。

---

## 真实影响示例

### 场景 A —— 已停止支持（EoL）的 SharePoint 2013 上仅签名 ViewState + 宽松 ToolPane

`https://target-portal.example/_layouts/15/ToolPane.aspx?DisplayMode=Edit` 可匿名返回 200。表单包含 `__VIEWSTATE`（仅签名 — `__VIEWSTATEENCRYPTED=""`），且 `__REQUESTDIGEST` 通过 `_api/contextinfo` 匿名签发。再结合 SP2013 已停止支持（将永远不再发布补丁），这是在永久未修补代码路径上的典型 CVE-2025-53770 “ToolShell” 前置条件链。报告严重性：**Critical**。双解析器测试（方法论第 4 节）确认 XML 形态的 payload 在 MAC 校验**之前**到达旧式 `ObjectStateFormatter` — 这进一步证明即使没有完整的 machineKey 恢复，该链仍可到达（尽管完整 RCE 需要两个密钥）。

### 场景 B —— 遗留银行门户上暴露 Telerik RadAsyncUploadHandler

`/Telerik.Web.UI.WebResource.axd?type=rau` 返回 Telerik 上传处理器。Telerik 版本（可在 JS bundle 元数据中看到）为 2016.3.1027。CVE-2017-11317 适用 — 该版本的公开 Telerik DLL 中内置了密钥。上传 → 将 `aspx` 写入 `/app_data/` → 请求 → RCE。报告严重性：**Critical**。

### 场景 C —— 企业 HR 门户同时暴露 trace.axd + elmah.axd

`trace.axd` 返回 200，给出最近 50 个请求，包括 API 请求上的 `Authorization: Bearer eyJ...` 响应头。`elmah.axd` 返回 200，给出完整错误日志，其中一个异常包含数据库连接字符串。报告严重性：**Critical**（凭据以明文暴露给匿名互联网）。

---

## 相关技能与链

- **`hunt-rce`** — ViewState 反序列化是 ASP.NET RCE 的头号路径；仅签名 ViewState + 泄露的 machineKey = 每次都 RCE。链原语：检测到 ASP.NET ViewState 双解析器 MAC 绕过反模式（已签名但未加密，`<%@ Page enableViewStateMac="true" viewStateEncryptionMode="Never" %>`）+ 恢复 machineKey（来自 web.config 泄露、`elmah.axd`、源码泄露或 GitHub）→ `hunt-rce` ysoserial.net `TypeConfuseDelegate` gadget → 以 `w3wp.exe` 工作进程身份执行任意命令。
- **`hunt-sharepoint`** — SharePoint 场继承了所有 ASP.NET 反模式，外加其自有攻击面。链原语：ASP.NET 指纹揭示 SharePoint（X-SharePoint 响应头 + `/_layouts/` 可访问）→ 在通用 ViewState 攻击之前转向 `hunt-sharepoint` 寻找 SP 特有的 RCE 路径（ToolShell、SafeControl 反射）。
- **`hunt-ntlm-info`** — 匿名通告 NTLM/Negotiate 的 IIS 站点会泄露 AD 拓扑。链原语：位于 IIS 后的 ASP.NET 应用返回 `WWW-Authenticate: NTLM` → `hunt-ntlm-info` Type-2 challenge 捕获 → 内部林名称 → 通过 `m365-entra-attack` 发现横向关联 Entra 租户。
- **`hunt-file-upload`** — Telerik RadAsyncUpload、Kentico、Umbraco 和 DotNetNuke 都有历史上的上传处理器 RCE。链原语：识别出 ASP.NET CMS 指纹 → 用 `hunt-file-upload` 绕过矩阵攻击 CMS 上传处理器 → 将 `.aspx` 写入 Web 可访问路径 → 请求 → 以应用池身份执行 RCE。
- **`triage-validation`** — 只有当 `trace.axd`/`elmah.axd` 泄露确实泄露了实时凭据/令牌时，该泄露才是 Critical；纯堆栈跟踪通常是 Low。链原语：在提交前将每个发现的发现项通过 `triage-validation` 7-Question Gate 检查 — 在撰写报告前区分“详细错误”（信息性）和“错误日志中的实时 bearer 令牌”（Critical）（`redteam-report-template`）。
