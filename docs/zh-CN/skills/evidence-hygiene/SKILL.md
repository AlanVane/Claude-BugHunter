---
name: evidence-hygiene
description: "Evidence-capture and PoC-redaction discipline for bug-bounty submissions: cookie redaction protocol (which fields to mask, Preview annotation / Burp panel hiding / DevTools workflow), PII black-bar discipline (what to mask in other-user data — names, emails, phones, faces — vs what is safe to leave — usernames, trace IDs, request bodies), HAR file sanitization (jq filters for Cookie/Set-Cookie/Authorization headers), Burp Repeater/Intruder screenshot hygiene (hide request body, show only Results table for rate-limit attacks), Chrome DevTools Console PoC patterns (credentials include so cookies are not echoed, labeled console.log), screenshot capture order, filename conventions, post-submission rotation hygiene. Use BEFORE any PoC screenshot, BEFORE attaching a HAR, or whenever preparing evidence with session cookies or other-user PII. Pairs with bugcrowd-reporting and report-writing."
sources: community, operator_experience
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/evidence-hygiene/SKILL.md](../../../../skills/evidence-hygiene/SKILL.md)

# 证据规范（EVIDENCE HYGIENE）：PoC 捕获与脱敏纪律

> 在截取任何截图、导出任何 HAR 或将任何证据附加到漏洞赏金提交之前，请使用本技能。它会捕获最常见的证据规范错误，这些错误会导致 cookie 泄露、未经同意共享 PII，或使截图不适合用于研判。

核心原则：**漏洞赏金证据的目的是说服研判人员（triager）。除此之外的内容，包括仍然有效的 cookie、真实用户 PII、无用的内部 trace ID，都不应出现在证据中。**

---

## 1. 两类敏感数据

每份 PoC 产物（截图、HAR、原始 HTTP 请求、终端记录）都可能包含需要区别对待的数据。

| 类别                         | 示例                                                                                                     | 处理方式                                                                                         |
| ---------------------------- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| **你自己的账户密钥**         | 会话 cookie、OAuth token、refresh token、API key                                                         | 始终脱敏。即使在私有漏洞赏金平台的附件中也是如此。你的账户、你的会话，要保护好它。               |
| **其他用户的 PII**           | 真实姓名、邮箱、电话号码、地址、头像、账户 ID                                                            | 除非明确要展示跨账户影响，否则脱敏。即便在这种情况下，也要遮挡人脸并尽量减少展示的数据。         |
| **对研判人员有用的元数据**   | Trace ID（`x-datadog-trace-id`）、请求 ID、服务器时间戳、你的测试账户 UID/邮箱、GraphQL 操作名、响应结构 | **保持可见**，这些能帮助研判人员关联日志并复现问题。                                             |
| **测试账户密码（有限使用）** | 测试账户上的一次性密码（例如 `Testing@5678`）                                                            | 如果提交后立即轮换密码，使展示的值随即失效，则可以出现在截图中。不要在证据中保留实际使用的密码。 |

---

## 2. Cookie 脱敏协议

### 2.1 必须遮盖的内容

会话 cookie 值在任何 PoC 中都是价值最高的密钥。遮盖：

- 会话 cookie（`authn`、`session`、`sid`、`__Secure-id` 等，名称因目标而异）
- 绑定到你会话的 `csrf-token`
- `Authorization` 头（Bearer token、JWT）
- 任何携带会话的 cookie 对应的 `Cookie` 请求头值
- 任何携带会话的 cookie 对应的 `Set-Cookie` 响应头值

### 2.2 可安全保持可见的内容

- Cloudflare cookie（`__cf_bm`、`_cfuvid`）：它们属于机器人管理，不携带会话
- 分析 cookie（`ajs_anonymous_id`、`_ga`）
- Trace 关联 ID（`x-datadog-trace-id`、`x-request-id`）
- 服务器 / 框架头（`Server: cloudflare`、`X-Frame-Options`）
- 你的测试账户邮箱/UID（参见 `bugcrowd-reporting` 中的 Bugcrowd ninja 别名小节）

### 2.3 脱敏方法（按实用性排序）

**方法 A：从一开始就不捕获 cookie**（条件允许时首选）

- 对于 DevTools Console PoC：使用 `credentials: 'include'`，让浏览器自动发送 cookie。Console 输出不会回显 cookie。截取 Console 输出，绝不要截取 Network 标签页的 Headers 面板。
- 对于 Burp Repeater PoC：将底部请求/响应面板的分隔条向下拖动，在截图前隐藏请求正文。对于 Intruder 运行，只截取 Results 表格。

**方法 B：在图像编辑器中添加黑条**（当捕获内容不可避免地包含 cookie 时）

- macOS：在 Preview 中打开截图 → Tools → Annotate → Rectangle → 将填充颜色设为黑色 → 在 cookie 值上拖动矩形 → 保存
- Windows：使用 Snip & Sketch 的标注工具或任意图像编辑器（Paint.NET 等）
- Burp 本身：在 Burp 的 Proxy → Match and Replace 中，可以预先将 cookie 值替换为占位字符串，然后再截图

**方法 C：在原始文本中查找/替换**（用于 HAR 文件、终端记录）

- 参见 §4 中的 jq 命令

### 2.4 截图前检查清单

在点击 Capture 之前：

```
[ ] Network tab Headers panel is collapsed or out of frame
[ ] Burp's Request panel is hidden behind the divider drag
[ ] No "Copy as cURL" output is visible on screen
[ ] DevTools Application → Storage → Cookies tab is closed
[ ] Browser URL bar doesn't show a session token in query string (rare but possible)
```

捕获之后：

```
[ ] Open the screenshot at full resolution before saving
[ ] Search for the session cookie name substring in any visible text — if present, redact
[ ] Search for the literal first 6 chars of your cookie value — if present, redact
[ ] Compare to the previous PoC screenshot in the same engagement — same redaction discipline
```

---

## 3. PII 黑条协议

当 PoC 必然暴露其他用户的数据时（例如演示 IDOR 时，在攻击者会话的响应中展示受害者的邮箱），即使在私有附件中也要对实际 PII 进行脱敏。

### 3.1 需要遮盖的内容（其他用户数据）

- 名、姓（完整或部分）
- 邮箱地址（遮盖本地部分；如果域名不具备标识性，可以保留）
- 电话号码（遮盖后 7 位，可选择保留国家代码）
- 实际地址（遮盖城市以下的所有内容）
- 出生日期（遮盖年份，可选择遮盖月份）
- 政府证件号码（SSN、护照，全部遮盖）
- 头像 / 人脸图像（将整个面部用黑条遮挡）
- 可能被关联到公开资料的用户账户 ID

### 3.2 可以保持可见的内容（证明漏洞，而非暴露用户）

- 该字段被返回这一事实（JSON 键名）
- 字段的结构 / 类型（`"first_name": "<REDACTED>"`）
- 你自己（攻击者会话）的 UID / 邮箱，这能证明跨账户
- 端点 URL 和请求方法
- trace ID

### 3.3 完整示例：IDOR PoC 正文

**差（泄露受害者的完整 PII）：**

```json
{"data":{"contact":{"first_name":"Nadene","last_name":"Afton","email":"nadene.afton@example.com","phone":"+1-555-867-5309"}}}
```

**好（证明漏洞，遮盖 PII）：**

```json
{"data":{"contact":{"first_name":"<REDACTED — real first name>","last_name":"<REDACTED — real last name>","email":"<REDACTED>@example.com","phone":"<REDACTED>"}}}
```

在截图形式中，用矩形标注在每个值上添加黑条；如果有空间，可标注 "REAL PII REDACTED"。

### 3.4 在报告正文中

明确说明脱敏情况：

```markdown
## Proof of Concept

The screenshot below demonstrates the IDOR. The attacker session (uid 12345678) successfully retrieves the victim's profile data (uid 99887766). **Real PII fields in the response are masked with black rectangles to limit unauthorized exposure of victim data, per responsible-disclosure hygiene.** The unredacted response is available privately on request.
```

这向研判人员表明你遵守了规范，并在他们需要核实时提供了获取未脱敏版本的明确途径。

---

## 4. HAR 文件清理

HAR（HTTP Archive）文件是网络流量的 JSON 转储，包含完整的请求/响应正文和头。它们含有 cookie、认证 token 以及传输过程中出现的任何 PII。

### 4.1 生成 HAR

Chrome DevTools → Network 标签页 → 在请求列表任意位置右键 → "Save all as HAR with content"

### 4.2 附加前清理

使用 `jq` 去除敏感头。将其保存为可复用的 shell 函数或单行命令：

```bash
sanitize_har() {
  local input="$1"
  local output="${1%.har}.sanitized.har"

  jq '
    .log.entries |= map(
      (.request.headers |= map(
        if .name | ascii_downcase | IN("cookie", "authorization", "x-csrf-token") then .value = "<REDACTED>" else . end
      )) |
      (.response.headers |= map(
        if .name | ascii_downcase | IN("set-cookie") then .value = "<REDACTED>" else . end
      )) |
      (.request.cookies |= map(.value = "<REDACTED>")) |
      (.response.cookies |= map(.value = "<REDACTED>"))
    )
  ' "$input" > "$output"

  echo "Sanitized: $output"
}
```

用法：

```bash
sanitize_har /path/to/exported.har
# Output: /path/to/exported.sanitized.har
```

### 4.3 附加前验证

```bash
# Check that no Cookie or Authorization values are leaking
grep -i 'authn\|"cookie"\|authorization' /path/to/exported.sanitized.har | head -20
```

如果在输出中看到了你真实的 cookie 值，说明清理遗漏了某些内容，请针对该特定字段名修正 jq 过滤器。

### 4.4 移除其他用户的 PII（如适用）

如果 HAR 捕获了跨账户数据（例如在 IDOR 演示期间），还要额外移除包含受害者 PII 的响应正文字段。在 jq 过滤器中加入：

```jq
(.response.content.text |= (
  if . then 
    (fromjson? // .) | tostring | gsub("real.first.name.example"; "<REDACTED>")
  else . end
))
```

根据你具体捕获的数据定制 gsub 模式。

---

### 4.5 PCAP / PCAPNG 清理

数据包捕获是你能附加的最容易泄露信息的产物。HAR 只包含你选择导出的 HTTP 流量，而 PCAP 包含捕获窗口期间你的网卡看到的一切。

PCAP 中会泄露的内容：

- 任何明文 HTTP 请求中的会话 cookie 和 Authorization 头
- DNS 查询中的内部主机名和无关主机名
- 明文协议载荷中的其他用户 PII
- 同一窗口内捕获到的你自身无关的后台流量
- TLS 元数据：SNI 主机名和证书详情，即使载荷已加密

附加前清理：

1. 只筛选相关的会话：在 Wireshark 中应用针对目标主机和 PoC 流的显示过滤器，然后使用 File → Export Specified Packets。绝不附加原始捕获文件。
2. 显示过滤器不会从保存的文件中删除任何内容。移除的数据包必须从文件本身中消失，而不仅仅是从视图中隐藏。
3. 如果保留的流中包含你的会话 cookie 或 token，且证明漏洞并不需要它，请对其进行脱敏，并私下提供未脱敏的捕获文件，遵循与上述 HAR 工作流相同的纪律。
4. 将捕获范围裁剪到 PoC 时间窗口。过长的捕获会引入无关流量。

附加前验证：

- 列出捕获文件通信过的主机，任何无关主机都必须被移除。
- 在保留的数据包中搜索你自己 cookie 值的前 6 个字符，它不应出现。

如果对 Wireshark 流跟踪的截图（按 §5 的方式脱敏）就能证明问题，优先使用截图。仅当研判人员需要时序或数据包顺序证据时才附加清理过的 PCAP，例如竞态条件发现项。

### 4.6 Burp Suite 项目与导出清理

Burp 项目文件是另一种会泄露一切的产物。HAR 或 PCAP 只包含一次捕获，而项目文件包含整个评估项目：项目打开期间 Burp 看到的所有请求和响应，涵盖你访问过的每一个主机，而不仅仅是目标。

项目文件中会泄露的内容：

- 完整的 Proxy 历史和站点地图，包括无关主机，以及你复用同一项目进行的任何其他评估项目
- 存储请求中的会话 cookie 和 Authorization 头，涵盖整个会话而非单次流
- 站点地图中响应正文里的其他用户 PII
- Repeater 标签页和 Intruder 结果，其中包含针对真实账户的仍然有效的 token 和已测试的值
- 可能提及账户名、邮箱或内部引用的注释、高亮和笔记

附加前清理：

1. 绝不将原始项目文件附加到报告中。它不可读，因此你和研判人员都无法验证其中包含什么；你无法检查的脱敏不算脱敏。
2. 只导出 PoC 条目：在 Proxy 历史（或 Repeater 标签页）中选择特定请求并只保存这些条目，或以文本形式复制请求/响应对。
3. 将保存条目的导出文件当作 HAR 对待。如果导出文件用 base64 编码正文，那只是编码而非脱敏：在你按 §4.2 相同的纪律去除之前的 Cookie 和 Authorization 值仍然在其中。
4. 如果交接确实需要项目状态（比如队友继续测试，而不是报告附件），请构建一个精简副本：从站点地图中删除所有范围外主机，从 Proxy 历史中删除所有无关条目，清空 Intruder 结果和任何提及账户的注释，然后另存为新文件。

附加前验证：

- 解码导出文件中的任何 base64，并搜索你自己 cookie 值的前 6 个字符，它不应出现。
- 列出导出文件中存在的每一个主机，只应有目标主机。
- 对于精简后的项目副本，重新打开保存的文件并再次列出站点地图主机，确认没有任何范围外内容在精简后残留。

按 §5 同样方式脱敏的请求/响应对导出足以证明大多数发现项。仅当研判人员需要完整的头和正文时才附加 Burp 导出，例如在多步骤利用链发现项中（关于利用链如何提交，参见 bugcrowd-reporting 的 §5）。

---

## 5. Burp Suite 截图规范

### 5.1 Repeater（单请求演示）

1. 在 Repeater 请求面板中，Cookie 头独占一行，将面板分隔条向下拖动，以隐藏请求行 / 目标行以下的所有内容
2. 或者：截图前临时从 Repeater 窗格中删除 Cookie 头文本（这不会影响最初捕获的请求），然后恢复
3. 只截取响应面板（右侧），展示能够证明漏洞的 JSON / HTML 响应

### 5.2 Intruder Results 表格（速率限制 / 暴力破解演示）

Results 窗口是速率限制发现项最有力的证据。要干净地捕获：

1. 攻击完成后，将 Results 表格与 Request/Response 面板之间的水平分隔条向下拖动，直到只显示 Results 表格
2. 只截取这些列：`Request#`、`Payload`、`Status code`、`Response received`、`Length`
3. 不要包含 Request / Response 子面板，它们包含 cookie

### 5.3 Proxy HTTP 历史（捕获演示）

几乎从来不是合适的截图，它会显示带有 cookie 的完整请求/响应对。演示请改用 Repeater。

### 5.4 Scanner 发现项（如适用）

Scanner 标签页的 Issues 面板通常可以安全截图，它显示发现项摘要而不含底层请求正文。只有在你已先对证据进行脱敏时，才可点击进入具体发现项再截图。

---

## 6. Chrome DevTools Console PoC 模式

### 6.1 干净的 PoC 模式

```js
fetch('/api/endpoint', {
  method: 'POST',
  headers: {'content-type': 'application/json'},
  credentials: 'include',  // sends cookies automatically — they won't appear in your code
  body: JSON.stringify({ /* your payload */ })
}).then(r => r.json()).then(j => console.log("LABEL:", JSON.stringify(j)))
```

这为何干净：

- `credentials: 'include'` 意味着浏览器发送 cookie。你的代码从不引用它们。它们绝不会出现在截图中。
- `console.log("LABEL:", ...)` 产生一条带标签的输出行，方便你在截图中搜索。
- `JSON.stringify(j)` 将响应格式化为单行，更容易紧凑裁剪。

### 6.2 多步骤 PoC（在调用之间清空 console）

对于 4 步 PoC（更改前验证 / 更改 / 更改后验证 / 恢复），在调用之间清空 console，使每张截图只显示一次调用和一个响应：

- Mac：`Cmd+K`
- Windows / Linux：`Ctrl+L`

在响应打印后立即截图，不要等待无关的框架警告出现。

### 6.3 长响应（为截图截断）

如果响应正文太长，无法干净截图，改为记录摘要：

```js
fetch('/api/endpoint', { /* ... */ })
  .then(r => r.json())
  .then(j => {
    console.log("RESPONSE SHAPE:", Object.keys(j.data || {}));
    console.log("CRITICAL FIELD:", j.data?.victim_id, j.data?.email);
    // (Don't dump the full j — your screenshot becomes unreadable)
  })
```

### 6.4 允许粘贴提醒

Chrome 会阻止向 DevTools Console 粘贴内容，作为防 self-XSS 的保护。每个会话开始时输入一次 `allow pasting`（字面短语）。在拍摄任何"运行 PoC"截图之前执行此操作，否则警告文本会出现在截图中。

---

## 7. 截图捕获顺序纪律

### 7.1 5 步 PoC 模式（用于状态变更类发现项）

对于"无需 step-up 即可更改密码"之类的发现项，标准的 5 截图模式是：

1. **前置状态验证**：`verify_password("current") → true`。证明你了解起始状态。
2. **漏洞本身**：`update_password(...)` 无需 step-up 即成功。这是最重要的截图。
3. **后置状态验证（否定）**：`verify_password("old") → false`。证明更改生效。
4. **后置状态验证（肯定）**：`verify_password("new") → true`。证明新凭据已生效。
5. **带外副作用**：收件箱截图，显示是否到达通知邮件。证明是否存在被动防御。

### 7.2 文件命名约定

带编号、描述性、以连字符分隔：

```
{finding-#}-step{step-#}-{description}.png

Examples:
04-step1-verify-true-before.png
04-step2-update-password-no-stepup.png
04-step3-verify-false-after.png
04-step4-verify-true-new-pw.png
04-step5-inbox-notification-check.png
```

在报告正文中，按文件名引用每一张：

```markdown
- **Screenshot 1 (`04-step1-verify-true-before.png`)** — verify_password returns true with the current password.
- **Screenshot 2 (`04-step2-update-password-no-stepup.png`)** — update_password returns User with no StepUpRequiredError. THIS IS THE BUG.
- **Screenshot 3 (`04-step3-verify-false-after.png`)** — verify_password with old password returns false.
- **Screenshot 4 (`04-step4-verify-true-new-pw.png`)** — verify_password with new password returns true.
- **Screenshot 5 (`04-step5-inbox-notification-check.png`)** — inbox showing whether out-of-band notification was sent.
```

### 7.3 捕获时机

- 所有截图一次性完成，不要跨越多个会话。会话中途的不一致（不同的浏览器窗口大小、不同的 cookie 值）会让研判人员困惑。
- 如果可避免，不要在截图之间重新加载页面。重新加载会重新生成 cookie，可能使先前的捕获失效。

---

## 8. 提交后的规范

在漏洞赏金平台上点击 Submit 之后：

### 8.1 轮换测试账户凭据

```
1. Log out of the target
2. Log back in (this rotates the session cookie — any cookie shown in your screenshots is now dead)
3. Change the password to a fresh value not used elsewhere (any password shown in your screenshots is now dead)
```

### 8.2 私下保存未脱敏产物

将未脱敏的 HAR / 截图保存在仅你可访问的本地文件夹中。研判人员可能在核实期间要求未脱敏版本。**绝不要通过电子邮件共享未脱敏产物，请使用平台上现有提交线程的私有附件系统。**

### 8.3 不要公开发表关于该发现项的言论

大多数平台的保密要求同时适用于未解决和已解决的问题。在项目明确表示可以之前，不要在 Twitter、博客或任何论坛上讨论该发现项。

### 8.4 审计你的本地产物

每个季度清扫一次 `~/security-research/` 和 `~/Downloads/`，查找旧评估项目遗留的 HAR / 截图。要么将它们移入正确加密的归档，要么删除。漏洞赏金评估项目的产物是敏感的，它们积累得很快并会成为负担。

---

## 9. 与其他技能的配合

| 针对此问题 / 任务                              | 使用此技能                   |
| ---------------------------------------------- | ---------------------------- |
| "我到底该不该报告这个发现项？"                 | `triage-validation`          |
| "报告正文模板是什么？"                         | `report-writing`             |
| "对于 Bugcrowd，VRT / 严重性 / OOS 如何申辩？" | `bugcrowd-reporting`         |
| "我该如何脱敏 / 清理这份证据？"                | 本技能（`evidence-hygiene`） |
| "我如何证明漏洞确实会触发？"                   | `security-arsenal`           |
| "这类资产类别的侦察探测在哪里？"               | `offensive-osint`            |

---

## 使用说明

本技能应当与 `report-writing` 以及（针对 Bugcrowd）`bugcrowd-reporting` 一起加载，用于准备提交。它**不**涵盖：

- **要捕获什么**（那是 `triage-validation` 和 `report-writing` 的职责，它们告诉你报告要被接受需要哪些证据）
- **如何**演示利用（那是 `security-arsenal` 的职责，即要发送的 payload）
- **在哪里**找到资产（那是 `offensive-osint` 的职责，即侦察）

本技能**只**涵盖位于"我已有证据"和"我将其附加到平台"之间的脱敏 / 清理 / 规范层。

---

## 相关技能与链路

- **`report-writing`**：当证据已脱敏并准备写入报告正文时。工作流原语：脱敏通过截图前检查清单后，移交给 `report-writing` 以套用平台特定的报告模板（H1 / Bugcrowd / Intigriti / Immunefi）。
- **`bugcrowd-reporting`**：当脱敏后的证据专用于 Bugcrowd 时。工作流原语：脱敏截图 + 清理后的 HAR 成为附件，在 `bugcrowd-reporting` 的 VRT 映射提交正文中被引用。
- **`triage-validation`**：当需要决定究竟哪些证据是必需的时候。工作流原语：`triage-validation` 说"密码修改无需 step-up 需要 5 张截图的 PoC"；本技能说"以下是如何干净地捕获并脱敏这 5 张截图"。
- **`security-arsenal`**：当产生证据的 payload 需要被记录时。工作流原语：payload（来自 `security-arsenal`）原样写入报告；其输出 / 响应（由本技能处理）在截图前进行 cookie / PII 脱敏。
- **`bb-methodology`**：当阶段 5（验证与报告）需要捕获证据时。工作流原语：阶段 5 的证据捕获步骤会先经过本技能，再起草报告。
