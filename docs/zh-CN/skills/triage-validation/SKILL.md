---
name: triage-validation
description: Finding validation before writing any report — 7-Question Gate (all 7 questions), 4 pre-submission gates, always-rejected list, conditionally valid with chain table, CVSS 3.1 quick reference, severity decision guide, report title formula, 60-second pre-submit checklist. Use BEFORE writing any report. One wrong answer = kill the finding and move on. Saves N/A ratio.
sources: community, operator_experience
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/triage-validation/SKILL.md](../../../../skills/triage-validation/SKILL.md)

# 研判与验证（TRIAGE & VALIDATION）

一个错误答案 = **停止**。终止**这个发现项**，继续**下一个测试类别**。

> **本技能中"停止"的适用范围：** 本技能的闸门只会终止未能通过验证的**单个发现项**。它们**不**授权停止整个评估项目。通过 7-Question Gate 终止一个发现项，只意味着*这个发现项*不会被提交，评估项目中的其他所有测试类别仍然待测。参见 `redteam-mindset` 的 "DO NOT STOP primary directive" 了解覆盖维度规则。

> "N/A 会损害你的有效率（validity ratio）。信息性是中性的。只提交通过全部 7 个问题的内容。"

---

## 7-Question Gate（七问闸门）

按顺序提问。一个错误答案 = 立即停止。

---

### Q1：攻击者现在能否一步步利用它？

填写此模板：

```
1. Setup:   I need [own account / another user's ID / no account]
2. Request: [exact HTTP method, URL, headers, body — copy-paste ready]
3. Result:  I can [read / modify / delete] [exact data shown in response]
4. Impact:  The real-world consequence is [account takeover / PII read / money stolen]
5. Cost:    Time: [X minutes], Capital: [$0 / $X subscription required]
```

**如果你无法把第 2 步写成一个真实的 HTTP 请求 → 终止它。**

---

### Q2：该影响是否在项目接受的影响列表中？

前往项目页面，查找 "Vulnerability Types" 或 "Out of Scope"。

常见层级：

- **关键（Critical）**：无需交互即可接管任意用户（ATO）、RCE、带数据外带的 SQLi、管理员认证绕过
- **高（High）**：大规模 PII 外带、权限提升、带数据的内部 SSRF、影响所有用户的存储型 XSS
- **中（Medium）**：针对特定用户非关键数据的 IDOR、需要点击的敏感页面 XSS
- **低（Low）**：非敏感信息泄露、带 PoC 的点击劫持

**如果你的漏洞映射到列出的排除项 → 终止它。**

---

### Q3：根因是否位于范围内的资产？

确认：

- 存在漏洞的域名在范围内列表中（不是 `*.internal.target.com`）
- 它是生产资产（除非明确在范围内，否则不是预发布/开发环境）
- 它不是公司仅使用的第三方服务（不是 Stripe、Salesforce、Google Auth）

**如果在范围外 → 终止它。**

---

### Q4：它是否要求攻击者无法现实获得的特权访问？

- "管理员可以做 X" = 集中化风险 = **终止它**（在 99% 的项目上）
- "非管理员可以做只有管理员才该做的 X" = 有效
- "需要物理访问 / MFA 设备" = 通常无效
- "需要已沦陷的受害者账户才能生效" = 存疑，最多低严重性

---

### Q5：这是已知或已被接受的行为吗？

搜索：

1. 项目的 HackerOne/Bugcrowd 已披露报告：Ctrl+F 端点名 + 漏洞类别
2. 目标仓库上的 GitHub issues：`is:issue label:security ENDPOINT_NAME`
3. 变更日志 / CHANGELOG.md：是否提到此行为？
4. API 文档 / 设计文档：是否已记录为预期行为？

**如果已确认/属于设计决策 → 终止它。**

---

### Q6：你能否证明超出"技术上可行"的影响？

- XSS → 展示实际的 cookie 窃取或会话劫持，而不仅仅是 `alert(1)` 或 `alert(document.domain)`
- SSRF → 访问返回数据的内部端点，而不仅仅是 DNS ping
- SQLi → 展示从真实表中外带的实际数据，而不仅仅是错误信息
- IDOR → 在响应中展示实际的其他用户数据，而不仅仅是 200 状态码

**如果你只能展示"技术上可行" → 降低严重性，不要终止。**

**双账户闸门（访问控制 / IDOR / BOLA / BFLA）。** 任何声明为**高或关键**的访问控制失效
发现项，都必须用**你控制的两个账户**来演示：从攻击者账户 **A** 读取或修改属于受害者
账户 **B** 的资源，并在 **A 的响应中展示 B 自己的数据（或修改的效果）**，不是 200，
不是回显 A 自己的数据，也不是自己对自己的请求。只有"我能改 `id` 而且没返回 403"这样的单账户
结果是*原语*，不是已演示的影响：在端到端展示跨账户读/写之前，请按低严重性记录。
（例外：真正未经认证的端点不需要第二个账户，攻击者 = 公众。）

---

### Q7：这是已知无效的漏洞类别吗？

检查下方的 NEVER SUBMIT 列表。如果它在此列表上且没有利用链 → **终止它。**

---

## 层级顺序陷阱：在声称任何认证绕过之前必读

**验证错误并不能证明你通过了认证。**

这是认证绕过类别中置信度最高的误报，因为
证据看起来非常具体。以下推理是错误的：

> "我发送了一个未认证的请求，收到了 `400 — field X is required`。
> 验证错误意味着请求已经通过了认证并到达了业务逻辑。
> 因此认证是缺失的。"

只有当认证在输入处理*之前*运行时，这个推断才成立。许多技术栈会把
**全局输入清理器、正文解析器或 schema 过滤器放在认证中间件前面**。此时格式错误的正文会在认证被查询之前就被拒绝，
响应与"认证通过，验证失败"无法区分。

**测试方法：改用最小但格式正确的正文重新发送请求。**

```bash
# malformed body — trips the sanitiser, which runs FIRST
curl -s -X POST https://target/api/v1/resource -d '{'
# 400 {"code":"ERR-INPUT-0001","message":"Invalid text. Only permitted
#      characters are allowed"}                      <- looks like auth bypass

# same endpoint, well-formed empty object — now auth is reached
curl -s -X POST https://target/api/v1/resource -H 'Content-Type: application/json' -d '{}'
# 401 {"code":"ERR-AUTH-0001","message":"Not authenticated. Please log in."}
```

**只有第二个响应才能告诉你认证层位于何处。**

**来自一次授权评估项目的教训。** 在一个生产 API 上，格式错误的正文
在被测的大多数端点上返回了验证形状的 `400`。如果将其解读为认证绕过，
则会对覆盖金融和管理操作的生产基础设施提交一个关键级发现项。实际上那是清理器在认证运行前对 `{` 字符作出的反应：
所有这些端点在收到格式正确的 `{}` 时都返回 `401`。避免这个误判关键级只是因为有人重新测试了。

**规则：**

- 层级顺序无法从单个响应中观察出来。绝不要推断它。
- 用*最简单且格式正确*的、解析器会接受的正文探测认证，而不是格式错误的正文。
- 如果错误文本关于**输入形状或字符类别**，说明你在与解析器或清理器对话，而不是业务逻辑。
- 如果错误文本指出某个**领域字段**（`accountId is required`）并且格式正确的正文仍然返回该错误，那才是真实信号，继续 Q6。
- 同样适用于 WAF 和 CDN 层：边缘拦截不是源站响应。

---

## 4 道提交前闸门

按顺序运行。全部 4 道都必须通过。

### Gate 0：现实检查（30 秒）

```
[ ] Bug is REAL — confirmed with actual HTTP requests, not code reading alone
[ ] Bug is IN SCOPE — checked program scope page explicitly
[ ] Reproducible from scratch — can reproduce starting from fresh session
[ ] Evidence ready — screenshot, response body, or video
```

### Gate 1：影响验证（2 分钟）

```
[ ] Can answer: "What can attacker DO that they couldn't before?"
[ ] Answer is more than "see non-sensitive data" (unless program pays for info disclosure)
[ ] Real victim: another user's data, company's data, financial loss
[ ] Not relying on victim doing something unlikely
```

### Gate 2：查重（5 分钟）

```
[ ] Searched HackerOne Hacktivity for this program + similar bug title/endpoint
[ ] Searched GitHub issues for target repo
[ ] Read most recent 5 disclosed reports for this program
[ ] Not a "known issue" in their changelog or public docs
[ ] Google: "TARGET_NAME ENDPOINT_NAME bug bounty"
```

### Gate 3：报告质量（10 分钟）

```
[ ] Title: [Bug Class] in [Endpoint] allows [actor] to [impact]
[ ] Steps to Reproduce: copy-pasteable HTTP request
[ ] Evidence: screenshot/video of actual impact (not just 200 status)
[ ] Severity: matches CVSS 3.1 score AND program's severity definitions
[ ] Remediation: 1-2 sentences of concrete fix
[ ] NEVER used "could potentially" or "may allow"
```

---

## 永不提交清单（NEVER SUBMIT LIST）

提交这些内容会毁掉你的有效率。

```
Missing CSP / HSTS / security headers
Missing SPF / DKIM / DMARC
GraphQL introspection alone (no auth bypass, no IDOR demonstrated)
Banner / version disclosure without working CVE exploit
Clickjacking on non-sensitive pages (no sensitive action PoC)
Tabnabbing
CSV injection (no actual code execution shown)
CORS wildcard (*) without credential exfil proof of concept
Logout CSRF
Self-XSS (only exploits own account)
Open redirect alone (no ATO or OAuth theft chain)
OAuth client_secret in mobile app (known, expected)
SSRF DNS callback only (no internal service access or data)
Host header injection alone (no password reset poisoning PoC)
Rate limit on non-critical forms (search, contact, login with Cloudflare)
Session not invalidated on logout
Concurrent sessions
Internal IP in error message
Mixed content
SSL weak ciphers
Missing HttpOnly / Secure cookie flags alone
Broken external links
Autocomplete on password fields
Pre-account takeover (usually — very specific conditions required)
```

---

## 有条件有效：需要利用链

先构建利用链，证明它端到端可用，然后再报告。

| 独立发现项            | 需要的利用链                            | 有效结果    |
| --------------------- | --------------------------------------- | ----------- |
| 开放重定向            | + OAuth redirect_uri → 认证码窃取       | ATO（关键） |
| 点击劫持              | + 敏感操作 + 可用 PoC                   | 中          |
| CORS 通配符           | + 携带凭据的请求外带用户 PII            | 高          |
| CSRF                  | + 敏感操作（转账、改邮箱、删账户）      | 高          |
| 速率限制绕过          | + OTP/重置 token 暴力破解成功           | 中/高       |
| 仅 DNS 的 SSRF        | + 内部服务访问 + 返回数据               | 中          |
| Host 头注入           | + 密码重置邮件使用注入的主机            | 高          |
| 提示注入              | + 读取其他用户数据（IDOR）              | 高          |
| S3 存储桶列表         | + JS bundle 包含 API 密钥或 OAuth 密钥  | 中/高       |
| Self-XSS              | + CSRF 在受害者不知情的情况下触发       | 中          |
| 子域名接管            | + 在该子域名上注册了 OAuth redirect_uri | 关键        |
| GraphQL introspection | + 认证绕过 mutation 或 node() 上的 IDOR | 高          |

---

## CVSS 3.1 快速参考

### 常见评分示例

| 发现项                             | 分数 | 严重性 | 向量                                |
| ---------------------------------- | ---- | ------ | ----------------------------------- |
| 读取任意用户 PII 的 IDOR，需要认证 | 6.5  | 中     | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| 写入/删除任意用户的 IDOR           | 7.5  | 高     | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| 认证绕过 → 管理面板                | 9.8  | 关键   | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| 存储型 XSS → cookie 窃取，持久存储 | 8.5  | 高     | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N |
| SQLi → 完整数据库转储              | 9.1  | 关键   | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N |
| SSRF → 云元数据                    | 9.1  | 关键   | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N |
| 竞态 → 双花                        | 7.5  | 高     | AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N |
| GraphQL 认证绕过                   | 8.1  | 高     | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| JWT none 算法                      | 9.1  | 关键   | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |

> **存储型 XSS 的 UI 是判断题。** 在页面浏览时触发的存储型 XSS 是一个长期存在的 CVSS 灰色地带：NVD/FIRST 经常评分为 UI:R（这会把上面存储型 XSS 一行降到约 7.6）。上面的 UI:N 模拟的是"除正常页面使用外无需额外操作"；如果你的研判人员期望 UI:R，请为你的选择辩护，或在将数字复制进报告前重新评分。

### 指标快速指南

| 你拥有的情况           | 指标 | 取值          |
| ---------------------- | ---- | ------------- |
| 可通过互联网利用       | AV   | Network (N)   |
| 无特殊时序或竞态       | AC   | Low (L)       |
| 需要免费账户           | PR   | Low (L)       |
| 无需登录               | PR   | None (N)      |
| 需要管理员             | PR   | High (H)      |
| 无需受害者操作         | UI   | None (N)      |
| 受害者必须点击         | UI   | Required (R)  |
| 读取所有数据           | C    | High (H)      |
| 读取部分数据           | C    | Low (L)       |
| 修改所有数据           | I    | High (H)      |
| 使服务崩溃             | A    | High (H)      |
| 仅影响应用             | S    | Unchanged (U) |
| 影响浏览器/操作系统/云 | S    | Changed (C)   |

---

## 快速终止规则

目标是快速淘汰糟糕的线索，从而专注于挖掘真实漏洞：

1. **5 分钟规则**：如果你无法在 5 分钟内填完 Q1 的模板 → 继续下一个
2. **前置条件数量**：同时需要超过 2 个前置条件 → 终止它
3. **影响测试**："攻击者能带走什么？"如果没有任何实际东西 → 终止它
4. **管理员绕过**："管理员可以做 X"从来不是漏洞 → 立即终止它
5. **设计文档测试**：如果属于有文档记录的行为 → 立即终止它
6. **兔子洞信号**：在 Q6 上花费 30+ 分钟仍无可复现 PoC → 终止它

---

## 严重性前置闸门

在笔记或报告中把任何发现项标记为**关键**或**高**之前，把以下每一项的答案写成一句话。如果你无法具体回答，**严重性就是错的**。

1. **我是否已经验证了完整的利用链直到攻击者可实际达成的影响，还是只验证了中间的某一个原语？**
   — "原语已在第 N 层确认" ≠ 可利用。多阶段利用链需要在严重性匹配链路顶端之前验证所有阶段。
2. **用一句具体的话说明攻击者能带走什么？**
   — "在 SP 前端 Web 服务器上实现 RCE"是具体的。"可能导致 RCE"不是，那最多是 High，通常是 Medium。
3. **我是否亲自端到端复现完整链路至少两次？**
   — 两次 = 一次在发现期间，一次用于报告的截图/PoC。不是"我相信它应该可行"。
4. **是否还有继承闸门、签名校验、受众校验或其他验证步骤在限制这条链？**
   — 如果是，那么这条链就不是关键级。在闸门被绕过之前，按较低严重性记录为"存在原语"。
5. **项目此前是否拒绝过这个严重性类别？**
   — 许多项目无论数据类型如何，都将"无具体影响的信息泄露"上限设为低/信息。阅读项目范围说明。
6. **对于未经认证的高/关键级类别（SSRF、RCE、注入），我是否有结论性的*非破坏性* PoC？**
   — 最低标准是：盲测类别拥有你自己的带外回调（对 Collaborator/监听器的 DNS 或 HTTP 命中），反射类别有安全的、有界输出（例如算术求值 `5*5=25`、单个内部端点的响应正文、`id`/`whoami` 输出，绝不用 `rm`，绝不写入，绝不批量提取）。"请求发出了"或"没返回错误"不是 PoC，只是原语。确切 payload 参见 `security-arsenal` 的 OOB 章节。没有结论性的非破坏性证明 → 还不能算关键级。

**来自一次授权评估项目的教训：** JWT `alg:none` 最初基于在受众校验层确认的签名绕过原语被标记为**关键**。后续测试显示颁发者信任校验仍然会拒绝未签名 token，完整 ATO 链路没有完成。该发现项不得不撤回。如果对原始草稿运行了严重性前置闸门，Q1 会在提交前就终止关键级标签。

---

## 损失金钱的反模式

```
Writing a report before confirming the bug exists (most common)
Submitting theoretical impact without proof
"The API returns more fields than necessary" (sensitivity matters — is it actually sensitive?)
Chaining A+B into one report when they're separate bugs (two separate payouts)
Reporting B saying "similar to A in my other report" — fresh Gate 0 for every bug
Overclaiming severity — triagers trust you less next time
Under-describing impact — triager doesn't understand why it matters
```

---

## 撤回纪律

当之前声称的发现项复现失败时，**绝不悄悄丢弃它。** 在报告附录中记录撤回。这向研判人员证明你会验证自己的工作，并让他们免于追逐一个你已证伪的幻影。

**撤回条目模板：**

```markdown
### Retracted: <finding name>

- **Original signal:** <one-line description of what looked like a bug>
- **Disproving evidence:** <concrete reproduction-step + observation that disproves it>
- **Why it looked like a bug:** <root cause of the false positive — e.g., natural marker collision, network jitter, status-code-only confidence>
- **Retraction date:** <YYYY-MM-DD>
```

**来自一次授权评估项目的具体撤回案例：模式参考：**

- **X-Forwarded-Proto 反射**：看起来像跨 4 个页面的响应头反射；实际是 SP 帮助链接 href 中的字面词 `javascript`。原因：标记不唯一。
- **Host 头 `:80@evil` 绕过**：在通常返回 403 的路径上返回 200 OK；正文与基线逐字节相同（8341 字节）。原因：仅凭状态码的置信度；ELB 的 Host 规范化丢弃了 `@evil` 部分。
- **`download.aspx` 文件存在性预言机**：看起来能跨路径类型区分文件是否存在；实际是 SP 的文件扩展名黑名单（`.ashx`/`.asmx`/`.svc`/`.config` 无论文件是否存在都会被阻止）。原因：把服务端策略误当作文件状态。
- **`Administrator` 时序泄露**：在 Authentication.asmx Login 上单次采样 1527 ms 对比约 700 ms 对照组；n=80 交错复现使每组都收敛到 685-716 ms。原因：单样本统计声称。

**为什么重要：** 把撤回的发现项放入附录能展示方法论上的诚实。悄悄丢弃看起来像你在挑选数据。一份干净的 11 项发现报告加上撤回附录，比一份有 2 项在研判阶段崩掉的 13 项发现报告更值得信任。

---

## 相关技能与链路

- **`report-writing`**：当全部 7 个问题通过且严重性前置闸门干净时。工作流原语：本技能是运行在 `report-writing` 之前的闸门；只有通过全部 7Q + 4 道提交前闸门的发现项才获得报告模板交接。
- **`bugcrowd-reporting`**：当被接受的发现项需要 Bugcrowd VRT 映射时。工作流原语：本技能验证发现项后，由 `bugcrowd-reporting` 决定 VRT 类别和严重性请求段落。
- **`evidence-hygiene`**：当已验证的发现项需要捕获 PoC 证据时。工作流原语：本技能说"Q6 要求影响证明"；`evidence-hygiene` 提供该证明的捕获与脱敏协议。
- **`security-arsenal`**：当检查始终拒绝 / 有条件有效表时。工作流原语：本技能的 "Never Submit List" 与 `security-arsenal` 的 "Always Rejected" 表保持一致；任一边的入口查询都能决定一个原语是可单独报告还是只能配合利用链报告。
- **`bb-methodology`**：当阶段 5（验证与报告）开始时。工作流原语：阶段 5 的报告前闸门会明确调用 `/validate`（本技能的 7Q 闸门），然后才起草任何报告。

---

## 操作者笔记（Claude-BugHunter）

> 向 vendored 基础补充的、来自实际评估项目的经验。这些智慧来自真实
> 授权评估项目 + 本仓库 31+ 个技能领域的 Phase 2 实测验
> 证。上游方法论涵盖 WHAT；本层涵盖 WHEN-IT-ACTUALLY-WORKS 和失
> 败模式（FAILURE-MODES）。

### 规模化应用 7-Question Gate

7Q 闸门是本技能中投资回报率最高的单一产物。Phase 2D 的加固实验环境行动验证了它能终止四种不同的误报形态：

1. **伪装成反射的 URL 回显**：payload 出现在响应正文中，因为响应本身就是 URL。Q1（这是否是一个在服务器上做事的真实 HTTP 请求）会终止它。
2. **伪装成标记命中的单词碰撞**：canary 字符串 `XSS-test` 匹配到了 CSS 类名，而不是你的注入。标记纪律（Marker Discipline）+ Q1 会终止它。
3. **把服务端策略误当作状态预言机**：`download.aspx?file=foo.config` 无论文件是否存在都返回"blocked"。Q6（超出技术上可行的影响）会终止它：根本没有预言机，只有一个拒绝列表。
4. **200 OK 但无泄露**：状态码与基线 403 不同；正文逐字节相同。正文差异规则（Body-Diff Rule）+ Q6 会终止它。

没有 7Q 闸门时，预计一次评估项目中的提交有效率会损失 10-20%。有了它，撤回率会趋向个位数。

### 报告关键级之前运行严重性前置闸门

一次授权 SharePoint 评估项目在利用链并未真正端到端完成时差点提交了关键级，一个读取认证状态的原语被与一个修改认证状态的原语混淆了。严重性前置闸门（针对 **Critical 声称**专门运行全部 7 个问题，而不是泛泛的"这是不是漏洞"声称）本可以发现这一点。

流程：写下你的关键级草稿标题。取 7 个问题中的每一个，用该 Critical 声称替换"这个漏洞"来回答。如果 Q6（超出技术上可行的影响）的答案是"我有一个应该让我做 X 的原语，但我还没在测试账户上端到端演示 X"，请降级。关键级意味着已演示影响，而不是可推断影响。

### 撤回纪律

如果某个发现项在提交后 24 小时内停止复现，请抢先撤回。两个原因：

1. **研判人员会代你撤回并降级评分。** 自我撤回读作"研究人员会验证自己的工作"。被研判人员撤回读作"研究人员提交了噪音"。
2. **有效率受平台追踪。** 自我撤回与研判人员按 N/A 关闭不会计入同一指标。你的信誉信号会保持更干净。

上方 RETRACTION DISCIPLINE 章节中的撤回模板是标准格式。不要悄悄删除，而是在评估报告中追加撤回附录。

### 当 7Q 显得碍事时

摩擦正是闸门在发挥作用。被 7Q 终止的那一半发现项，正是本来会以信息性或 N/A 返回的那一半。接受这份摩擦。当低置信度发现项不再稀释漏斗时，你的每次提交平均赏金会上升。

例外：如果 7Q 终止了一个发现项但你仍相信它，答案是**收集更多证据**，而不是**绕过闸门**。闸门是一个"你有证据吗"的检查。拿到证据，然后重新运行闸门。

### 验证纪律规则交叉引用

这 7 个问题是总括；`bb-methodology` 中的纪律规则是实现：

| 7Q 问题                        | 纪律规则（bb-methodology）                          |
| ------------------------------ | --------------------------------------------------- |
| Q1（做事的真实 HTTP 请求）     | 可复现性闸门（Reproducibility Gate）                |
| Q2（超出信息性的影响）         | 严重性前置闸门（Pre-Severity Gate）                 |
| Q3（服务端状态变更或数据泄露） | 服务端策略与状态（Server-Policy-vs-State）          |
| Q4（已演示跨租户/跨用户）      | OOB 闸门（盲测类别）、标记纪律（反射类别）          |
| Q5（非已知/重复）              | disclosed-reports/ 索引 + HackerOne hacktivity 检查 |
| Q6（超出技术上可行的影响）     | OOB 闸门 + 正文差异规则 + 统计样本规则              |
| Q7（按项目规则在范围内）       | scope.md 查询（评估项目脚手架）                     |

当某个问题难以回答"是"时，交叉引用的规则会告诉你应该产出什么产物来把答案变成"是"。Q6 是大多数评估项目翻车的地方；这就是为什么背后有三条纪律规则支撑它。
