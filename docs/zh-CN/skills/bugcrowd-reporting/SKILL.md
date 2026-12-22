---
name: bugcrowd-reporting
description: "Bugcrowd-specific reporting tactics complementing report-writing: VRT category search-and-fallback strategy when no exact match exists, manual severity override when VRT defaults underrate impact, severity-request paragraph as first body section, OOS-clause rebuttal templates (rate limiting on auth-flow endpoints, debug-info framing, user-enumeration with sensitive PII, theoretical-issue counter), chained-finding cross-reference patterns, target selection for QA-vs-prod programs, researcher-side hygiene (Bugcrowdninja email alias, account state restoration, friendly-tester posture). Use when filing a Bugcrowd submission, when VRT default seems wrong, when triager closes as OOS or downgrades severity, when chaining linked submissions, or when scope distinguishes production from QA. Pairs with report-writing and triage-validation."
sources: bugcrowd, community
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/bugcrowd-reporting/SKILL.md](../../../../skills/bugcrowd-reporting/SKILL.md)

# BUGCROWD 报告：项目专属策略

> 通用 `report-writing` 技能的配套文档。当你专门处理 Bugcrowd 提交，且 VRT 映射、OOS 条款反驳或按项目选择目标变得重要时使用。

本技能沉淀了专门适用于 Bugcrowd 提交流程的模式。如需通用的按平台模板（HackerOne / Bugcrowd / Intigriti / Immunefi 报告正文），请使用 `report-writing` 技能。至于上报前先过的 7-Question Gate，请使用 `triage-validation`。

---

## 1. VRT 类别选择：搜索与回退策略

Bugcrowd 的提交表单要求选择一个 VRT（Vulnerability Rating Taxonomy，漏洞评级分类）。下拉框的默认严重等级绑定到所选节点：选错节点，表单就会在实际影响为 P3 或 P2 时自动建议更低的优先级（通常是 P4）。

> 注意：VRT 默认严重等级不是固定常量。Bugcrowd 会跨版本修订 VRT schema，各个项目也可以通过自己的优先级配置重新映射默认值。下文示例中显示的 P 值（例如 "No Rate Limiting on Form → Login" 默认为 P4）是撰写本文时的典型基线 —— 请始终以*当前*表单针对*本项目*实际自动建议的严重等级为准，而不是假设这里给出的值。

### 1.1 搜索层级（按顺序尝试，选出仍能描述该漏洞的最高严重等级匹配项）

对于任何发现项，按以下顺序在 VRT 下拉框中搜索：

1. **漏洞的主要类别** —— 例如 `IDOR`、`XSS`、`SSRF`、`auth bypass`、`2FA bypass`
2. **泄露的数据类别** —— 例如 `PII`、`sensitive data exposure`、`disclosure of secrets`
3. **被绕过的控制措施** —— 例如 `broken access control`、`authentication bypass`
4. **端点类型** —— 例如 `no rate limiting on form > login`、`no rate limiting on form > change password`
5. **通用的父节点** —— 例如 `Server Security Misconfiguration > Other`、`Broken Access Control > Other`

### 1.2 选择仍能准确描述漏洞的最高严重等级匹配项

切勿仅仅为了获得更高的默认严重等级而选择歪曲漏洞的 VRT。研判人员会重新指派，并可能标记这种歪曲行为。正确做法是：选出最具体且*准确*的 VRT，然后如果默认值不对，再按第 2 节（手动覆盖严重等级）处理。

### 1.3 值得了解的常见映射

| 发现项类型                                      | 首选 VRT                                                                                                                                 | 回退选项                                                                                       |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| 密码修改时缺失 2FA 导致的账户接管（ATO）        | Broken Authentication & Session Management → Second Factor Authentication (2FA/MFA) → Bypass                                             | Broken Auth → Authentication Bypass → Other                                                    |
| 无速率限制的密码预言（oracle）                  | Broken Authentication & Session Management → Authentication Bypass → Other                                                               | Server Security Misconfiguration → No Rate Limiting on Form → Login                            |
| GraphQL introspection / APQ 白名单绕过          | Server Security Misconfiguration → Other（在正文中说明理由）                                                                             | Broken Access Control → Other                                                                  |
| 用户名 → 真实姓名 PII 枚举                      | Sensitive Data Exposure → PII Leakage / Disclosure of Secrets → Non-Corporate User                                                       | Broken Access Control → Other                                                                  |
| 安全敏感操作上的状态不同步（state desync）      | Application-Level DoS → Other（采用状态不同步的框架表述）                                                                                | Server Security Misconfiguration → Other                                                       |
| 认证流程端点上的邮件/SMS 刷量（pumping）        | Server Security Misconfiguration → No Rate Limiting on Form → Email-Triggering / SMS-Triggering                                          | Server Security Misconfiguration → No Rate Limiting on Action                                  |
| 令牌暴力破解（邮箱变更 OTP、密码重置）          | Broken Authentication → Authentication Bypass → Other                                                                                    | Server Security Misconfiguration → No Rate Limiting on Action                                  |
| 暴露云元数据/内部密钥的 SSRF（169.254.169.254） | Server Security Misconfiguration → Server-Side Request Forgery (SSRF) → Internal Secrets Exposure                                        | Server Security Misconfiguration → Server-Side Request Forgery (SSRF) → Internal Data Exposure |
| 任意反射源且允许凭证的 CORS                     | Server Security Misconfiguration → Unsafe Cross-Origin Resource Sharing                                                                  | Broken Access Control (BAC) → Other                                                            |
| OAuth state 参数缺失或失效（账户接管）          | Server Security Misconfiguration → OAuth Misconfiguration → Missing/Broken State Parameter                                               | Server Security Misconfiguration → OAuth Misconfiguration → Account Takeover                   |
| IDOR 查看或修改敏感用户对象（数字型/可迭代 ID） | Broken Access Control (BAC) → Insecure Direct Object References (IDOR) → Modify/View Sensitive Information (Iterable Object Identifiers) | Broken Access Control (BAC) → Other                                                            |
| Web Cache Deception 泄露已认证的账户数据或 PII  | Server Security Misconfiguration → Cache Deception                                                                                       | Sensitive Data Exposure → PII Leakage / Disclosure of Secrets → Non-Corporate User             |
| 通过 Host 头注入实施密码重置投毒                | Sensitive Data Exposure → Weak Password Reset Implementation → Token Leakage via Host Header Poisoning                                   | Server Security Misconfiguration → Other                                                       |
| 通过 webhook 或文档转换服务实施盲 SSRF          | Server-Side Request Forgery (SSRF) → External - DNS Query Only                                                                           | Server-Side Request Forgery (SSRF) → External - Low impact                                     |
| 管理门户中的存储型 XSS 导致权限提升             | Cross-Site Scripting (XSS) → Stored → Privileged User to Privilege Elevation                                                             | Cross-Site Scripting (XSS) → Stored → Non-Privileged User to Anyone                            |

### 1.4 如果没有合适的 VRT

选择 `Server Security Misconfiguration → Other` 或 `Broken Access Control → Other`，并**在描述正文开头加一段 "VRT mapping note"（VRT 映射说明）**，解释为什么所选节点是最接近的可用匹配，以及该漏洞实际是什么。

---

## 2. 手动覆盖严重等级

Bugcrowd 的表单允许你手动设置 Technical Severity，_与 VRT 默认值分开_。表单文本本身写道：_"VRT 建议的严重等级不保证就是应用于你提交的严重等级。"_

### 2.1 何时应该覆盖

在以下情况覆盖 VRT 默认值：

- 链式后果的严重等级高于单独漏洞类别（例如 利用链 → ATO）
- VRT 类别只是近似匹配，其默认值不反映实际的影响类别
- 项目自身的 Focus Areas 明确将该后果列在高于 VRT 默认值的严重等级上
- 泄露的数据类别比 VRT 示例所用的更敏感（例如真实姓名 PII 与 handle 枚举之别）

### 2.2 如何覆盖（表单操作）

1. 选择最能准确描述漏洞的 VRT（见第 1 节）
2. 记下自动建议的严重等级（P4、P3 等）
3. 在 **Technical Severity** 字段中手动选择你请求的严重等级
4. 在描述正文的第一节添加一段 **Severity Request**（严重等级请求）（见第 3 节）

### 2.3 不要过度声明

P1 注水是失去研判人员信任最快的方式。P1 只留给无需交互的 ATO、RCE、大规模 PII 外泄、资金盗取以及类似的 Critical 档影响。如果通往 P1 的利用链需要额外假设 Cookie 已被窃取这一前提，就把独立的原语按 P3 提交，并用交叉引用明确讨论利用链（见第 4 节）。

---

## 3. 严重等级请求段落：始终放在正文最前

当 VRT 默认值低估影响时，描述正文的第一节应当是一段严重等级请求。这是研判人员最先读到的内容，能预先挡住研判人员一看到表单里的 "P4" 就自动关闭的情况。

### 3.1 模板

```markdown
## Severity request — please review carefully before applying VRT default

The closest VRT category for this finding is "[chosen VRT]," which Bugcrowd defaults to **P[N] ($X-$Y in [program]'s rubric)**. **I am requesting evaluation at P[M] [standalone | in chain with submission XXXX]** for the following reasons:

1. **[Impact axis 1]** — [specific reason this finding exceeds the VRT default's example]
2. **[Impact axis 2]** — [specific reason, often citing the program's own Focus Areas]
3. **[Impact axis 3]** — [specific reason, often comparing to historical bounty payouts for the same data class]

[Optional: one paragraph contrasting the VRT default's typical example with this finding's actual impact, e.g., "P4 = No Rate Limiting on Login Form" applies to ordinary login pages where brute force is bounded by lockout policies; this endpoint has neither lockout nor throttle.]
```

### 3.2 完整示例模式

```markdown
## Severity request — please review carefully before applying VRT default

The closest VRT category for this finding is "No Rate Limiting on Form → Login," which Bugcrowd defaults to **P4 ($XX–$YY in this program's rubric)**. **I am requesting evaluation at P3 standalone, P2 in chain with submission XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX** for the following reasons:

1. **[Endpoint] is a password-disclosure oracle, not a generic rate-limit gap.** The endpoint returns true/false for a supplied password — combined with cookie theft, it is the exact primitive an attacker uses to learn the victim's *durable* credential from a stolen *transient* session.
2. **The chained outcome is "Account Takeover,"** explicitly listed under the program → Focus Areas → Critical (P1) examples. This finding is one of two independent links that make that chain work; the other is submission XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX.
3. **The two findings have independent fix surfaces.** Per the program's "one fix = one bounty" rule they should be evaluated as two separate findings whose chain raises the joint severity.

The "P4 = No Rate Limiting on Login Form" default applies to ordinary login pages where brute-force is bounded by lockout policies. This endpoint has neither lockout nor throttle, and the result of brute force is the *user's actual password* (not a session) — making the impact significantly higher than the default VRT severity assumes.
```

### 3.3 语气准则

- 以 _"Severity request — please review carefully before applying VRT default"_ 开头（原样照抄该短语）。研判人员认得这句话，就不会自动关闭。
- 谨慎使用**加粗**；每条理由最多加粗一两处短语。
- 绝不要使用 "could potentially" 或 "may allow" —— 这些话是降级的诱饵。
- 按准确名称引用项目自身的 Focus Areas / 可接受影响列表。
- 用完整提交 ID（UUID 格式）交叉引用关联的提交。

---

## 4. OOS 条款反驳：模板

Bugcrowd 的研判人员有时不读报告，直接把发现项映射到某个 OOS 条款然后自动关闭。你可以加入一节 **In-scope justification**（范围内理由说明），引用该 OOS 条款并解释为什么你的发现项不符合它，从而预先挡住这种情况。

### 4.1 针对 "Rate limiting on non-authentication endpoints" 的反驳

当发现项位于认证端点（登录、密码修改、密码验证、OTP 验证、令牌校验）时：

```markdown
## In-scope justification

The program OOS list excludes "Rate limiting or brute-force issues on **non-authentication** endpoints." `[endpoint name]` is the canonical authentication endpoint — it accepts a password/token/OTP and returns whether it matches the user's stored credential. By definition this is an authentication primitive. The OOS clause's "non-authentication" qualifier therefore does NOT apply.
```

### 4.2 针对 "Debug information disclosure" 的反驳（用于 schema/introspection 发现项）

当发现项涉及 schema 泄露，而其实质是控制措施绕过时（例如 GraphQL 白名单绕过暴露了 mutation 攻击面）：

```markdown
## In-scope justification

This is not a "debug information" finding. The [persisted-query allowlist | introspection gate | etc.] is acting as an authorization control on the [GraphQL surface | API tree | etc.]. The bypass converts that gate into a no-op — multiple [mutations | endpoints] become reachable that the official clients cannot invoke. The schema disclosure is incidental; the impact is **mutation-surface unlock**, not information leakage.
```

### 4.3 针对 "User enumeration with low-risk information" 的反驳

当发现项泄露的不只是 "这个 handle/邮箱存在" 时：

```markdown
## In-scope justification

The program OOS list excludes "User Enumeration issues with **low-risk and insignificant** information being enumerated." The data leaked here is **neither low-risk nor insignificant**: it includes the matched user's [full real first name, last name, profile photo / SSN last 4 / phone number / etc.]. Real-[name | identity | etc.] knowledge is the same data class that gates the program's own [account-recovery flows / fraud-investigation interviews / support-call verification], which means this lookup directly defeats one of the program's own anti-fraud controls. This is PII disclosure, not handle enumeration.
```

### 4.4 针对 "Theoretical issues / not exploitable" 的反驳

当发现项的可利用性已经端到端演示时：

```markdown
## In-scope justification

This finding is exploitable end-to-end as demonstrated in the PoC: [one-sentence summary of the proven exploitation path]. The PoC includes [N HTTP requests with redacted cookies | N screenshots | a sanitized HAR file | etc.] showing the attacker's session [reading victim data | changing victim credentials | etc.]. The OOS clause for "theoretical issues that are not exploitable, or can not be demonstrated as exploitable" does not apply.
```

### 4.5 如果你没有端到端证明

如果你只有一次 "API 行为" 观察，而没有完整演示的利用路径，那这个发现项就是理论性的。不要提交。补齐缺失的证据（投递确认、令牌格式检查、响应中出现跨账户受害者数据等）后再重新评估。提交理论性发现项会损害研究人员在平台上的声誉。

---

## 5. 链式发现项：交叉引用策略

许多高影响发现项由两个或更多独立原语链合而成（oracle + 缺失的升级验证 = ATO）。Bugcrowd 的项目规则：_"每个报告提交一个漏洞。如果必须将多个漏洞串联才能演示影响，可以将它们一并包含，但请清楚解释这条利用链。"_

### 5.1 链式提交策略

1. **确定严重等级最高的链式后果**（通常是映射到项目 Focus Areas 中 P1/P2 示例的那个）。
2. **先提交链中的原语**，作为独立报告 —— 每个按自身独立严重等级（通常是 P3/P4）提交。提交的 UUID 只在提交*之后*才存在，因此必须先提交原语，其他内容才能引用它们。暂时先在每个原语的正文里留一行交叉引用占位符。
3. **提交链消费者** —— 即正文描述完整 ATO/RCE 等影响、按链上严重等级（例如 P1）提交的报告。因为原语已经存在，可以在消费者的 "Chain partners" 区块填入其真实 UUID（见第 5.2 节）。
4. **提交消费者后编辑每个原语**，补填消费者的 UUID：_"Chain partner: submission [UUID] for the full impact narrative."_（引用是双向的，因此必须先提交其中一个报告，再编辑另一个 —— Bugcrowd 允许提交后编辑描述正文。）

### 5.2 交叉引用模板

在链消费者的正文顶部附近：

```markdown
## Chain partners (filed as separate reports)

- **submission [UUID-1]** — [primitive 1: e.g., `me.verify_password` no rate limit]
- **submission [UUID-2]** — [primitive 2: e.g., GraphQL APQ allowlist bypass]

These primitives have independent fix surfaces and are filed separately per the program's "one fix = one bounty" rule. The chained impact described here requires both primitives to be exploited end-to-end.
```

在每个原语的正文中：

```markdown
## Chain context

This finding is the [N]th of [M] independent primitives that together produce [impact, e.g., "permanent account takeover from a stolen session cookie"]. The full chain narrative and the chained severity (P1) are documented in submission [UUID]. This standalone report is at P3 reflecting the primitive's individual impact.
```

### 5.3 不要做的事

- 不要把整段利用链叙述粘贴到每个原语的正文里。改用交叉引用。
- 不要声称每个原语各自都是 P1 —— 过度声明会损害所有关联报告的可信度。
- 不要为利用链请求一笔合并赏金。项目的 "one fix = one bounty" 规则意味着每个独立的修复面都是单独一笔赏金。把利用链定位为严重等级放大器，而不是合并请求。

---

## 6. 目标选择：QA 与生产环境

同时将生产资产和 QA 资产纳入范围的项目（例如 `app.target.com` 与 `app-qa.target.com`）需要谨慎选择目标。

### 6.1 选择正确的目标下拉框条目

| 如果你测试的是……                                  | 选择此目标                                            | 原因                                   |
| ------------------------------------------------- | ----------------------------------------------------- | -------------------------------------- |
| 生产环境的 app/API                                | 生产目标                                              | 最准确；表明影响落在真实用户上         |
| QA 环境的 app/API（按项目对非美国研究人员的规定） | QA 目标（例如 `Sign In - (QA)`、`Enrollment - (QA)`） | 符合项目规定且准确；表明是友好的测试者 |
| QA 环境但没有专门的 QA 目标                       | 最接近的生产目标，并在正文中写明 QA 免责声明          | 研判人员会在需要时正确重新指派         |
| 跨资产发现项（影响多个目标）                      | 漏洞起源/影响最高的资产                               | 在正文中列出其他受影响目标             |

### 6.2 QA 免责声明段落（提交经过 QA 测试的发现项时）

```markdown
## Notes for triagers

- Tested in the QA environment ([qa-host]) per the program's instruction for non-US researchers / per the program's QA-testing scope.
- Production may enforce additional controls that QA does not — please confirm whether the same resolver code path runs on production.
- All testing limited to my own QA test account; no other accounts were interacted with.
- Selected target: `[chosen-target]`. Selected VRT: `[chosen-VRT]`. Both selected as closest available matches; please reassign if more appropriate options exist.
```

---

## 7. 研究人员的操作规范（Bugcrowd 专属）

这些是项目规则层面的事项，虽不属于报告正文本身，却会影响提交质量。

### 7.1 账户邮箱：Bugcrowdninja 别名

大多数由 Bugcrowd 托管的项目要求研究人员在目标上使用其 `@bugcrowdninja.com` 别名作为账户邮箱。这会向目标的反欺诈团队把流量标记为友好测试者。步骤如下：

1. 使用你的 Bugcrowd 别名注册目标（形如 `username@bugcrowdninja.com`）
2. 如果你已经有账户，在测试前把邮箱更新为别名
3. 如果项目提供用于多账户测试的联系渠道，通过它协调额外的别名账户（`alias+test1@bugcrowdninja.com` 等）
4. 在报告的 "Notes for triagers" 部分记录该别名，以便研判人员在其日志中关联测试流量

### 7.2 PoC 后的账户状态还原

演示任何改变状态的操作（密码修改、邮箱修改、设备移除、资金转账）之后：

1. 立即将账户恢复到 PoC 前的状态（例如把密码改回原来的值）
2. 在报告中记录还原情况 —— _"账户状态已在 PoC 结束后立即恢复。"_
3. 如果无法还原（例如已发出的邮件无法撤回），如实记录残留状态

### 7.3 提交后的 Cookie / 会话轮换

提交任何包含由会话 Cookie 得出的证据的报告之后：

1. 登出再重新登录以轮换会话 Cookie
2. 你提交的截图/HAR 中任何可见的 Cookie 值此时都已失效
3. 可选：把测试账户密码轮换为一个未在其他地方使用过的新值 —— 这样 PoC 截图中可见的密码也都失效

### 7.4 如果测试账户被锁定

1. 不要为了绕过锁定而创建第二个账户 —— 这看起来像欺诈
2. 向项目专属的联系人（若有提供）发邮件，附上你的 Bugcrowd 用户名和报告 ID
3. 等待项目团队解锁你；在锁定期间继续测试会损害可信度

---

## 8. 多发现项评估项目的提交顺序策略

当你从一次评估中发现多个问题时，提交顺序很重要。

### 8.1 推荐顺序

1. **先提交链中的原语，再提交消费者。** 消费者引用的是原语报告的 UUID，而这些 UUID 只有原语提交后才存在（见第 5.1 节）。先提交证据最充分的原语以锁定时间戳，然后再提交链上其余原语。
2. **接着提交链消费者** —— 填入真实的原语 UUID，然后编辑每个原语以补填消费者的 UUID（Bugcrowd 允许提交后编辑正文）。
3. **再提交独立的 P3 发现项。** 按证据质量排序：证据最充分的在前，较有风险（接近 OOS）的在后。
4. **最后提交有 OOS 风险的发现项。** 等这些提交上去时，你已经在这个评估项目中建立了可信的记录。

### 8.2 记录提交 ID

维护一个简单的文本文件，记录每次提交的 UUID、严重等级和一行描述。在编写各份报告以及后续与研判人员对话时，你都会引用这些 ID。

### 8.3 应避免的做法

- 不要在几分钟内把所有发现项一次性批量提交。研判人员会把这看成低成本的垃圾提交。
- 不要在同一个评估项目中先提交有 OOS 风险的发现项，而应先在干净的 P3 之后再提交。干净的那个建立可信度；有风险的那个在那种语境下被阅读时会受益。
- 在项目明确同意之前，不要公开披露任何发现项。Bugcrowd 的保密要求同时适用于未解决和已解决的问题。

---

## 9. 与其他技能的配合

| 针对此问题/任务                       | 使用此技能                            |
| ------------------------------------- | ------------------------------------- |
| "这个发现项到底该不该上报？"          | `triage-validation` (7-Question Gate) |
| "Bugcrowd 的报告正文模板是什么？"     | `report-writing`                      |
| "我该选哪个 VRT？"                    | 本技能（`bugcrowd-reporting`）第 1 节 |
| "如何为更高的严重等级据理力争？"      | 本技能第 2-3 节                       |
| "如何反驳 OOS 异议？"                 | 本技能第 4 节                         |
| "如何对截图中的 Cookie / PII 打码？"  | `evidence-hygiene`                    |
| "这一步利用所需的 payload 在哪里找？" | `security-arsenal`                    |
| "这类资产有哪些侦察探测项可用？"      | `offensive-osint`                     |

---

## 使用说明

本技能篇幅小且聚焦。它**不**重复 `report-writing` 的内容（按平台模板、CVSS 评分、降级反击话术、提交前 60 秒检查清单）—— 提交 Bugcrowd 报告时请两个技能一起加载。两个技能的内容天然互补，因为边界清晰：`report-writing` 负责正文模板，`bugcrowd-reporting` 是在其上叠加的项目专属策略。

---

## 相关技能与技能链

- **`report-writing`** —— 请始终与 `bugcrowd-reporting` 一同加载本技能。工作流原语：`report-writing` 提供正文骨架；本技能在骨架上叠加 VRT 选择 + 严重等级请求段落 + OOS 条款反驳。
- **`triage-validation`** —— 用于判断一个面向 Bugcrowd 的发现项能否通过研判。工作流原语：7Q gate 先运行；只有通过验证的发现项才进入本技能做 VRT 映射。
- **`evidence-hygiene`** —— 用于向 Bugcrowd 提交附加截图 / HARs 时。工作流原语：Bugcrowd 的私有附件系统要求脱敏证据；点击 attach 前，所有内容先过 `evidence-hygiene`。
- **`security-arsenal`** —— 当 PoC 步骤需要逐字引用 payload 时。工作流原语：本技能报告正文中的 "Steps to Reproduce" 部分从 `security-arsenal` 取用精确 payload，以便研判人员可以粘贴并运行。
- **`bb-methodology`** —— 用于确认评估模式是漏洞赏金（而非红队）时。工作流原语：`bb-methodology` 的 PART 0 回答 "是否漏洞赏金？"；如果答案是是且目标是 Bugcrowd，本技能就作为报告层的叠加。
