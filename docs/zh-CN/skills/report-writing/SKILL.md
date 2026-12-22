---
name: report-writing
description: Bug bounty report writing for H1/Bugcrowd/Intigriti/Immunefi — report templates, human tone guidelines, impact-first writing, CVSS 3.1 scoring, title formula, impact statement formula, severity decision guide, downgrade counters, pre-submit checklist. Validation gates and the submittability/always-rejected decision are owned by triage-validation; this skill owns the written report itself (templates, tone, formulas). Use after validating a finding and before submitting. Never use "could potentially" — prove it or don't report.
sources: community, operator_experience
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/report-writing/SKILL.md](../../../../skills/report-writing/SKILL.md)

# 报告撰写

影响优先。人性的语气。不用理论化措辞。研判人员（triager）也是人。

---

## 最重要的规则

> **绝不使用 "could potentially"、"could be used to" 或 "may allow"。**
> 要么确实能做，要么不能。没有验证过，就不要声称。

```
BAD:  "This vulnerability could potentially allow an attacker to access user data."
GOOD: "An attacker can access any user's order history by changing the user_id
       parameter to the target user's ID. I confirmed this using two test accounts:
       attacker@test.com (ID 123) successfully retrieved victim@test.com (ID 456)
       orders, including their shipping address and payment method last 4 digits."
```

---

## 标题公式

```
[Bug Class] in [Exact Endpoint/Feature] allows [attacker role] to [impact] [victim scope]
```

**优质标题（具体、影响优先）：**
```
IDOR in /api/v2/invoices/{id} allows authenticated user to read any customer's invoice data
Missing auth on POST /api/admin/users allows unauthenticated attacker to create admin accounts
Stored XSS in profile bio field executes in admin panel — allows privilege escalation
SSRF via image import URL parameter reaches AWS EC2 metadata service
Race condition in coupon redemption allows same code to be used unlimited times
```

**劣质标题（模糊、对研判人员毫无用处）：**
```
IDOR vulnerability found
Broken access control
XSS in user input
Security issue in API
Unauthorized access to user data
```

---

## HACKERONE 报告模板

```markdown
## Summary

[One paragraph: what the bug is, where it is, what an attacker can do. Be specific.
Include: endpoint, method, parameter, data exposed, required access level.]

Example: "The `/api/users/{user_id}/orders` endpoint does not verify that the
authenticated user owns the requested user_id. An attacker can enumerate any
user's order history, including PII (email, address, phone) and purchase history,
by incrementing the user_id parameter. No privileges beyond a standard free
account are required."

## Vulnerability Details

**Vulnerability Type:** IDOR / Broken Object Level Authorization
**CVSS 3.1 Score:** 6.5 (Medium) — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
**Affected Endpoint:** GET /api/users/{user_id}/orders

## Steps to Reproduce

**Environment:**
- Attacker account: attacker@test.com, user_id = 123
- Victim account: victim@test.com, user_id = 456
- Target: https://target.com

**Steps:**

1. Log in as attacker@test.com, obtain Bearer token

2. Send the following request:

```
GET /api/users/456/orders HTTP/1.1
Host: target.com
Authorization: Bearer ATTACKER_TOKEN_HERE
```

3. Observe response:

```json
{
  "orders": [
    {"id": 789, "items": [...], "email": "victim@test.com", "address": "123 Main St..."}
  ]
}
```

响应中包含了受害者的完整订单历史与 PII，尽管该请求是由另一个用户发出的。

## 影响

已认证的攻击者可以通过遍历 user_id 值枚举所有用户的订单。
这会暴露：全名、邮箱、收货地址、购买历史以及支付方式（最后 4 位）。
对于约 100K 名用户而言，这意味着影响所有注册用户的大规模 PII 泄露。
利用只需一个免费账号，用一个简单的循环几分钟即可完成。

## 修复建议

添加服务端归属校验：
```python
if order.user_id != current_user.id:
    raise Forbidden()
```

## 支撑材料

[显示攻击者会话返回受害者订单数据的截图]
[如有视频演示则附上]
```

---

## Bugcrowd 报告模板

```markdown
# [IDOR] User order history accessible without authorization via /api/users/{id}/orders

**VRT Category:** Broken Access Control > IDOR > P2

## Description

[Same impact-first paragraph as HackerOne summary]

## Steps to Reproduce

[Same structured steps — exact HTTP requests, exact responses]

## Proof of Concept

[Screenshot/video showing the actual impact]

## Expected vs Actual Behavior

**Expected:** 403 Forbidden when user_id does not match authenticated user
**Actual:** 200 OK with victim's full order data

## Severity Justification

P2 (High) — Direct read access to other users' PII. Affects all user accounts.
No user interaction required. Exploitable by any authenticated user.
Automated enumeration could exfil all [N] user records in minutes.

## Remediation

Add ownership verification: `if order.user_id != current_user.id: raise 403`
```

---

## INTIGRITI 报告模板

```markdown
# [Bug Class]: [Exact Impact] in [Endpoint/Feature]

## Description

[Impact-first paragraph. Start with what an attacker can do, not with how you found it.
Include: endpoint, method, parameter, data exposed, required privileges.]

## Steps to Reproduce

**Environment:**
- Attacker: email=attacker@test.com (standard account, no special role)
- Victim: email=victim@test.com
- Tested: [date]

**Reproduction steps:**

1. [Login as attacker / visit URL / send request]

2. Send the following HTTP request:

\```http
METHOD /endpoint HTTP/1.1
Host: target.com
Authorization: Bearer ATTACKER_TOKEN
Content-Type: application/json

{"param": "victim_id_here"}
\```

3. Observe response contains victim's private data:

\```json
{"email": "victim@test.com", "address": "123 Main St", ...}
\```

## Impact

[Specific, quantified impact. What data, how many users, what can attacker do.]

CVSS 3.1 Score: X.X ([Severity]) — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## Remediation

[1-3 sentence concrete fix. Include code if helpful.]

## Attachments

[Screenshot or Loom video showing the impact — Intigriti triagers prefer video for complex bugs]
```

**Intigriti 专门说明：**
- 标题格式：`[Bug Class]: [One-line impact]`（不强制要求公式，但要保持具体）
- 严重等级由你设定：Critical/High/Medium/Low/Exceptional
- CVSS 3.1 是标准（较新的项目也接受 CVSS 4.0）
- PoC 视频比单独的截图受重视得多，请用 Loom 录制
- 安全港（safe harbor）：Intigriti 强制执行，测试时可以放心地稍微激进一些

---

## IMMUNEFI 报告模板

```markdown
# [Bug Class] — [Protocol Name] — [Severity]

## Summary

[One paragraph with: root cause, affected function, economic impact, attack cost.
Include numbers where possible: "attacker can drain $X in Y transactions."]

## Vulnerability Details

**Contract:** `VulnerableContract.sol`
**Function:** `claimRedemption()`
**Bug Class:** Accounting State Desynchronization
**Severity:** Critical

### Root Cause

[Exact code snippet showing the vulnerable code with comments]

## Proof of Concept

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
// Foundry PoC — run: forge test --match-test test_exploit -vvvv

contract ExploitTest is Test {
    // ... full working exploit
}
```

## Impact

[Quantified: "Attacker can drain X% of TVL = $Y at current rates.
Requires $Z gas. Attack is repeatable."]

## Recommended Fix

[Specific code change with before/after]
```

---

## CVSS 3.1 快速评分

### 公式
```
CVSS = f(AV, AC, PR, UI, S, C, I, A)
```

### 指标速查

| 指标 | 取值 | 权重 | 适用情形 |
|---|---|---|---|
| **攻击向量 (AV)** | Network | +0.85 | 经由互联网 |
| | Local | +0.55 | 需要本地访问 |
| **攻击复杂度 (AC)** | Low | +0.77 | 可重复 |
| | High | +0.44 | 需要竞争条件/时序 |
| **所需权限 (PR)** | None | +0.85 | 无需登录 |
| | Low | +0.62 | 普通用户账号 |
| | High | +0.27 | 管理员账号 |
| **用户交互 (UI)** | None | +0.85 | 受害者无需操作 |
| | Required | +0.62 | 受害者必须点击 |
| **范围 (S)** | Changed | 较高 | 影响浏览器/操作系统/其他组件 |
| | Unchanged | 较低 | 仅限于本应用 |
| **机密性 (C)** | High | +0.56 | 全部数据泄露 |
| | Low | +0.22 | 部分数据泄露 |
| **完整性 (I)** | High | +0.56 | 可修改任意数据 |
| **可用性 (A)** | High | +0.56 | 导致服务崩溃 |

### 各漏洞类别的典型评分

| 漏洞类型 | 典型 CVSS | 严重等级 |
|---|---|---|
| IDOR（读取 PII） | 6.5 | 中危 |
| IDOR（写入/删除） | 7.5 | 高危 |
| 认证绕过 → 管理员 | 9.8 | 严重 |
| 存储型 XSS（影响任意用户） | 5.4–8.8 | 中危–高危 |
| SQLi（数据窃取） | 8.6 | 高危 |
| SSRF（云元数据） | 9.1 | 严重 |
| 竞争条件（双花） | 7.5 | 高危 |
| GraphQL 认证绕过 | 8.7 | 高危 |
| JWT none 算法 | 9.1 | 严重 |

---

## 严重等级判定指南

### 严重 / Critical（P1）
- 无需交互即可接管任意用户的完整账号
- 远程代码执行
- SQLi 且可导出/修改整个数据库
- 认证绕过进入管理后台
- SSRF 访问云元数据 → 窃取 IAM 凭证

### 高危 / High（P2）
- 大规模 PII 泄露（邮箱、电话、SSN、支付数据）
- 从普通用户提权至管理员
- SSRF 触达内部服务（有数据返回）
- 在敏感功能上对所有用户执行的存储型 XSS
- 支付绕过 / 无上限的资金损失

### 中危 / Medium（P3）
- 针对特定用户非关键数据的 IDOR
- 需要受害者交互的低敏感页面 XSS
- 针对重要但非关键操作的 CSRF
- OTP 速率限制绕过（已证明需要付出努力）

### 低危 / Low（P4）
- 信息泄露（非敏感，无 PII）
- 敏感操作上的点击劫持（附可用 PoC）
- 有限数据上的 CORS

---

## 严重性自评

每回答一个“是”都会提高严重性：
```
1. Exposes PII / health / financial data of other users?        → +1 severity
2. Allows account takeover or privilege escalation?             → +2 severity
3. Requires ZERO user interaction from victim?                  → +1 severity
4. Affects ALL users (not specific condition)?                  → +1 severity
5. Remotely exploitable with no internal network access?        → baseline for High+
```

---

## 降级反驳话术

| 项目方说法 | 反驳依据 |
|---|---|
| “需要认证” | “攻击者只需要一个免费普通账号，无需特殊角色或权限” |
| “影响有限” | “影响 [N] 名用户 / 泄露 [PII 类型] / 面临风险的金额为 $[amount]” |
| “已知问题” | “请给我报告编号，我查过 hacktivity 并没有找到” |
| “这是设计如此” | “请提供说明这是预期行为的文档” |
| “CVSS 偏低” | “CVSS 无法体现业务影响，攻击者可在 [Y] 分钟内窃取 [X]” |
| “无法利用” | “以下是确切响应，显示受害者数据被返回到了攻击者会话” |

---

## 提交前六十秒检查清单

```
[ ] Title follows formula: [Class] in [endpoint] allows [actor] to [impact]
[ ] First sentence states exact impact in plain English
[ ] Steps to Reproduce has exact HTTP request (copy-paste ready)
[ ] Response showing the bug is included (screenshot or JSON body)
[ ] Two test accounts used — not just one account testing itself
[ ] CVSS score calculated and included
[ ] Recommended fix is 1-2 sentences (not a lecture)
[ ] No typos in endpoint paths or parameter names
[ ] Report is < 600 words — triagers skim long reports
[ ] Severity claimed matches impact described — don't overclaim
[ ] Never used "could potentially" or "may allow"
[ ] PoC is reproducible by triager from a fresh state
```

---

## CVSS 4.0 快速参考（较新的项目）

CVSS 4.0 已于 2023 年 11 月取代 CVSS 3.1。部分较新的项目要求使用它。

### 与 CVSS 3.1 的关键差异

| 指标 | CVSS 3.1 | CVSS 4.0 |
|---|---|---|
| 攻击向量 | Network/Adjacent/Local/Physical | 相同 |
| 攻击复杂度 | Low/High | Low/High |
| **新增**：攻击要求 | （不存在） | None/Present（取代部分 PR/UI） |
| 所需权限 | None/Low/High | 相同 |
| 用户交互 | None/Required | None/Passive/Active |
| 范围 | Unchanged/Changed | 已移除 |
| **新增**：子影响指标 | （不存在） | 易受攻击系统/后续系统影响 |

### CVSS 4.0 评分示例

| 发现项 | CVSS 4.0 评分 | 向量 |
|---|---|---|
| 未认证 RCE | 10.0 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H |
| IDOR 读取 PII，需要认证 | 6.9 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N |
| 存储型 XSS，管理员查看 | 8.2 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N |
| SSRF → 云元数据 | 8.7 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:H/SA:N |

### CVSS 4.0 快速计算器
```
Use: https://www.first.org/cvss/calculator/4.0
Key fields:
  VC/VI/VA = Vulnerable System Confidentiality/Integrity/Availability
  SC/SI/SA = Subsequent System (downstream impact)
  AT = None (no special condition) | Present (race/specific config needed)
  UI = None | Passive (victim visits URL) | Active (victim takes explicit action)
```

**实用规则**：如果项目使用 CVSS 4.0 而你不熟悉向量，使用计算器并附上以 `CVSS:4.0/AV:...` 开头的完整字符串。项目方无法质疑合法的向量字符串。

---

## 人性化语气指南

**写给一个具体的人，而不是一套系统：**
- 研判人员很疲惫。第一句话就要说清影响。
- 用“我”而不是“研究人员”，这是你发现的，由你负责
- 段落要短，步骤用要点列表
- 如有需要，用超链接引用相关文档

**升级沟通措辞（当赏金被压价时）：**
```
"This vulnerability does not require any special privileges — only a free account."
"The exposed data includes [PII type], which is subject to GDPR requirements."
"An attacker can automate this with a simple loop — all [N] records in minutes."
"This is exploitable externally without network access to any internal system."
"The impact is equivalent to a full data breach of [feature/data type]."
```

**避免：**
- 研判人员可能不懂的行业术语
- 用五个段落解释什么是 IDOR（他们懂）
- 理论上的利用链（“可以与 X 结合从而……”）
- 被动语态（“观察到……”）
- 留有余地的措辞（“似乎是”“看起来”）

---

## 复现步骤格式（面向研判人员优化）

```markdown
**Setup:**
- Account A (attacker): email=attacker@test.com, ID=111
- Account B (victim): email=victim@test.com, ID=222
- Both created via normal registration — no special access

**Steps:**

1. Log in as Account A
2. Send this request (replace `111` with victim ID `222`):

\```
GET /api/v2/resource/222 HTTP/1.1
Host: target.com
Authorization: Bearer ACCOUNT_A_TOKEN
\```

3. Response contains Account B's private data:

\```json
{"id": 222, "email": "victim@test.com", "name": "Victim User", "address": "..."}
\```

**Expected:** 403 Forbidden
**Actual:** 200 OK with victim's private data
```

---

## 相关技能与组合

- **`triage-validation`** — 当你需要决定是否要写报告时使用。工作流原语：在 `triage-validation` 的 7-Question Gate 通过之前，绝不要打开本技能；未通过闸门的发现项应当被终止，而不是写成报告。
- **`bugcrowd-reporting`** — 当目标是 Bugcrowd 项目时使用。工作流原语：本技能的正文模板是基础，`bugcrowd-reporting` 在其上叠加 VRT 选择、严重性请求段落以及 OOS 条款反驳。
- **`evidence-hygiene`** — 当需要向报告附加 PoC 截图 / HAR 时使用。工作流原语：在“Supporting Materials” / “Proof of Concept”部分引用的每个产物在附加前都要经过 `evidence-hygiene` 对 cookie 和 PII 做打码处理。
- **`redteam-report-template`** — 当评估项目是外部红队评估（不是漏洞赏金）时使用。工作流原语：通过 `bb-methodology` PART 0 确认评估模式；如果是红队，就用 `redteam-report-template` 替换本技能（受众不同、结构不同：Subject / Observations / Description / Impact / Recommendation / PoC）。

---

## 操作者笔记（Claude-BugHunter）

> 在引入的上游基础之上补充的来自实际评估的经验。来自真实授权评估的
> 智慧，以及在本仓库 31+ 个技能领域的实际测试中的 Phase 2 验证。
> 上游方法论覆盖的是 WHAT（做什么）；这一层覆盖的是 WHEN-IT-ACTUALLY-WORKS
> （何时真正有效）和 FAILURE-MODES（失败模式）。

### 标题公式的实战用法

`<asset> | <bug class> | <impact>` — 三个组成部分，不要废话。研判人员大约用三秒钟浏览标题，并据此安排队列顺序。

- 差："Interesting finding on /api/users"
- 差："IDOR vulnerability in API"
- 好："Authenticated IDOR on /api/users/{uid} -> admin email + role disclosure"
- 好："Unauthenticated SSRF on /preview?url= -> AWS metadata 169.254.169.254 reachable"

差的标题最后才被打开，好的标题最先被打开。同一个发现项，队列位置不同、研判日期不同、付款速度也不同。

### 研判人员实际会读什么

面对一份新报告时，他们的阅读顺序是：

1. **标题**（3 秒）
2. **影响 / 摘要的第一段**（15 秒）
3. **curl 命令或 HTTP 请求块**（30 秒）
4. **复现步骤**（仅当前三项已令人信服）
5. **其他所有内容**（仅在后续复查时看）

要以极其严格的方式优化报告顶部。叙事放在中段。被第 3 步说服的研判人员会对剩余内容一路放行；没被第 3 步说服的人根本不会读第五步。

### CVSS 3.1 vs Bugcrowd VRT vs H1 默认严重性

这三种体系约有 30% 的情况会不一致。最常见的落差是：一个 CVSS 7.x（高危）的发现项，在 Bugcrowd 映射为 P4（低危），或在 H1 默认为中危。当平台默认评级低于 CVSS 时：

1. **把严重性请求段落放在正文第一节。** Bugcrowd 认可这种做法。（规范模板见 `bugcrowd-reporting`。）
2. **用 CVSS 向量字符串 + 业务影响来锚定请求，而不是凭感觉。** "CVSS 3.1 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N = 7.5 High because Confidentiality:High applies to cross-tenant data exposure."
3. **引用平台自己的、与你的发现项匹配的 VRT 条目。** 不要与平台对抗，而是顺着它的体系走。

一次授权漏洞赏金评估中，默认 P4 的发现项通过严重性请求段落成功升级到 P3。升级不是自动发生的——你必须在正文第一节里，带着有根据的论证去请求。

### 证据轮换

提交正文中的一切都会被平台永久记录。因此要这样操作：

- 使用专为本次评估创建的临时测试账号。
- 每次提交后轮换 cookie / token（不要重复使用粘贴在报告里的那个 cookie）。
- 切勿把生产环境 cookie、真实用户邮箱或真实 PII 粘贴进报告正文——在 PoC 步骤中打码。
- 管理后台截图：模糊化用户列表，如果地址栏包含 token 也要模糊化。

完整的采集与打码流程见 `evidence-hygiene`。

### 各平台模板的差异

| 平台 | 语气 | 必需结构 | 严重性机制 |
|---|---|---|---|
| HackerOne | 叙述式 | Summary -> Steps -> Impact -> Suggested fix | 研判人员设定，可争议 |
| Bugcrowd | 结构化 | Severity request -> VRT category -> Title -> Body -> Remediation | VRT 默认值 + 手动覆盖段落 |
| Intigriti | 介于两者之间 | Summary -> PoC -> Impact -> Recommendation | 研究人员提议，研判人员确认 |
| Immunefi | PoC 优先 | 可运行的 PoC 代码 -> 演练说明 -> Impact -> Severity | Foundry/Hardhat 代码是主要交付物 |

选错模板风格会让你失去有效性。叙述型的 Bugcrowd 报告会缺少研判人员需要的 VRT 映射；结构化的 H1 报告读起来过于生硬，会招来追问，拖慢付款。

### 报告撰写中最大的单一错误

在没有演示的情况下声称攻击“理论上”可行，或“可以串联到[更大影响]”。Triage-validation 的 Q6（超出技术可行范围的影响）会在验证侧否决这类报告；report-writing 必须在撰写侧与之保持一致。

两条可行路径：

1. **端到端展示具体影响。** 在测试账号上捕获整个链条。粘贴完整的请求/响应序列。完成。
2. **将严重性声明降级到与实际演示相符。** “/api/users/{uid} 上读取邮箱 + 角色的 IDOR”是真实可报的；在演示接管之前，“IDOR 可串联至潜在的账号接管”不是。

二选一。绝不要用 "could potentially" 或 "may allow" 来折中——这些措辞是研判人员判定报告为理论空谈的信号，而理论化的报告只会得到 N/A。
- **`bb-methodology`** — 当 Phase 5 的报告撰写步骤开始时使用。工作流原语：Phase 5 调用 `/report`，其加载本技能以获取平台特定模板（H1 / Bugcrowd / Intigriti / Immunefi）。
