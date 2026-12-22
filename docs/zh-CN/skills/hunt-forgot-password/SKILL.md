---
name: hunt-forgot-password
description: "Hunt Forgot Password / Account Recovery Authentication Flaws — 5 distinct patterns: (1) username enumeration via different responses for valid vs invalid email, (2) reset token exposed directly in the API response body, (3) reset token not invalidated after use (replay), (4) password reset link works from a different IP/browser (no binding), (5) no rate limit on the reset request endpoint. These are the standalone recovery-flow broken-auth primitives — distinct from reset-email host-header poisoning (hunt-host-header) and the full ATO chain (hunt-ato owns password-reset as an ATO path; prove the primitive here, chain it there). Detection: trace the full forgot-password flow from request to token to use; check response diffs between valid/invalid emails; test token replay after consumption. Medium to High (enumeration=Medium, token-reuse=High, account-takeover=Critical when chained to known-email)."
sources: hackerone_public, public_research
report_count: 6
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-forgot-password/SKILL.md](../../../../skills/hunt-forgot-password/SKILL.md)

## 自主测试优先级

**从用户名枚举开始，这是最快的突破口，并决定其余测试能否进行。**

**模式 1 — 用户名枚举（有效与无效邮箱的响应差异）：**

1. 向忘记密码端点 POST 一个明显无效的邮箱（例如 `nonexistent@fakedomain12345.com`），记录响应体、状态码和长度
2. 使用一个你已知存在的邮箱 POST（或尝试常见模式，如 `admin@target.com`、`test@target.com`、`user@target.com`）
3. 比较响应：消息不同（“邮件已发送” vs “未找到邮箱”）、HTTP 状态不同，或响应体长度有显著差异 = 用户名枚举确认
4. 证明：当两个响应（基线 vs 探测）在消息文本、状态码或响应体长度上存在可测量的差异时，即确认枚举

**模式 2 — 重置令牌暴露在 API 响应中：**
某些 API 会直接在响应体中返回重置令牌（而不仅仅通过邮件发送）。向忘记密码端点发送 POST，并在 JSON/HTML 响应中查找令牌、链接或验证码。如果出现一个可用于重置密码的令牌，那就是直接的账户接管向量。

**模式 3 — 重置令牌重放（使用后再次复用）：**

1. 完成一次完整的密码重置流程：请求令牌 → 使用令牌重置密码
2. 立即再次向 reset-password 端点提交同一个令牌
3. 如果第二次提交返回 200 或 “success” → 令牌在使用后未被失效化

**模式 4 — 重置请求无速率限制：**
使用同一邮箱快速向忘记密码端点提交 10-20 次。如果全部成功且没有 429、锁定或 CAPTCHA → 无速率限制（可进行枚举 + 令牌洪泛）。

**Content-type：** 忘记密码端点通常是基于 JSON 的 REST API。只有当端点属于传统 HTML 表单时，才使用 `application/x-www-form-urlencoded`（检查登录页的 HTML 以确定表单编码）。

**证明：** 用户名枚举 = 可测量的响应差异（响应体/状态/长度）。令牌暴露 = 响应体中出现令牌。令牌重放 = 已消费的令牌第二次成功使用。

---

## 本技能涉及的漏洞类别

### 1. 通过密码重置进行用户名枚举

有效账户与无效账户返回不同错误消息，可在未经认证的情况下泄露用户列表。即使只是时间差异（快速的“未找到用户” vs 较慢的“邮件已入队”）也算。

高价值目标：管理员账户、员工邮箱模式、由用户名派生的 API 密钥。

### 2. 弱/可预测的重置令牌

由时间戳、用户名或顺序 ID 派生的重置令牌可被暴力破解：

- `base64(email + timestamp)` — 可解码
- 4-6 位数字验证码 — 10K 次猜测，在无速率限制下很容易可行
- 顺序的 `token=1234`、`token=1235` — 极易枚举

### 3. 令牌未绑定到会话或 IP

大多数应用生成令牌、通过邮件发送，并接受来自任何浏览器的令牌。真正绑定的令牌应仅在相同 IP 下有效，或要求原始会话 cookie。如果两者都未强制 → 转发链接 = 账户接管。

**通过 `Referer` / 第三方资源泄露令牌。** 当令牌位于重置页面 URL（`/reset?token=…`）中，且该页面加载任何跨源资源（分析脚本、广告、字体、CDN 图片）时，完整 URL（包括令牌）会通过 `Referer` 头发送给该第三方。检查重置页面的出站请求：如果令牌出现在任何跨源 `Referer` 中，无需访问受害者的收件箱即可收集。同样可通过配置错误的 `<meta name=referrer>` 或受害者从重置页面点击的外链泄露。已披露的令牌泄露→ATO 类别：<https://hackerone.com/reports/173551>。

### 4. 重置链接不会过期

常见最佳实践：重置令牌在约 15–60 分钟内过期（没有硬性 RFC 规定确切值；OWASP 建议采用短且一次性的生命周期）。如果 24 小时前的令牌仍然有效 → 存在被钓鱼攻击利用的持久化风险。

### 5. 重置端点无速率限制

不受限的重置端点可导致：

- 邮件洪泛（针对受害者收件箱的 DoS）
- 当令牌空间较小时进行令牌暴力破解
- 大规模用户名枚举

---

## 相关技能

- **`hunt-ato`** — 负责账户接管链条（CHAIN）（密码重置是其第 1 条路径）。本技能发现/证明恢复流程的基础原语；交接给 hunt-ato 以组装完整接管链。
- **`hunt-cache-poison`** — 重置邮件生成期间的 host header 注入（不同漏洞，相同流程）
- **`hunt-brute-force`** — 速率限制测试模式同样适用于重置端点
- **`hunt-auth-bypass`** — 如果重置流程可被完全跳过（使用空/null 令牌访问 `/reset-password?token=`）
- **`hunt-mfa-bypass`** — 如果重置后要求 MFA，则在该处测试绕过
