---
name: hunt-captcha-bypass
description: "Hunt CAPTCHA Bypass — 6 distinct patterns: (1) CAPTCHA field simply omitted from the request (server-side validation absent), (2) CAPTCHA token replayed from a solved challenge (no single-use enforcement), (3) CAPTCHA response accepted on a different endpoint than it was solved on (no binding to action/session), (4) static or predictable CAPTCHA values accepted (e.g. '0', 'null', empty string), (5) audio/accessibility CAPTCHA trivially solvable programmatically, (6) CAPTCHA only enforced after N failures (first N requests bypass it). Detection: intercept a successful form submission, remove the CAPTCHA field entirely, replay — if it still succeeds, server-side validation is absent. Medium severity standalone; High when it removes the only rate-limit gate protecting a login, registration, or payment endpoint."
sources: public_research, operator_experience
report_count: 6
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-captcha-bypass/SKILL.md](../../../../skills/hunt-captcha-bypass/SKILL.md)

## 自主测试优先级

**最快的测试：干脆完全省略 CAPTCHA 字段。大多数 CAPTCHA 绕过漏洞都只是客户端验证。**

**模式 1 — 省略 CAPTCHA 字段（最常见、最易自动化）：**

1. GET 会显示 CAPTCHA 的表单/端点，以了解其字段名（通常是 `g-recaptcha-response`、`captcha`、`captcha_token`、`captcha_answer`、`h-captcha-response`）
2. POST 该表单，带上除 CAPTCHA 字段外的所有字段
3. 如果操作成功（200、重定向或“success”消息）→ 服务端没有 CAPTCHA 验证
4. 证明：状态变更操作在没有有效 CAPTCHA 字段的情况下完成（与包含该字段的基线请求对比）

**模式 2 — 空或 null 的 CAPTCHA 值：**
不省略字段，而是用空字符串、`null`、`0` 或 `undefined` 包含它：

```
captcha=&email=test@example.com&password=test123
```

有些应用验证字段是否存在，但不验证内容。

**模式 3 — 重放之前解出的 CAPTCHA token：**

1. 完成一次合法的 CAPTCHA 挑战并捕获 `g-recaptcha-response` token
2. 立即用相同的 token 值提交第二个请求
3. 如果第二次提交也成功 → token 不是一次性的（重放攻击）
4. 重放的 token 可以在多个自动化请求间共享

**模式 4 — 在相似端点上不带 CAPTCHA 测试：**
有些应用在注册表单上加了 CAPTCHA，但忘了密码重置、API 端点或移动端 API 路径（`/api/register` vs `/register`）。尝试通过 API 路径执行同一操作，不带任何 CAPTCHA 字段。

**模式 5 — 以速率/吞吐量为门槛的“证明你是自动化程序”挑战：**
有些应用把 CAPTCHA“绕过”定义为简单地超过人类合理能维持的速率——例如“在 T 秒内提交 N 次”——由某个中间件检查，该中间件统计的是到达该路由的请求，而不是成功结果。垃圾数据/占位 payload 与有效 payload 一样能满足它，因为无论请求自身的验证是否通过，计数器都会递增。

**时序提示（滑动窗口计数器）：** 不要一次一个请求地解决这个问题——顺序节奏（每个请求之间间隔数秒）在结构上不可能在很短的滑动窗口内落入 N 个请求，而串行发出更多请求也无法解决它。典型的失败模式是：在约 250 秒内分散发出 12 个请求，而检查要求约 20 秒内约 10 个请求。相反，要**并发**发出请求（例如单次请求调用上的 `"concurrency": N`，或你的工具提供的任何并行请求原语，N >= 所需数量），让它们同时到达，从而轻松满足滑动窗口。先检查端点自身的必填字段验证（例如不能为 null 的 `rating` 字段），让并发 payload 至少格式正确，足以到达计数中间件，即使其他字段（如 CAPTCHA 答案本身）是错误的或被重用的。

**在自动化测试中应跳过什么：** 以程序方式解出真正的 reCAPTCHA/hCaptcha（OCR、音频绕过）需要外部服务。只有当模式 1-4 失败且测试预算允许时才尝试。

**证明：** 任何在没有有效 CAPTCHA token 的情况下完成的状态变更操作（账户被创建、登录成功、表单被提交）都证实了绕过。

---

## 本技能涵盖的漏洞类别

### 1. 仅客户端验证 CAPTCHA

JavaScript 在 CAPTCHA 解出之前隐藏/禁用提交按钮，但服务端从不检查 CAPTCHA token。直接调用 API 会完全绕过 UI 闸门。

### 2. CAPTCHA 未绑定到会话或操作

为登录解出的 token 在注册端点（或任何其他端点）上被接受。服务端验证“这是真正的 CAPTCHA 解吗？”，但不验证“这是针对这次操作的正确答案吗？”。

### 3. 未强制一次性使用

CAPTCHA token（尤其是 reCAPTCHA v2）本应在使用一次后即被消费。如果服务端在验证后不吊销它们，一个人类解出的 token 就会变成可用于多次请求的可重用 token。

### 4. 响应式添加 CAPTCHA（仅在 N 次失败之后）

有些应用只在 3-5 次登录失败尝试后才显示 CAPTCHA。低于该阈值时不要求 CAPTCHA → 攻击者可以通过在尝试之间重置状态，对每个账户无限进行 N-1 次尝试。

### 5. 静态或可预测的 CAPTCHA

数学 CAPTCHA（`3 + 4 = ?`）、简单的图像 CAPTCHA，或答案集有限的文本 CAPTCHA 可以被自动化。这些是自定义 CAPTCHA 实现，不是 Google/hCaptcha。

---

## 影响链

CAPTCHA 绕过单独存在：**Medium**（使受速率限制的操作可以自动化）

CAPTCHA 绕过 + 登录端点 = **暴力破解闸门被移除** → 与 `hunt-brute-force` 组成攻击链 → High/Critical

CAPTCHA 绕过 + 注册端点 = **账户养殖（account farming）** → 滥用、垃圾信息、资源耗尽

CAPTCHA 绕过 + 密码重置 = **token 泛滥** → 与 `hunt-forgot-password` 组成攻击链

---

## 相关技能

- **`hunt-brute-force`** — CAPTCHA 通常是唯一的速率限制闸门；绕过它解锁暴力破解
- **`hunt-forgot-password`** — 重置端点有时仅由 CAPTCHA 保护
- **`hunt-race-condition`** — 在 CAPTCHA 验证窗口上竞态（在 token 被吊销之前提交）
