---
name: hunt-fintech-graphql
description: "Hunt fintech-specific GraphQL vulnerabilities: money-movement mutations (transfers, redemptions, withdrawals, card top-ups), ledger/balance/portfolio query IDOR, decimal-precision and rounding abuse, idempotency-key bypass enabling double-spend, KYC/PII field-level authorization gaps, and admin-override mutations reachable via mass assignment. Distinct from hunt-graphql, which owns generic GraphQL discovery and IDOR/mutation methodology — this skill owns the delta introduced when a GraphQL layer sits in front of a ledger, wallet, payments, banking, brokerage, or lending backend, where a resolver bug moves real money instead of just leaking data. Use when hunting a fintech, banking, payments, wallet, neobank, brokerage, or lending target that exposes a GraphQL API, or when a schema/response includes balance, transfer, ledger, redeem, quote, KYC, or account-linking fields."
sources: owasp_api_top10_2023, public_research
report_count: 0
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-fintech-graphql/SKILL.md](../../../../skills/hunt-fintech-graphql/SKILL.md)

## 为什么金融科技 GraphQL 是不同风险等级

通用 GraphQL 漏洞（IDOR、批量赋值（mass assignment）、内省、批量请求滥用 — 见 `hunt-graphql`）在此仍然适用，但影响范围完全改变：SaaS 应用中的 resolver 漏洞泄露数据，而账本变更（ledger mutation）中的同类漏洞**转移资金**。三项特性使金融科技 GraphQL 后端成为独特的挖掘面：

- **资金变动类变更几乎总是双式记账账本之上的 resolver。** 单个 GraphQL 变更（`transferFunds`、`redeemRewards`、`withdrawToBank`）可触发多次账本写入（借方 + 贷方 + 手续费），这些写入必须是原子的。GraphQL 灵活的输入形态和别名批量（alias batching）使其很容易让这些写入失同步。
- **小数是攻击者可控的输入，而非显示格式。** 金额、汇率、利息和奖励积分通常以 GraphQL 标量（`Float`、`String`、自定义 `Decimal`/`Money` 标量）传入。resolver 如何解析和舍入该值本身就是一个可利用面 — 这在非金融 GraphQL API 中几乎不存在。
- **KYC/PII 字段与常规账户字段位于同一类型中。** `User` 或 `Account` 类型常将 `ssnLast4`、`routingNumber`、`kycStatus`、`governmentIdUrl` 或 `linkedBankAccount` 与 `displayName`、`email` 并列暴露 — 在一个被模式中到处使用的类型上漏掉一处字段级授权检查，就会扩散到所有触及它的查询。

---

## 攻击面信号

**URL / 模式命名模式（补充 `hunt-graphql` 的通用 `/graphql` 列表）：**

```
/graphql/ledger
/graphql/payments
/api/wallet/graphql
/internal/ledger-graphql
/banking/graphql
```

**值得在模式内省或 JS bundle 中 grep 的字段/类型名：**

```
balance, availableBalance, pendingBalance, ledgerEntry, ledgerEntries
transferFunds, withdraw, redeem, topUp, reverseTransaction, adjustBalance
kycStatus, ssnLast4, routingNumber, accountNumber, governmentIdUrl
quoteExchangeRate, interestAccrued, rewardsPoints, portfolioValue
idempotencyKey, clientMutationId
```

**该垂直领域特有的技术栈线索：**

- 内部 GraphQL 网关后封装 Plaid/Stripe/Dwolla/Marqeta（`bankLink`、`plaidLinkToken` 变更）
- 带专用 `ledger` 或 `payments` 子图的 Apollo Federation — 检查该子图自身的内省是否可直接访问，从而绕过网关裁剪后的模式
- 模式中的自定义 `Money`/`Decimal`/`BigDecimal` GraphQL 标量（`scalar Money`）— 该标量的解析器值得直接 fuzz

先运行 `hunt-graphql` 的发现 + 内省方法论获取模式；下文一切假设你已有（或已部分枚举）带资金变动类型的模式。

---

## 分步挖掘方法论

1. **映射每一个直接或作为副作用触及余额的变更。** 不只是 `transfer*`/`withdraw*` — 还有 `redeemRewards`、`applyCoupon`、`upgradeTier`、`closeAccount`（常退还余额）、`disputeTransaction`（常临时贷记）。

2. **对每个资金变动变更，识别账本写入形态。** 一次变更调用产生一条账本条目还是多条（借方发送方、贷方接收方、手续费条目）？多条写入才是值得竞态的 — 见第 4 阶段。

3. **测试幂等键（idempotency-key）处理。** 连续一次和延迟一次发送相同变更（相同 `idempotencyKey` / `clientMutationId`）两次。第二次调用仍发生账本写入意味着幂等性未在服务端强制执行 — 重放 = 重复执行。

4. **在每个接受金额的参数上测试小数/精度边界情况** — 见 Payload 部分。确认服务端舍入与客户端显示的舍入一致；不匹配可直接变现。

5. **在账户/投资组合节点 ID 上探测跨账户 IDOR**，与 `hunt-idor`/`hunt-graphql` 相同，但具体测试 `transferFunds` 风格的变更是否验证**源账户属于已认证调用者** — 而不仅仅是验证*存在*某个具有该 ID 的账户。这是金融科技特有的 IDOR：借记*源*的授权在*贷*记*目标*的授权正确实现时很容易被遗忘（向任意账户贷记在开发者看来"看起来安全"；借记显然不安全，所以会被检查 — 但有时只检查了一个方向）。

6. **检查 KYC/PII 字段的字段级授权**：从每个返回共享 `User`/`Account` 类型的上下文查询它 — 而不只是个人资料页面。嵌套 `counterparty { ssnLast4 }` 的 `transaction` 类型是常见的漏检之处，因为开发者对顶层 `transaction` 查询做了授权，却没有重新检查嵌套 `counterparty` 的字段访问。

7. **寻找可通过批量赋值到达的管理层变更**，而不只是缺失授权检查 — 例如输入对象带有客户端可设置的 `status` 或 `override` 字段，普通用户的变更本不应暴露它，但 resolver 仍然接受（`updateTransaction(input: {id, status: "COMPLETED", amount: "..."})`）。

8. **测试货币参数一致性。** 发出 UI 绝不会生成的 `sourceCurrency`/`targetCurrency` 不匹配组合的转账/报价变更（例如带货币转换的自转账），检查 resolver 的外汇汇率查询与账本写入是否使用相同汇率 — 这里的 TOCTOU 窗口就是直接的套利漏洞。

9. **将别名批量与资金变动变更结合**测试双花 — 一旦别名批量单独确认 resolver 未按账户串行化写入，见 `hunt-race-condition` 了解并行 HTTP 升级路径。

---

## Payload 与检测模式

**幂等键重放测试：**

```graphql
mutation {
  transferFunds(input: {
    idempotencyKey: "test-key-001"
    sourceAccountId: "acc_1"
    destAccountId: "acc_2"
    amount: "10.00"
  }) { transactionId status }
}
```

用完全相同的 `idempotencyKey` 发送两次。两个成功且不同的 `transactionId` 值 = 幂等性未强制执行。

**小数精度/舍入探测：**

```graphql
mutation { transferFunds(input: {sourceAccountId:"acc_1", destAccountId:"acc_2", amount: "0.001"}) { transactionId } }
mutation { transferFunds(input: {sourceAccountId:"acc_1", destAccountId:"acc_2", amount: "9999999999999999.99"}) { transactionId } }
mutation { transferFunds(input: {sourceAccountId:"acc_1", destAccountId:"acc_2", amount: "1e2"}) { transactionId } }
mutation { transferFunds(input: {sourceAccountId:"acc_1", destAccountId:"acc_2", amount: "-50.00"}) { transactionId } }
```

亚分金额测试截断与舍入的处理（重复 N 次以累积舍入误差余额漂移）；科学计数法和超大数值测试 `Money`/`Decimal` 标量解析器是否回退到原生 float/int 并出现溢出或精度损失行为；负金额测试 resolver 是在服务端假设符号还是信任客户端的符号。

**别名批量双花探测（升级到并行 HTTP 前先确认）：**

```graphql
mutation {
  r1: redeemRewards(input: {rewardId: "rwd_1", accountId: "acc_1"}) { success }
  r2: redeemRewards(input: {rewardId: "rwd_1", accountId: "acc_1"}) { success }
  r3: redeemRewards(input: {rewardId: "rwd_1", accountId: "acc_1"}) { success }
}
```

如果针对单次使用奖励/优惠券有多个别名成功，说明 resolver 未在批量请求内按账户/按资源串行化写入 — 见 `hunt-race-condition` 了解如何将其与并行 HTTP POST 结合以确认真实双花影响。

**源账户授权探测（非对称 IDOR 检查）：**

```graphql
mutation {
  transferFunds(input: {
    sourceAccountId: "VICTIM_ACCOUNT_ID"
    destAccountId: "ATTACKER_CONTROLLED_ACCOUNT_ID"
    amount: "1.00"
  }) { transactionId status }
}
```

以攻击者自己的会话/令牌运行。成功 = resolver 验证了目标是攻击者控制的（显然必需），但从未验证源属于调用者。

**嵌套字段级 PII 探测：**

```graphql
query {
  transaction(id: "txn_123") {
    amount
    counterparty { displayName ssnLast4 routingNumber kycStatus }
  }
}
```

以与对手方除共享交易外无任何关系的用户身份查询；即使顶层 `transaction` 查询正确限定了交易本身，嵌套 PII 字段的成功就是发现项。

**管理形态输入字段上的批量赋值探测：**

```graphql
mutation {
  updateTransaction(input: {id: "txn_123", status: "COMPLETED", amount: "0.01"}) { id status }
}
```

以非管理员用户身份向客户端 UI 从未暴露这些字段的变更发送；仍然接受它们的模式就是把批量赋值施加到账本状态上。

---

## 常见根本原因

1. **仅在客户端进行金额/手续费验证。** UI 计算并显示正确金额；resolver 信任 GraphQL 客户端实际发送的任何内容，因为"应用总是发送正确的值"。
2. **非原子多条目账本写入。** 借方、贷方和手续费条目作为独立的顺序语句写入，而不是在单个事务/锁内 — 由此产生的竞态窗口正是别名批量 + 并行 HTTP 所利用的。
3. **`Money`/`Decimal` 标量在边缘输入（科学计数法、超大字符串）下回退到原生 float 解析**，将浮点舍入误差重新引入本应保证定点精度的系统。
4. **幂等键被存储但从未在执行写入前检查** — 该键仅用于支持/调试日志记录，而非去重闸门。
5. **字段级授权按顶层查询实现，而非按类型实现。** `User`/`Account` 类型的敏感字段在直接查询时受保护（`me { ssnLast4 }`），但在同一类型嵌套返回于不相关查询中时不受保护（`transaction { counterparty {...} }`）。
6. **缺少源账户所有权检查而存在目标账户存在性检查** — 见方法论第 5 步。借记看起来危险所以会被审查；"该账户是否属于调用者"的检查悄悄只应用于贷方。
7. **管理/内部变更复用了与公共变更相同的输入类型**，只是多了额外可选字段 — resolver 层没有任何逻辑为非管理员调用者剥离这些字段。

---

## Gate 0 验证

资金变动发现项需要比普通 GraphQL IDOR 更严格的门槛 — "查询返回了别人的余额"是真实影响；"我发送了畸形金额并得到 400"则不是。

1. **是否确实发生了账本写入，你能展示吗？** 查询前和查询后的账户余额 — 状态变化（而不只是 `200`/成功响应体）才是证据。
2. **该胜利是确定性的，而非时序偶发？** 对于竞态/双花发现，从干净状态复现两次。如果只在特定负载条件下生效，请如实记录时间窗口，而不要声称保证可利用。
3. **该发现是否转移了攻击者原本没有的价值，或泄露了他们本不应看到的数据** — 而不只是"变更接受了意外输入类型且 API 返回了错误消息"。一个畸形 `Money` 标量导致泄露堆栈跟踪的冗长 GraphQL 错误，属于 `hunt-source-leak` 类发现，而非金融科技逻辑类 — 不要在报告中混淆两者。

---

## 相关技能与链

- **`hunt-graphql`** — 通用 GraphQL 发现、内省绕过、节点 ID IDOR 和别名批量机制的父技能。先加载此技能；`hunt-fintech-graphql` 假设该方法论并只增加资金变动特有的增量。
- **`hunt-business-logic`** — 优惠券/奖励重复兑换及其他逻辑缺陷模式可直接泛化到这里的 `redeemRewards`/`applyCoupon` 风格变更。
- **`hunt-race-condition`** — 一旦别名批量单独确认资金变动变更不串行化写入，便是升级路径：与并行 HTTP / 单包攻击结合，形成确定性的双花 PoC。
- **`hunt-api-misconfig`** — 批量赋值与 JWT 声明篡改模式直接适用于普通用户可达的管理形态 GraphQL 输入对象。
- **`hunt-idor`** — 源账户对目标账户的非对称授权模式（第 5 步）是一般变更参数 IDOR 类的金融科技特有实例。
- **`evidence-hygiene`** — 余额截图和账本条目 PoC 需要与任何其他捕获相同的 cookie/PII 脱敏纪律，并且注意绝不逐字包含来自真实金融账户的真实账号/余额。
- **`triage-validation`** — 起草前应用上面的 Gate 0；金融科技项目的研判团队会立即否决任何没有展示账本状态变化的项。
