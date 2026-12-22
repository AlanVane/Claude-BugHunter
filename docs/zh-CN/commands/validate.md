---
name: validate
description: "Validate a finding — runs 7-Question Gate + 4-gate checklist. Kills weak findings before report writing. Prevents N/A submissions that hurt validity ratio. Usage: /validate"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/validate.md](../../../commands/validate.md)

# /validate

在编写报告之前对当前发现项运行完整验证。

## 本命令的作用

1. 运行 7-Question Gate（任何一个错误答案 = 放弃）
2. 对照始终拒绝列表进行检查
3. 运行 4 个提交前闸门
4. 输出：PASS（编写报告）或 KILL（继续前进）

## 用法

```
/validate
```

在提示时描述该发现项。包括：

- 端点
- 漏洞类别
- PoC 展示的内容
- 目标项目

## 7-Question Gate

逐一回答。**一个**错误答案 = 停止。

### Q1：我能否现在逐步演示它？

写出以下内容：

```
1. Setup:   I need [own account / another user's ID / no account]
2. Request: [exact HTTP method, URL, headers, body]
3. Result:  Response shows [exact data / action completed]
4. Impact:  Real consequence is [account takeover / PII exposed / money stolen]
5. Cost:    Time: [X min], Capital: [$0 / $X]
```

如果步骤 2 是“我需要多看看代码”→ 放弃它。

### Q2：该项目接受这种影响吗？

检查项目范围页面。你的漏洞类别是否在列表中？是否被排除？

### Q3：受影响的资产在范围内吗？

确切域名在范围内吗？不是 staging/dev 吗？不是第三方服务吗？

### Q4：它是否需要攻击者无法获得的管理员或特权访问？

“管理员可以做 X”→ 放弃它。
“普通用户可以做只有管理员才该做的 X”→ 有效。

### Q5：这是已知或已记录的行为吗？

搜索已公开披露报告 + 变更日志 + API 文档。

### Q6：你能否证明超出“技术上可行”的影响？

- XSS → 外带请求中展示实际 cookie 值，而不只是 alert()
- SSRF → 来自内部服务的响应体，而不只是 DNS 回调
- IDOR → 响应中实际的其他用户私有数据，而不只是 200 状态码

### Q7：它是否在永不提交列表上？

```
Missing headers, GraphQL introspection alone, clickjacking without PoC,
self-XSS, open redirect alone, SSRF DNS-only, logout CSRF, banner disclosure,
rate limit on non-critical forms, missing cookie flags alone...
```

如果是 → 放弃它，除非你有利用链。

## 检查：是否有条件有效？

如果它在永不提交列表上，你能串联它吗？

| 你拥有的         | 可用串联？                  |
| ---------------- | --------------------------- |
| 开放重定向       | + OAuth 授权码窃取 → ATO？  |
| SSRF 仅 DNS      | + 内部服务数据？            |
| 点击劫持         | + 敏感操作 + PoC？          |
| CORS 通配符      | + 携带凭据的数据窃取？      |
| 提示注入         | + IDOR → 其他用户的数据？   |

如果没有可利用链 → 放弃它。如果利用链已确认 → 一并报告两者。

## 4 个闸门——全部必须通过

**Gate 0（30 秒）：**

```
[ ] Confirmed with real HTTP requests (not just code reading)
[ ] In scope (checked program page)
[ ] Reproducible from scratch
[ ] Evidence captured
```

**Gate 1——影响（2 分钟）：**

```
[ ] Can answer "What does attacker walk away with?"
[ ] More than "sees non-sensitive data"
[ ] Real victim exists
[ ] No unlikely preconditions
```

**Gate 2——去重（5 分钟）：**

```
[ ] Searched HackerOne Hacktivity for endpoint + bug class
[ ] Searched GitHub issues
[ ] Read 5 most recent disclosed reports
[ ] Not in changelog as known issue
```

**Gate 3——报告质量（10 分钟）：**

```
[ ] Title formula: [Class] in [Endpoint] allows [actor] to [impact]
[ ] Steps have exact HTTP request
[ ] Evidence shows actual impact
[ ] CVSS calculated
[ ] Fix: 1-2 concrete sentences
```

## 输出

**PASS：** “全部 7 个问题通过。全部 4 个闸门通过。继续执行 /report。”

**KILL：** “Q[N] 未通过，因为 [reason]。放弃此发现项。原因：[explanation]。继续前进。”

**DOWNGRADE：** “Q6 仅展示技术可行性。从 High 降级为 Medium。需要展示 PoC 中的实际数据外带。”
