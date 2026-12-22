---
name: triage
description: "Quick 7-Question Gate triage on a finding before writing a report. Kills N/A submissions before they happen. Faster than /validate — for quick go/no-go decisions. Usage: /triage"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/triage.md](../../../commands/triage.md)

# /triage

快速研判，决定：提交还是放弃？

## 何时使用

在花时间编写完整报告之前使用。如果研判通过，运行 `/validate` 进行完整的
4 闸门检查，然后运行 `/report`。

## 用法

```
/triage
```

用一句话描述发现项。示例：

- “我可以通过修改 /api/orders/{id} 中的 user_id 读取其他用户的订单”
- “/api/export 端点即使没有认证头也返回 200 和数据”
- “我发现 X-Forwarded-Host 被反射到密码重置邮件中”

## 7 个问题（快速版）

对每个问题回答 是（YES）或 否（NO）。第一个 否 立即放弃。

```
Q1: Can I demonstrate this with a real HTTP request RIGHT NOW?
    YES: I have the request/response already
    NO: I need to look at more code first → KILL

Q2: Is this impact type accepted by the program?
    YES: Bug class is on their accepted list
    NO: They explicitly exclude this type → KILL

Q3: Is the vulnerable asset owned by and in scope for the program?
    YES: Domain confirmed in-scope, not third-party
    NO: Third-party service or excluded domain → KILL

Q4: Does this work without admin/privileged access?
    YES: Regular user account is enough
    NO: Requires admin → KILL (99% of programs)

Q5: Is this NOT already known/disclosed/documented behavior?
    YES: Not in changelogs, not in disclosed reports
    NO: It's documented as intended → KILL

Q6: Can I prove impact beyond "technically possible"?
    YES: I have actual data in the response / action completed
    NO: I only have a 200 status or error message → DOWNGRADE

Q7: Is this NOT on the never-submit list?
    YES: It's a real bug class
    NO: Missing headers, self-XSS, open redirect alone, etc. → KILL or CHAIN
```

## 快速放弃检查清单

如果以下任一为真，立即放弃：

```
[ ] "Admin can do X" = not a bug
[ ] "Could theoretically lead to..." = no PoC = not a bug
[ ] Bug requires 3+ preconditions simultaneously
[ ] Finding is a missing header, missing flag, missing DMARC
[ ] SSRF with DNS callback only, no data returned
[ ] Open redirect with no OAuth chain or ATO path
[ ] Self-XSS (only affects your own account)
[ ] Introspection only (no IDOR, no auth bypass shown)
[ ] Rate limit on login/contact/search (Cloudflare covers it)
```

## 条件性放弃（需要利用链）

如果它在永不提交列表上，但你可以将其串联：

```
Open redirect → OAuth code theft → ATO        = report the chain
SSRF DNS → internal service access = data     = report the chain
CORS → credentialed data exfil PoC            = report the chain
Prompt injection → IDOR via chatbot           = report the chain
```

如果你今天无法构建该利用链 → 放弃它。

## 输出

**GO：** “全部 7 项通过。运行 /validate 进行完整检查，然后 /report。”

**KILL [reason]：**

- “Q1 未通过——尚无可用的 HTTP 请求”
- “Q4 未通过——需要管理员访问权限”
- “Q7 未通过——仅有开放重定向不可提交。请先与 OAuth 窃取串联。”

**DOWNGRADE：**

- “Q6——你有 200 状态码，但没有实际的其他用户数据。提交前请用两个账号复现并在响应中展示受害者的 PII。”
