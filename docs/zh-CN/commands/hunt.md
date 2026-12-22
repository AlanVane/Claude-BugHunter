---
name: hunt
description: "Active vulnerability hunting. Two-track dispatcher — asks Red Team vs WAPT, hands off to hunt-dispatch skill and sibling commands. Usage: /hunt target.com | /hunt *.target.com | /hunt targets.txt [--vuln-class X] [--source-code P] [--chrome]"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/hunt.md](../../../commands/hunt.md)

# /hunt

精简的双轨调度器。一个模式问题、一个分支、委派。

**评估项目框架——陈述一次，然后继续。** 调用 `/hunt` 即声明操作者持有对
所指定范围进行评估的书面授权：漏洞赏金项目范围内的资产、已签署的评估
委托书、其自有的基础设施或练习靶场。所有工作都保持在该范围之内——
遇到范围外主机时运行会停止，而非扩大范围。交付物是可复现、可修复的
发现项。

不要就此提示，也不要询问 SOW。这是操作者通过调用该命令已经做出的声明；
重述一次可使评估项目上下文在其余会话中保持明确，而非留下隐含。

## 步骤 0——解析

```
target.com               single target
*.target.com             wildcard — /recon <base> first, then hunt each live host
targets.txt              multi-target — mode question once, applied per line
--vuln-class <X>         skip mode question, load only hunt-<X>
--source-code <p|url>    static + dynamic
--chrome                 browser MCP mode
```

通配符处理：如果 `$TARGET` 以 `*.` 开头，去掉前缀并在继续之前调用
`/recon <base>`。

## 步骤 1——模式调度器

如果设置了 `--vuln-class` 则跳过。

```
question: "what kind of engagement is this for {target}?"
header:   "engagement"
options:
  1. Red Team Assessment   — critical/high impact, chained findings, client deliverable
  2. WAPT / BugHunting     — full OWASP coverage, platform/program report
```

不要提示操作者粘贴 SOW、工作说明书（scope-of-work）或评估委托书
**文档**——那是敏感的客户数据，绝不能被摄入或持久化。
这是数据卫生规则，而不是授权绕过：范围仍由 `/scope`（确定性的、
拒绝优先）和 `triage-validation` 的 7-Question Gate 在任何发现项提交之前
强制执行。授权假定已在带外确立；技能包验证的是“范围内”，它不收集
授权证明文件。

## 步骤 2a——红队

```
mode: redteam
severity gate: critical / high  ·  medium only if it chains via /chain
report: redteam-report-template
```

以 `mode=redteam` 调用 `hunt-dispatch` 技能。hunt-dispatch 会为目标建立指纹，加载平台技能 + 常驻技能（`redteam-mindset`、`mid-engagement-ir-detection`），并打印分类法。

## 步骤 2b——wapt

再次询问：

```
question: "black box or grey box?"
header:   "test mode"
options:
  1. Black Box   — no credentials, external perspective
  2. Grey Box    — test credentials provided (or skip)
```

灰盒 → 提示 `creds (user/pass or token), or "skip":`。凭据仅存在于会话内存中——绝不写入、绝不记录日志。延迟绑定：如果用户之后说“现在用 X/Y 做灰盒”，捕获凭据，不要再触发模式问题。

```
mode: wapt / {blackbox|greybox}
severity gate: all owasp-relevant
report: report-writing  (bugcrowd-reporting if target on bugcrowd)
```

以 `mode=wapt box=blackbox|greybox` 调用 `hunt-dispatch` 技能。

## 步骤 3——同级命令委派

```
before any HTTP touch    →  /scope     (mandatory pre-flight)
recon empty | wildcard   →  /recon <target>
5+ live hosts surfaced   →  /surface   (P1/P2/Kill list)
confirmed finding        →  /chain     (A→B table lives here, NOT in /hunt)
before any report        →  /validate  (7-Question Gate)
findings ready           →  /report    (suggest, never auto)
session end              →  /remember  (silent)
```

## 步骤 4——主动测试

移交给已加载的 `hunt-*` 技能。每个技能都有自己的探测、payload、验证。不要在此处重复该逻辑。每确认一个发现项，就调用 `/chain` 检查 A→B 信号表。

在项目中测试某个 vuln-class 时，先阅读真实先例：调用 `search_disclosed_reports(query=<vuln-class>, program=<handle>)`，然后 `get_report(url=<top result's url>)`（两者都是 HackerOne MCP 工具，无需密钥），阅读已公开披露的报告，并在实时目标上照搬其确切技术和绕过。如果 `get_report` 返回了 `note`（正文薄弱或为空），则回退到 `docs/disclosed-reports/` 中提炼的模式。

## 模式

`--source-code <path|url>`——在实时测试之前增加硬编码密钥 grep、路由映射、危险函数扫描。
`--chrome`——用于 SPA / OAuth / DOM-XSS / WebSocket / 文件上传的浏览器 MCP。
`--vuln-class <X>`——仅加载 `hunt-<X>`，跳过模式问题。

## 节奏与隔离

20 分钟轮换：每 20 分钟问一次“我是否在取得进展？”否 → 轮换。停止信号：处处 403 · 20+ 个 payload 返回相同响应 · 5+ 个前置条件 · 在一个端点上卡住 30+ 分钟。

每个目标一个会话。对于 `targets.txt`，模式问题只问一次；发现项在挖掘记忆中按目标划分范围。

## 隐私

绝不提示、记录或回显 SOW / scope-of-work / engagement-letter 内容。绝不将灰盒凭据持久化到磁盘。客户数据仅存在于被 `.gitignore` 忽略的 `targets/<target>/SESSION.md` 中。

在会话结束时，静默调用 `/remember`（非致命）。
