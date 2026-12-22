---
name: intel
description: "On-demand intelligence fetch for a target — CVEs, disclosed reports, new features. Pulls NVD/GitHub-Advisory CVEs + bundled disclosed reports + hunt memory context. Usage: /intel target.com"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/intel.md](../../../commands/intel.md)

# /intel

为目标获取可操作的情报。

## 本命令的作用

1. 查找与目标技术栈匹配的 CVE 和公告（通过网页搜索查询 NVD + GitHub
   Advisory；`learn.py` 仅在存在时用作加速器）
2. 获取该目标的 HackerOne Hacktivity（如果已连接，通过 HackerOne MCP 的
   `search_disclosed_reports`、`get_program`、`get_program_scope` 和 `get_report`——见 `mcp/hackerone/`）
   并与随附的 `docs/disclosed-reports/` 交叉引用
3. 与挖掘记忆交叉引用——标记未测试的 CVE 和新增端点
4. 输出带挖掘建议的优先级情报

## 用法

```
/intel target.com
```

## 输出

```
INTEL: target.com
═══════════════════════════════════════

ALERTS:
[CRITICAL] CVE-2026-XXXX — Next.js middleware bypass (CVSS 9.1)
  target.com runs Next.js 14.2.3 (vulnerable). Patch: 14.2.4.
  → You haven't tested this endpoint yet. Hunt candidate.

[HIGH] New feature detected: /api/v3/billing/invoices
  Not in your tested_endpoints list. 3 new paths.
  → New = unreviewed. Priority hunt target.

[INFO] 2 new disclosed reports on HackerOne for target.com
  → Read for methodology insights before hunting.

MEMORY CONTEXT:
  Last hunted: 2026-03-24 (2 days ago)
  Tech stack: Next.js 14.2.3, GraphQL, PostgreSQL
  Untested CVEs: 1 critical, 0 high
```

## 数据来源

| 来源                                   | 内容                     | 是否需要认证？ |
| -------------------------------------- | ------------------------ | -------------- |
| NVD（网页）                            | 与技术栈匹配的 CVE       | 否             |
| GitHub Advisory（网页）                | 安全公告                 | 否             |
| `docs/disclosed-reports/`              | 随附的已公开披露报告模式 | 否（本地）     |
| HackerOne Hacktivity / MCP（若已连接） | 已公开披露报告、项目统计 | 否（公开）     |
| 挖掘记忆                               | 之前测试过的端点         | 本地文件       |

> `learn.py` 是可选的加速器。如果它不存在，Claude 会直接执行上述
> 查询——该命令在没有它的情况下也能正常工作。
