---
name: surface
description: "Show ranked attack surface for a target from its recon manifest + hunt memory. Deterministic backing is `cbh surface <target>` (reads recon/<target>/manifest.json); LLM layer adds ledger signal. Usage: /surface target.com"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/surface.md](../../../commands/surface.md)

# /surface

查看目标按优先级排序的攻击面。

## 本命令的作用

1. 读取 `recon/<target>/manifest.json` 中的侦察清单（由 `cbh recon` 生成）
   ——确定性排序来自 `cbh surface <target>`
2. 读取挖掘记忆以获取模式及先前测试过的端点
3. 在清单的 `ranked_surface`（P1/P2/Kill）之上叠加 `engine/skill_map.py`
   （攻击面 → 漏洞类别 → 技能）+ 账本信号
4. 输出 P1（从这里开始）、P2（P1 之后）和 Kill List（跳过）

> 清单是侦察→挖掘的契约——参见 [`docs/recon-manifest.md`](../../recon-manifest.md)。
> 运行 `cbh surface <target>` 获取原始的确定性排序。

## 用法

```
/surface target.com
```

## 前提条件

先运行 `/recon target.com`。如果不存在侦察数据，系统会提示你运行侦察。

## 输出

```
ATTACK SURFACE: target.com
═══════════════════════════════════════

Priority 1 (start here):
1. api.target.com/v2/users/{id} — IDOR candidate
   Tech: Express + PostgreSQL | First seen 12 days ago
   Suggested: numeric ID swap on GET/PUT/DELETE

2. api.target.com/graphql — introspection enabled, 47 mutations
   Suggested: field-level auth check on sensitive mutations

Priority 2 (after P1):
1. cdn.target.com:8443/upload — file upload endpoint
   Suggested: extension bypass, magic bytes

Kill List (skip):
- static.target.com — CDN only
- docs.target.com — third-party hosted

Memory:
- Pattern from alpha.com (same tech): auth bypass via method override ($800)
- 3 endpoints tested in previous session, 5 remain
```
