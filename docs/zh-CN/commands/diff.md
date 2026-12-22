---
name: diff
description: "Regression diff — what changed on a target since the last recon snapshot (new hosts, new ranked endpoints, tech drift, status-code flips, new secrets). Deterministic backing is `cbh diff <target>` (engine/diff.py, pure JSON-diff, unit-tested); LLM layer triages the result and routes to the right hunt-* skills. Usage: /diff target.com [--no-save]"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/diff.md](../../../commands/diff.md)

# /diff

显示目标自上次侦察快照以来的变化，以及接下来应在何处挖掘。

## 本命令的作用

1. 读取当前的侦察清单 `recon/<target>/manifest.json`（由 `/recon` 或 `cbh recon`
   生成）。
2. 使用确定性差异引擎（`engine/diff.py` / `cbh diff`）将其与
   `recon/<target>/.snapshots/` 中最近的快照进行比较——比较本身不含
   LLM 判断。
3. 写入 `recon/<target>/REGRESSION.md`，并将当前清单保存为新的基线快照
   （除非使用 `--no-save`）。
4. 研判差异，并将你路由到已加载的 `hunt-*` 技能以处理新增内容。

完整工作流和频率指引请参阅 `regression-hunting` 技能。

## 用法

```
/diff target.com
/diff target.com --no-save     # dry run, don't advance the baseline
```

## 前提条件

先运行 `/recon target.com`（至少此前运行过一次，现在再运行一次，以便有可比较的
当前清单）。如果尚不存在清单，系统会提示你运行侦察。

## 底层机制

```bash
cbh diff target.com
cbh diff target.com --no-save
cbh diff target.com --manifest /path/to/manifest.json   # explicit manifest path
```

## 输出

```
REGRESSION DIFF: target.com
═══════════════════════════════════════

Baseline: 2026-01-01T00:00:00Z  →  Current: 2026-01-08T00:00:00Z

New assets (1) — untested, hunt first:
- beta.target.com

New ranked surface (1):
- https://api.target.com/v2/orders — P1 — hunt-idor

Tech-stack drift (1) — re-check tech-specific bug classes:
- api.target.com: [nginx] → [nginx, next.js]

Status changes (1) — a 403→200 flip often means a fix regressed:
- admin.target.com/internal: 403 → 200

New flagged secrets (0)
Removed assets (0)
```

## 后续步骤

按成本最低的信号优先研判——完整理由请参阅 `regression-hunting` 技能：

1. **新增密钥（secrets）** → 立即验证，先于其他一切。
2. **状态码翻转（403/401 → 200）** → 现在重新测试该确切路径；通常能快速得到
   高置信度的报告（修复回退，或认证闸门被移除）。
3. **新增排序攻击面** → `/hunt target.com --vuln-class <bug_classes from the diff>`。
4. **技术栈漂移** → 加载新适用的技术特定 `hunt-*` 技能。
5. **新增主机但尚无排序攻击面** → 先运行 `/surface target.com` 对其进行排序。
6. **完全没有信号** → 目标没有变化；不要重新运行完整挖掘。转到一个
   不同目标，或在下次快照前扩大侦察范围。

## 首次运行

如果这是首次在该目标上运行 `/diff`，则没有先前快照可供比较——当前清单
直接成为基线。这是预期行为，并非错误。信号从第二次运行开始出现。

## 频率

最适合在持续范围 / 长期合作的漏洞赏金项目（retainer programs）上按固定周期
使用，或在再次对之前接触过的目标进行挖掘会话之前使用——详情请参阅
`regression-hunting` 技能。
