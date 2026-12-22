---
name: regression-hunting
description: Use when re-testing a target you've hunted before, on a retainer/continuous-scope program, or any time the question is "what changed since last time?" rather than "what's here?". Diff-based hunting against the deterministic `cbh diff` engine — surfaces new assets, new ranked endpoints, tech-stack drift, status-code flips, and newly flagged secrets since the last recon snapshot, so re-runs find fresh surface instead of re-reading surface already cleared.
sources: community
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/regression-hunting/SKILL.md](../../../../skills/regression-hunting/SKILL.md)

# 回归挖掘：基于差异的重新测试

项目不断重新部署。对你上个月测试过的目标重新运行 `cbh recon`，会再次浮现数百个你已经清理过的 host/endpoint，浪费 token 和时间重新阅读死掉的表面。本技能把问题从**“这里有什么？”**（首次侦察）翻转为**“什么变了？”**（之后的每次重跑）——而变化的部分正是未发现漏洞集中的地方，因为那是还没有人（包括你）测试过的表面。

## 为什么重要

- **新子域名/端点** = 真正未测试的表面，不是重复覆盖的地面。
- **技术栈漂移**（nginx → nginx+php，React SPA 新增一个 API 客户端）= 上次不适用的技术特定技能现在可能适用。
- **状态码翻转**（同一路径 403 → 200）= 某个修复回退了、认证闸门被移除了，或特性开关被打开。这是持续漏洞挖掘中信号最强的事件之一——意味着某人决定应当阻止的东西现在开放了。
- **新标记的密钥** = 时间敏感；立即验证并报告，不要把它和其他挖掘批次放在一起。
- **资产被移除** = 下线信号，不是攻击线索——记录它，不要追它。

## 确定性支撑

差异本身**不是** LLM 判断——它是两个 JSON manifest 上的纯函数（`engine/diff.py`，在 `engine/test_diff.py` 中有单元测试），与 `engine/scope.py` 相同的信任模型。LLM 层只决定*如何处理*差异，从不决定是否发生了变化。

```bash
cbh diff target.com              # compare current recon/<target>/manifest.json against
                                  # the latest snapshot in recon/<target>/.snapshots/,
                                  # write recon/<target>/REGRESSION.md, save a new snapshot
cbh diff target.com --no-save    # dry run — diff without advancing the baseline
```

目标上的首次运行：没有先前的快照，所以一切都是基线（不是发现项）——`cbh diff` 会明确说明这一点，并只保存快照。从第二次运行开始才会出现信号。

## 工作流

1. **照常运行侦察**：`/recon target.com` 或 `cbh recon target.com`——无论你以前是否挖掘过该目标，这都会刷新 `manifest.json`。
2. **与历史做差异对比**：`/diff target.com`（或在终端中运行 `cbh diff target.com`）。读取 `recon/<target>/REGRESSION.md`。
3. **研判差异，从成本最低的信号开始：**
   - 新标记的密钥 → 立即验证，优先于其他一切（时间敏感）。
   - 状态码翻转（尤其是 403/401 → 200）→ 立即重新测试该确切路径；这是他人修复的回退，通常是一份快速、高置信度的报告。
   - 新的排名表面条目 → 直接输入 `/hunt target.com --vuln-class
<bug_classes from the diff>`，而不是重跑完整表面。
   - 技术栈漂移 → 检查 `engine/skill_map.py` 的 `TECH_SKILL` 表中新适用的技术特定技能（例如目标新增 Next.js → 加载 `hunt-nextjs`）。
   - 尚无排名表面的新主机 → 运行 `/surface target.com` 对它们排名，然后挖掘 P1。
4. **如果差异显示零信号**（`cbh diff` 报告 “No change since the last snapshot”）：目标没有变化。不要重跑完整挖掘——要么转向不同目标，要么在下一个快照之前扩大侦察范围（新的子域名来源、新的爬取深度）。

## 节奏

- **持续范围 / retainer 项目**：按计划（每日/每周）运行 `/diff`——这是对已清理过一次的项目来说价值最高的单一重复动作，因为几乎免费（一次侦察运行）且只会浮现真正新的攻击面。
- **一次性赏金目标**：在同一目标的第二次挖掘会话之前运行它，哪怕只隔了几天——项目重新部署的速度比大多数挖掘者重新测试的速度更快。
- **公开披露修复之后**：如果项目修补了一个已报告漏洞，立即做差异对比，看补丁是否在其他地方引入了状态码翻转（补丁导致兄弟端点回退的频率高于操作者预期——参见 `/chain` 中的 A→B 信号表：“`/v2/` 上的 IDOR” → “`/v1/` 上的同一 IDOR（缺少修复）”正是这种模式，在这里可自动捕获）。

## 快照卫生

快照位于 `recon/<target>/.snapshots/*.json`，每次未传 `--no-save` 的 `cbh diff` 运行生成一个。它们只是某个时间点的 `manifest.json` 副本——可以安全地单独删除（只会失去那个对比点，别无其他）或按年龄修剪。它们包含与 `manifest.json` 自身相同的数据（主机、技术、排名表面、密钥元数据）——以处理侦察输出的同等谨慎对待它们（绝不把真实评估项目的 `recon/` 目录提交到公开仓库）。

## 本技能不做什么

- 它本身不重新测试任何东西——它告诉你下一步把 `/hunt` 指向*哪里*。
- 它不替代 `/surface`——新主机仍需要排名；差异只是告诉你哪些主机是新的。
- 它不是漏洞扫描器——状态码翻转或技术变化是**线索**，不是发现项。仍需经过正常的 hunt → `/chain` → `/validate` 流水线，才能成为报告。
