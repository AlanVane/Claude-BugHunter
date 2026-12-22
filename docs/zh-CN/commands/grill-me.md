---
name: grill-me
description: "Interrogate an engagement (or a new-skill idea) one question at a time until it is fully specified, before any probe fires. Drives scope, accepted-impact/crown-jewel, auth material, time budget and stop-conditions into a complete scope.md + engagement brief; refuses to exit on a blank required field. Routes to the grill-me skill. Usage: /grill-me [target-or-idea]"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/grill-me.md](../../../commands/grill-me.md)

# /grill-me

通往 `grill-me` 技能的前门——评估前的情报问询。

两种意图，根据传入内容自动选择：

- **engagement-intake**（默认）——`/grill-me acme.com` 或带项目链接的
  `/grill-me`。每次向你盘问一个问题，涵盖类型/授权、范围规则、
  可接受影响或核心资产（crown-jewel）、起始位置、认证材料、时间
  预算、范围外陷阱、停止条件以及交付物形态。输出完整的
  `scope.md` + 评估简报，然后移交给侦察/`/hunt`。
- **skill-spec** ——`/grill-me new skill: <idea>`。在写入任何
  `SKILL.md` 之前，盘问其空白点、触发短语、内/外边界、来源、验收
  和放置位置。

仅限评估前阶段。一旦挖掘循环开始运行便不再重新打开——按照
`redteam-mindset`，循环中途提问就是一种停滞。先运行 `cbh scope import` 和
`recon-scope-triage`；`/grill-me` 只盘问它们留下的空白。
