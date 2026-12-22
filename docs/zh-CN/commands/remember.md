---
name: remember
description: "Optional manual note on a target or the last confirmed finding. Capture is opt-in (autopilot runs with memory on, `--quick`/`--yolo`); this is for extra context. Usage: /remember"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/remember.md](../../../commands/remember.md)

# /remember

> **捕获是可选启用的。** 在使用 `--use-memory` 启动的引擎/autopilot 运行期间，
> 每个已确认的发现项都会在无需你操作的情况下写入账本
> （`~/.claude/bughunter/memory/findings.jsonl`）。**默认运行（不带 `--use-memory`）
> 不会跨评估项目持久化任何可识别目标的信息**——这就是数据隔离的默认行为。
> `/remember` 仅用于添加**可选的手动备注**——即自动捕获不会包含的技术细节
> 或后续想法。

## 用法

```
/remember   # then describe the note; it is appended to the target's rollup
```

## 本命令的定位

这不再是发现项进入记忆的主要方式——引擎会确定性地捕获它们。
请仅在需要人工上下文时少量使用。
