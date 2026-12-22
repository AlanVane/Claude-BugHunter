---
name: pickup
description: "Pick up a previous hunt on a target — shows hunt history and untested surface from the autopilot ledger. Usage: /pickup target.com"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/pickup.md](../../../commands/pickup.md)

# /pickup

从上次中断处继续针对某个目标的漏洞挖掘。

> **由 `/resume` 重命名而来** — `/resume` 是 Claude Code 的保留命令。

## 作用

1. 读取 `~/.claude/bughunter/memory/targets/<host>.json` 中的目标汇总（rollup）。
2. 显示挖掘历史（会话、最后出现时间、技术栈）。
3. 列出已确认的发现项和已经测试过的端点。

## 用法

```
/pickup target.com
```

## 实现

agent 直接读取汇总：

```bash
python3 -c "import sys; sys.path.insert(0,'engine'); import memory, json; print(json.dumps(memory.rollup('target.com'), indent=2))"
```

## 如果没有之前的挖掘记录

```
No ledger data for target.com. Run /recon then /autopilot target.com --use-memory first (a default autopilot writes nothing to the ledger).
```

> **注意 —— 跨评估项目的召回是选择性开启的。** `/pickup` 读取的目标汇总
> 仅在引擎以 `--use-memory` 运行时才会写入。**默认**的引擎运行
> 有意**不**跨评估项目持久化任何可识别目标的信息（不汇总
> 主机名、URL 或发现项），因此 `/pickup` 不会显示任何先前数据。
> 当你确实需要按目标持续召回时，请以 `--use-memory` 重新运行。
