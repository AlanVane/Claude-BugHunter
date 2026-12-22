---
name: memory-gc
description: "Inspect or rotate the autopilot ledger JSONL files (findings.jsonl, negatives.jsonl). Caps file size and keeps N rotated backups so memory does not grow unbounded."
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/memory-gc.md](../../../commands/memory-gc.md)

# /memory-gc

对 autopilot 台账（`~/.claude/bughunter/memory/`）进行垃圾回收。报告当前大小，轮转超过可配置上限的文件，或清除旧备份。

## 用法

```
/memory-gc                       # report only
/memory-gc --rotate              # rotate files above 10 MB (default cap)
/memory-gc --rotate --max-mb 5   # custom cap
/memory-gc --purge-backups       # delete all .1/.2/.3 backups
/memory-gc --dir <path>          # scan a non-default ledger dir
```

## 实现

agent 从仓库根目录调用 shell：

```bash
python3 engine/memory.py --gc [--rotate] [--purge-backups] [--dir PATH] [--max-mb N]
```

## 默认值

- **轮转上限：** 每个文件 10 MB · **保留备份数：** 3（`<file>.1` 最新 → `<file>.3` 最旧）
- **范围：** 台账目录下的所有 `*.jsonl`（`findings.jsonl`、`negatives.jsonl`）

台账写入器在追加时也会自动触发轮转，因此无需任何会话结束钩子，文件大小也能保持有界。
