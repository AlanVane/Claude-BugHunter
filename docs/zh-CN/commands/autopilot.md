---
name: autopilot
description: "Run autonomous hunt loop on a target — scope check → recon → rank surface → hunt → validate → report with configurable checkpoints. Usage: /autopilot target.com [--paranoid|--normal|--yolo]"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/autopilot.md](../../../commands/autopilot.md)

# /autopilot

具有确定性范围安全性与可配置检查点的自主运行漏洞挖掘循环。

## 用法

```
/autopilot target.com                    # default: --paranoid mode
/autopilot target.com --normal           # batch checkpoint after validation
/autopilot target.com --yolo             # minimal checkpoints (still requires report approval)
/autopilot target.com --quick            # fast surface scan, fewer checks, lower token use
/autopilot targets.txt                   # multiple targets — one domain per line in the file
```

## 会话隔离（重要）

**每个目标启动一个全新的 Claude Code 会话。** Claude 会在会话中累积上下文——在一个会话中测试多个目标会造成交叉污染，目标 A 的发现项、payload 和技术栈假设会渗入目标 B。

最佳实践：

```bash
# Terminal 1: target A
claude  →  /autopilot targetA.com

# Terminal 2: target B (separate process)
claude  →  /autopilot targetB.com
```

如果你必须在同一个会话中测试多个目标，请在每次切换目标时运行 `/pickup target.com`，以重新加载正确的上下文。

## Token 优化

使用 `--quick` 进行更快、成本更低的扫描（跳过深度模糊测试和扩展 nuclei 模板）：

```
/autopilot target.com --quick    # ~40% fewer tokens, covers main attack surface
/hunt target.com --vuln-class idor   # single bug class — lowest token use
```

对于长时间挖掘，定期运行 `/compact`（Claude Code 内置）以压缩上下文而不丢失发现项。

## 本命令的作用

运行完整的挖掘循环，而无需在每一步停下来等待批准：

```
1. SCOPE     Load and confirm program scope
2. RECON     Run recon (or use cached if < 7 days old)
3. RANK      Prioritize attack surface (deterministic engine ranking)
4. HUNT      Test P1 endpoints systematically
5. VALIDATE  7-Question Gate on findings
6. REPORT    Draft reports for validated findings
7. CHECKPOINT  Present to human for review
```

## 安全保障

- 在发出任何请求之前，**每个 URL** 都会对照范围允许列表进行检查
- **报告绝不会被自动提交**——始终需要明确批准
- **PUT/DELETE/PATCH** 在 --yolo 模式下需要人工批准（仅限安全方法）
- **断路器**：同一主机上连续出现 5 次 403/429/超时时停止持续冲击
- **速率受限**：测试时为 1 req/sec，侦察时为 10 req/sec

## 检查点模式

| 模式         | 停止时机                    | 最适合                     |
| ------------ | --------------------------- | -------------------------- |
| `--paranoid` | 每发现一个发现项 + 部分信号 | 新目标、熟悉攻击面         |
| `--normal`   | 验证批次之后                | 系统性覆盖                 |
| `--yolo`     | 攻击面全部耗尽之后          | 熟悉的目标、有经验的挖掘者 |

## 账本记忆（节省 token）

自主运行循环可以查询 **autopilot 账本（ledger）**，以跳过可证明浪费的代理调用——例如某个条目在先前运行中已**确认**（沿用，不再重测），或某个 vuln_class 在此技术栈上有较强的**负面**历史记录（`dead-class`）。

- **`--paranoid`（默认）/ `--normal`：** 记忆功能**关闭**——完全覆盖，不跳过任何内容。
- **`--quick` / `--yolo`：** 命令向引擎传递 `--use-memory`——启用跳过。
- 在此技术栈上从未挖掘过的 vuln_class **绝不会**被跳过，且每次跳过都会记录（`hunt: skipped via ledger (...)`）。覆盖范围绝不会被悄悄缩减。
- 只有在开启记忆功能时（`--quick`/`--yolo`，它们会传递 `--use-memory`）才会自动捕获；默认运行不会向账本写入任何内容。使用 `/memory-gc` 管理大小。

## Autopilot 之后

- 运行 `/remember` 将成功模式记录到挖掘记忆
- 下次运行 `/pickup target.com` 以从上次中断之处继续（仅限开启记忆功能的运行所产生的发现数据）
- 检查账本（`~/.claude/bughunter/memory/findings.jsonl`）或运行 `/memory-gc` 查看其大小

> **跨评估项目的持久化是可选启用的（`--use-memory`）。** 默认情况下，引擎不会
> 在评估项目之间汇集任何可识别目标的信息；账本（以及 `/pickup`）仅在使用
> `--use-memory` 启动的运行中才会填充。如需在不存储任何主机/URL 的情况下实现
> 防泄漏的跨目标学习，请使用 `--use-metrics`（仅按技术栈 + vuln-class 索引的
> 通用命中率计数器）。
