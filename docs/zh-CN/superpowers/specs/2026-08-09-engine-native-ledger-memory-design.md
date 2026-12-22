> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/superpowers/specs/2026-08-09-engine-native-ledger-memory-design.md](../../../superpowers/specs/2026-08-09-engine-native-ledger-memory-design.md)

# Autopilot 记忆（“账本”）设计

**日期：** 2026-08-09
**状态：** 已批准设计（限定为 Option A），实现前
**仓库：** elementalsouls/Claude-BugHunter

## 背景

本仓库提供了三个记忆斜杠命令（`/remember`、`/memory-gc`、`/pickup`），但**没有后端**：它们引用了并不存在的 `python -m tools.memory_gc`、`PatternDB` 以及 `patterns.jsonl`/`journal.jsonl`。悬空无实现。

我们考虑过一个完整的“重塑交互式排序的跨评估项目记忆”，但**有意将其砍掉**（见“范围决策”）。对单人交互式漏洞挖掘者而言，该功能收益有限：专家本身就具备技术栈→漏洞类别的直觉，技术栈重叠是较弱的预测信号，记忆还可能把你锚定在旧模式上，而首次使用的用户只会得到空存储。把召回接入排序循环，是在引擎最核心文件里引入的投机性复杂度。

**记忆真正发挥价值的地方只有 autopilot。** 引擎的自主挖掘循环（`engine.py --hunt --max-hunts N`）每轮、对每个目标，都会为工作清单中的每个 `(url, param, vuln_class)` 条目消耗一个 agent（约等于真实 token）。自主 agent **跨运行没有记忆**，因此它会：

- 对同一目标先前运行中已确认的发现项再次确认，以及
- 重复测试一个在许多目标的该技术栈上*从未*产生过收益的 vuln_class。

两者都是纯粹的浪费。本设计从引擎自身的 `state.json` 中捕获已确认的发现项和无效漏洞类别，然后让自主循环**跳过可证明是浪费的 agent 调用**——这是可度量的 token/时间节省，而非 UX 功能。

## 范围决策（本设计是什么、不是什么）

**是：** 捕获（已确认发现项 + 否定记录）+ **仅在引擎挖掘循环中**的保守**跳过过滤器**，且仅在节省 token 的 autopilot 模式下启用。

**不是：**

- 不把召回输入交互式 `rank`/`map` 的优先级。引擎的正常排序保持不变。
- 不做 map 标注，不改 `/surface`，不提供交互式挖掘者建议。
- 不涉及 autopilot 请求循环基础设施（速率限制器 / 熔断器 / 安全方法守卫）。
- 不改动 Claude-OSINT。
- 不使用 Claude Code hooks；捕获由引擎代码完成。

基于我们引擎的原创设计——模块、schema、触发时机和用途均不同于任何外部仓库。没有引入第三方代码，无需署名。

## 为什么这对覆盖率是安全的（防管窥闸门）

让你*跳过*工作的记忆，可能让你漏掉新颖漏洞。因此跳过的闸门设得很严：

- **模式闸门。** `--paranoid`（默认，新目标）**完全忽略记忆**——完整覆盖，不跳过。跳过仅适用于 `--quick` / `--yolo`（明确面向 token 优化、熟悉目标的模式），并且位于可覆盖的 `--no-memory` 标志之后。
- **绝不跳过未见过的情况。** 在该技术栈上*从未*被挖掘过的 vuln_class 不会被跳过——只有具备强否定证据的类别才会被跳过。
- **绝不静默。** 每次跳过都会记录日志（`engine.log` + 运行摘要："skipped 6 agent calls via ledger: 4 known-confirmed, 2 dead-class"）。覆盖率的减少始终可见。
- **已知确认项是结转，不是删除。** 被跳过的已知确认条目会从账本重新附加到本次运行的发现项中，而不是丢弃。

## 架构

一个新模块，单一用途。

```
engine/memory.py     autopilot ledger: capture + skip-decision (stdlib-only, import-isolated)
   ├── record_finding(engagement_name, host, tech_stack, finding, verdict)   # capture (from confirm)
   ├── record_run(engagement_name, host, tech_stack, tested, confirmed)      # capture (from report/done): negatives + rollup
   ├── skip_decision(host, tech_stack, item) -> {"skip":bool,"reason":str,"carry":finding|None}
   ├── rollup(host) -> dict            # for /pickup
   └── gc(action, max_mb, keep)        # report/rotate/purge; also CLI __main__
```

`engine.py` 导入该模块（`import memory` 通过现有的 `sys.path.insert(0, dirname(__file__))` 解析），在它本就经过的状态转换点调用捕获逻辑，并在挖掘循环内**仅在开启记忆模式时**调用 `skip_decision`。`engine/state.py` 保持不变（只读消费方）。约定与引擎一致：仅用标准库、无 `__init__.py`、`__main__` 下的文件内 `_selftest()`（类似 `state.py`/`recon.py`）、确定性。`memory.py` 不从同级模块导入任何内容——状态数据由 `engine.py` 传入。

### 存储

根目录：`~/.claude/bughunter/memory/`（可通过 `BUGHUNTER_MEMORY_DIR` 覆盖）。

| 文件                  | 用途                                                        | 写入方           |
| --------------------- | ----------------------------------------------------------- | ---------------- |
| `findings.jsonl`      | 每个已确认发现项一行，跨目标                                | `record_finding` |
| `negatives.jsonl`     | 每次运行中已挖掘 → 未确认的 `(host, stack_sig, vuln_class)` | `record_run`     |
| `targets/<host>.json` | 供 `/pickup` 使用的按目标汇总                               | `record_run`     |

追加写入在 `fcntl` 建议锁下串行化（正确性边界——并行的引擎运行不得交错写入同一行）。文件在 10 MB 时按大小轮转，保留 3 个备份；轮转在追加时触发（无会话结束钩子也能保持有界），也可通过 `/memory-gc` 触发。`tech_stack` 被规范化为排序后的**技术栈签名**（小写 token 集合），使否定记录能在共享同一技术栈的多个目标间聚合。

### Schema

`findings.jsonl`：

```json
{"schema_version":1,"ts":"...Z","engagement":"acme-bb","host":"app.acme.com","url":"https://app.acme.com/api/users",
 "param":"id","vuln_class":"idor","technique":"numeric_id_swap","severity":"high",
 "verdict_reason":"confirmed PII exposure for arbitrary id","tech_stack":["graphql","nextjs","postgres"],
 "evidence_ref":"evidence/idor-1.txt"}
```

去重键：`(host, url, param, vuln_class)`。

`negatives.jsonl`（每个已测试但未确认的 (run, host, class) 一行）：

```json
{"schema_version":1,"ts":"...","host":"app.acme.com","stack_sig":"graphql|nextjs|postgres","vuln_class":"xss"}
```

`targets/<host>.json`：`{schema_version, host, first_seen, last_seen, sessions, tech_stack, tested[], confirmed[<finding subset>], untested[<worklist subset>]}`。

写入时做轻量校验（必填字段、ISO `ts`、`tech_stack` 为字符串列表）；无效 → 跳过并在 stderr 输出警告，绝不让运行崩溃。

## 捕获（确定性、引擎原生）

在 `engine.py` 现有状态转换点做增量调用：

1. **在 `self.eng.confirm(c, v)` 之后**（validate 阶段，engine.py:301）：调用 `memory.record_finding(name, host_of(c), tech_stack_of(host), c, v)`。`tech_stack` 来自 `state["targets"]` 指纹。每个已确认发现项都会被自动捕获。
2. **在 `report` 阶段**（engine.py:328）：`memory.record_run(name, host, tech_stack, state["tested"], state["confirmed"])`：
   - 更新 `targets/<host>.json`（sessions++、tested、confirmed、未测试工作清单、tech_stack）。
   - 对该主机而言，凡在 `tested` 中出现但不在 `confirmed` 中的每个 `vuln_class`，追加一行以该主机技术栈签名为键的 `negatives.jsonl` 记录。

把捕获接入代码中的 `confirm()`/`report` = 在 100% 的引擎运行中触发。无需手动 `/remember`，也不依赖 agent。

## 跳过过滤器（autopilot 节省的来源——仅限挖掘循环）

在挖掘阶段，循环为 `wl = self.eng.worklist()[:self.max_hunts]`，随后为每个条目启动一个 agent（engine.py:225–244）。**仅当 `self.use_memory` 为真时**，在启动前加入：

```
d = memory.skip_decision(host, tech_stack, item)
if d["skip"]:
    self.eng.log(f"hunt: skipped via ledger ({d['reason']}): {item_key}")
    if d["carry"]: self.eng.confirm(d["carry"], d["carry"]["verdict"])   # carry-forward known finding
    self.eng.mark_tested(item)
    continue    # no agent spent
```

`skip_decision` 仅在两种情况下返回 skip=True：

- **known-confirmed：** `(host, url, param, vuln_class)` 已在 `findings.jsonl` 中 → `reason="known-confirmed"`、`carry=<that finding>`。
- **dead-class：** `(stack_sig, vuln_class)` 跨目标具有 ≥ `DEAD_CLASS_THRESHOLD` 条否定记录，**且**该 `(stack_sig, vuln_class)` 在任何地方都没有确认记录 → `reason="dead-class"`、`carry=None`。

否则 skip=False。阈值/权重是 `memory.py` 顶部的具名常量（一个校准旋钮——哪些类别真正会复现，需要调参，固定模型猜不出来）；`DEAD_CLASS_THRESHOLD` 默认保守（例如 5）。

`engine.py` 增加**单个 `--use-memory` 标志，默认关闭**（因此裸引擎运行保持完整覆盖——默认即安全）。模式→标志的映射放在模式定义处，即 `commands/autopilot.md`：`--paranoid`/默认 → **不**传 `--use-memory`（完整覆盖）；`--quick`/`--yolo` → 传 `--use-memory`（开启省 token 的跳过）。这样 `engine.py` 无需知晓斜杠命令的模式名称——它只知道这一个标志。

## 命令（重写以匹配本系统）

- **`/pickup <host>`** —— 读取 `targets/<host>.json`：历史（会话次数、发现项）、未测试攻击面，以及该主机的已确认发现项。不做交互式召回/建议。
- **`/memory-gc`** —— 通过 `python3 engine/memory.py --gc ...` 进行报告 / `--rotate` / `--purge-backups` / `--dir` / `--max-mb`（脚本调用，与 `python3 engine/engine.py` 一致）。将文档改写为我们的文件名 + 入口；删除 `AuditLog`/`tools.memory_gc`/Stop-hook 相关文字。
- **`/remember`** —— 可选的手动标注（对主机或最后一个已确认发现项添加备注/标签）。不再是主路径；捕获已自动化。
- **`commands/autopilot.md`** —— 记录记忆跳过行为、模式→`--use-memory` 映射（`--quick`/`--yolo` 开启；`--paranoid`/默认关闭），以及跳过会记录日志、绝不静默。

## 测试

`engine/memory.py` 中 `__main__` 下的 `_selftest()`，断言：

- `record_finding` 按 `(host, url, param, vuln_class)` 去重。
- 对已捕获发现项的确切键，`skip_decision` = **known-confirmed**（返回 carry）。
- 当否定记录 ≥ 阈值且零确认时，`skip_decision` = **dead-class**；如果该 `(stack_sig, class)` 存在确认记录，或从未挖掘过，则**不是 dead-class**。
- 达到大小上限时轮转；`gc --purge-backups` 删除 `.1`..`.3`。

往返（集成）：运行引擎 mock（`--mock --hunt`，mock 判定位于 engine.py:381）→ 确认一个发现项 → 断言存在一行 `findings.jsonl` 记录 → 在 `--yolo` 下再次运行同一目标 → 断言该条目被**作为 known-confirmed 跳过**（未启动 agent，发现项被结转）且该跳过已记录日志。

## 验证（在仓库根目录执行）

1. `python engine/memory.py` → `memory.py self-test: PASS`。
2. `python engine/state.py` 仍然通过（未改动；回归守卫）。
3. 对同一目标运行两次 `python3 engine/engine.py --scope engine/engagement.example.json --base /tmp/eng --mock --hunt`：第 1 次运行填充 `findings.jsonl`；第 2 次在以 `--yolo` 运行时记录 "skipped N via ledger" 并启动更少的 agent。
4. `--paranoid` 运行**不**执行任何跳过（完整覆盖回归）。
5. `python3 engine/memory.py --gc` 输出报告；`--gc --rotate` 以 0 退出。
6. Grep 干净：commands/ 中不再残留悬空的 `tools.memory_gc`/`PatternDB` 引用。

## 文件

**新增：** `engine/memory.py`；本规格。
**修改：** `engine/engine.py`（在 confirm/report 中捕获；受闸门控制的跳过过滤器 + 单个 `--use-memory` 标志，默认关闭）；`commands/{pickup,memory-gc,remember,autopilot}.md`（autopilot.md 将 `--quick`/`--yolo` 映射到 `--use-memory`）。
**未改动：** `engine/state.py`、`pyproject.toml`（脚本调用，无打包变更）、Claude-OSINT。

## 价值定位（坦诚说明）

价值在于**在重复/自主挖掘中可度量的 agent 开销减少**——而不是交互式挖掘功能。首次运行或从未见过的技术栈（冷启动）预期收益近乎为零，只有随着账本积累重复目标和常见技术栈后才有实际收益。覆盖率绝不会被静默削减；`--paranoid` 始终完整运行。

## 交付

分支 `feat/ledger-memory`；一个 PR：`feat(engine): autopilot ledger — capture findings + skip provably-wasteful agent calls`。压缩合并（squash-merge）。
