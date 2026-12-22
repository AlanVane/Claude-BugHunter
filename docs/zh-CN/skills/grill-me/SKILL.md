---
name: grill-me
description: "Engagement-intake interrogation — grill the operator one question at a time until the work is fully specified BEFORE any probe fires. Closes the gap where a vague scope or goal burns the engagement on out-of-scope assets and produces N/A submissions. Two intents: engagement-intake (bug-bounty or red-team — drives scope rules, accepted-impact list, crown-jewel/goal, auth material held, time budget, stop-conditions, and known out-of-scope traps into a complete scope.md + engagement brief, refusing to exit while a required field is blank) and skill-spec (interrogate a proposed new skill's trigger, in/out boundaries, provenance, and acceptance criteria before any SKILL.md is written). Pre-engagement only: it sets up the hunt, it does not stall the DO-NOT-STOP loop. Use at the very start of an engagement, before scaffolding or recon, or when an engagement or a skill idea feels underspecified. Hands off to recon/hunt or to skill authoring."
sources: operator_experience, public_research
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/grill-me/SKILL.md](../../../../skills/grill-me/SKILL.md)

# GRILL-ME — 在触碰目标之前先把工作定义清楚

模糊的评估项目（engagement）在漏洞赏金和红队中都是代价最高昂的失败。它不会大声崩溃——它会悄无声息地把时间窗口浪费在从未在范围内的资产上，并以一堆 N/A 提交收场，毁掉你的有效率（validity ratio）。解决办法不是再检查一遍的清单。而是一个审问器（interrogator），它一次只问一个问题，每个问题都建立在上一个回答之上，并且在**仍有必填字段为空时拒绝结束。**

> **机制（全部要点）：**
>
> - **一次一个问题。** 绝不一整面问题墙。问，读回答，再问下一个——由他们刚才所说的内容塑造。
> - **有条件的，而非脚本化的。** “合作伙伴门户在范围内吗？” → 是 → “你有合作伙伴级别的凭据，还是只有外部凭据？”下面的分支是一张地图，而不是一份表单。
> - **完整性闸门。** 每种意图都有一组必填字段。在每个必填字段都填写完整之前，你不得输出交付物，也不得交接。操作者确实无法回答的字段会被记录为显式的 `UNKNOWN (reason)`——一个有名字的缺口，绝不是无声的空白。
> - **只有当且仅当闸门通过时才停止。** 然后写出产物并交接。

## 何时触发

- 评估项目的最开始，在 `hunt <target>` 脚手架或侦察之前。
- 没有规格说明的一句话请求：“测试 acme.com”、“看看这个项目”、“挖掘他们的 API”。
- 一个还不够清晰、尚不足以撰写的新技能想法。
- 任何范围、目标或技能想法显得规格不足的时刻。

## 何时不触发（硬性边界）

**仅限评估前。** 一旦漏洞挖掘循环开始运行，`redteam-mindset` 就明确说明：循环中途的 `AskUserQuestion` 是一种*停顿*，而不是检查。grill-me 在该循环开始*之前*运行——它产出的规格随后会被循环不中断地执行。如果你已经在测试，你就已经越过了这个技能；不要再重新打开它来请求许可。它也从不索要任何它自己能推导出的东西（从侦察得到的技术栈、从已发布项目页面得到的范围规则——先用 `cbh scope import`，只审问它留下的缺口）。

---

## 意图 1 — engagement-intake

交付物是一份完整的 `scope.md` 外加一份简短的**评估简报（engagement brief）**。下面的问题组会因评估类型而分化，因为目标不同：漏洞赏金猎人获得报酬是因为一个*可报告的错误*；红队人员获得报酬是因为*经过证明的访问权限和影响*。先问类型；它会改变之后几乎一切。

### 问题组（按顺序提问，根据回答分支）

1. **类型与授权。** 漏洞赏金，还是授权的红队？授权在哪里——项目页面、SOW/RoE，还是客户的书面许可？（没有授权 → 停止；其他一切都不重要。）
2. **范围规则。** 哪些主机 / 通配符 / IP / CIDR 在范围内，哪些明确在范围外？粘贴项目页面或指出它；`cbh scope import` 会解析它，`recon-scope-triage` 会清除命名空间冲突噪声——只审问这些步骤留下的模糊之处。
3. **接受的 impact 列表（赏金）/ 目标（红队）。** 赏金：项目实际为哪些影响类别付费，哪些被列为范围外或已知问题？红队：皇冠上的宝石是什么——域管理员、某个命名的数据存储，还是某个特定的业务操作？“制胜”必须能用一句话说明。
4. **起始位置。** 黑盒，还是提供了凭据 / 测试账户 / 合作伙伴级别访问权限 / 假定入侵的立足点？你持有哪些身份，可以触碰谁的数据？
5. **认证材料与身份。** API 密钥、cookie、JWT、测试用户——哪些已经到手，哪些必须申请？（是否有第二个身份可用于跨用户 / IDOR 证明？）
6. **时间预算与节奏。** 评估窗口、可用小时数，以及目标能容忍的节奏（速率限制、WAF、检测敏感度）。
7. **范围外陷阱。** 生产 vs 预发布、位于公司子域上的第三方/供应商管理的 SaaS、客户/第四方数据、破坏性操作、社会工程 / 钓鱼 / DoS——在范围内还是范围外？
8. **停止条件与升级。** 什么会迫使暂停并联系客户（确认的 Critical、数据暴露、影响生产环境的漏洞）？最小必要提取的界线是什么（证明缺失的检查，不要导出整张表）？
9. **交付物形态。** 平台报告（H1/Bugcrowd/Intigriti/Immunefi）还是客户红队 DOCX？这决定使用 `report-writing` 还是 `redteam-report-template`。

### 完整性闸门（退出前必需）

类型 · 授权 · 内/外范围规则 · 接受的 impact 或皇冠宝石 · 起始位置 · 持有的认证材料 · 时间预算 · 停止条件 · 交付物目标。每一项要么已回答，要么标记为 `UNKNOWN (reason)`。

### 输出与交接

写入/刷新 `scope.md`（确定性规则）和一份**评估简报**（以上所有内容，一屏以内）。然后交接：`recon-scope-triage` → `offensive-osint` / 侦察 → `/hunt`。从那里起由 DO-NOT-STOP 循环接管。

---

## 意图 2 — skill-spec

在写出任何 `SKILL.md` 之前，审问这个想法，直到它的规格清晰明确。一个技能的存在与否取决于它的触发描述和边界；这种意图会捕获那些规格不足的问题，否则它们会在之后表现为薄弱的触发条件或迟到的 `lint_skills` 警告。

### 问题组

1. **缺口。** 技能包今天没有做什么但应该做的事是什么？证明这个缺口——grep 仓库，说出最接近的现有技能并解释它为什么不能覆盖。
2. **触发。** 用操作者自己的话来说，什么情况应该自动加载这个技能？（这将成为 `description` 的触发短语。）
3. **内/外边界。** 它负责什么，明确不负责什么（相邻的哪个技能负责那部分）？重叠是错误触发（mis-triggering）的首要原因。
4. **来源。** 内容来自哪里——已公开披露报告、操作者经验、公开研究、供应商矩阵？（这将成为 `sources`；`hunt-*` 技能还需要一个 `report_count`。）
5. **验收。** 读者加载它之后必须能够做什么，误报纪律 / 验证闸门是什么？
6. **位置。** `hunt-*` 还是方法论/侦察/报告？属于哪个 `gen_skill_catalog.py` 分组？是否需要斜杠命令？

### 完整性闸门

缺口（有证据的）· 触发短语 · 内/外边界 · 来源 · 验收标准 · 位置。然后把这个规格交给技能撰写流程。

---

## 红队 vs 漏洞赏金——为什么问题会分化

| 维度     | 漏洞赏金                            | 红队                                                            |
| -------- | ----------------------------------- | --------------------------------------------------------------- |
| 目标     | 一个可报告的、在范围内的付费漏洞    | 经过证明的访问权限 + 对皇冠宝石的影响                           |
| 范围     | 项目公开的范围 + 接受的 impact 列表 | SOW/RoE；假定入侵和姐妹品牌转向通常都在范围内                   |
| “完成”   | 有效发现通过 7-Question Gate        | 达到目标，或者时间窗口到期且已证明覆盖                          |
| 类别焦点 | 项目付费的类别；跳过已知问题        | 能带来访问权限的类别；跳过 WAPT 类噪声（见 redteam-mindset #3） |
| 交付物   | 平台报告                            | 客户 DOCX（redteam-report-template）                            |

按匹配的列进行审问。向漏洞赏金猎人索要“皇冠宝石”，或向红队人员索要“接受的 impact 列表”，都是错误的形态。

## 要拒绝的反模式

- **一整面问题墙。** 一次一个，否则操作者会模式匹配并草草扫过。摩擦就是特性。
- **带着空白退出。** 无声的空白会在评估中途变成意外。填上它，或将其命名为 `UNKNOWN (reason)`。
- **问侦察能回答的问题。** 先推导技术栈、存活主机和解析出的范围；只审问真正的缺口。
- **在漏洞挖掘中途重新打开。** 这是准备工作。循环一旦运行，就让它运行。

## 相关技能

- **`recon-scope-triage`** — 在审问之前先在解析出的范围上运行它，这样你只审问真正的模糊之处，而不是命名空间冲突噪声。
- **`redteam-mindset`** — 评估简报为其评估前清单和 DO-NOT-STOP 循环提供输入；grill-me 就是那份清单缺少的驱动器。
- **`bug-bounty` / `bb-methodology`** — 这份简报所交接进入的工作流。
- **`triage-validation`** — 这里对接受的 impact 的回答，能防止 N/A 提交——否则会在后期被它的 7-Question Gate 捕获。
- **`redteam-report-template` / `report-writing`** — 交付物形态的答案会路由到正确的那一个。
