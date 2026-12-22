> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/superpowers/specs/2026-11-19-h1-report-body-fetch-design.md](../../../superpowers/specs/2026-11-19-h1-report-body-fetch-design.md)

# 设计：实时获取已公开披露报告正文（`get_report` MCP 工具）

日期：2026-11-19
状态：草案——等待维护者批准（尚未构建任何内容）
选定方案：**B**（实时临时 MCP 工具，在可选的挖掘路径中消费）

## 意图 / 原因

本仓库的护城河是 433 条已公开披露报告引用，但技能只携带*提炼后的模式 + URL*——从不包含实际的报告正文。漏洞挖掘者在推理实时目标时得到的是“通过导入功能的 SSRF（H1 #826361）”，却看不到报告自身的复现步骤、绕过手法和利用链。弥合这一差距——让当前挖掘技能读取其正在测试的漏洞类别对应的**真实先例报告正文**——正是那个把“最有依据的技能仓库”变成“基于真实披露内容进行推理”的改动。它与已交付的 HackerOne MCP + 多运行框架工作（#162/#163/#165）形成叠加效应。

## 塑造该方案的硬性约束

报告正文是报告提交者/HackerOne 的内容，公开可见但**不可再分发**。本仓库已经有意将此编码为规则：

- `.gitignore:74` 排除 `research/reports/raw/`——正文绝不提交。
- `docs/disclosed-reports/README.md`：“提炼 + 引用，**绝不用原文逐字**。”
- 通用化规则 + `leak-guard.yml`（每个 PR 都会运行）共同强制执行。

因此正文必须**实时获取并临时使用**，绝不存储在仓库中，也绝不写入任何已提交文件。方案 B 在构造上即满足这一点：正文在挖掘时获取，由 agent 读取后即丢弃。

## 已核实事实（实时 + 代码，2026-11-19）

- **公开、无需密钥**的旧版端点 `GET https://hackerone.com/reports/<id>.json` 会返回已公开披露报告的完整 `vulnerability_information` markdown（826361 → 4576 字符，HTTP 200，通用 UA，无 cookie）。不使用 GraphQL，因此**文档中记录的任何 H1 字段组合崩溃陷阱均不适用。**
- 覆盖度是**尽力而为 / 部分的**：在 4 个被引用的报告中，返回的正文分别为 4576 / 1168 / 195 / 0 字符；缺失的报告 id 是干净的 404。当正文过短或为空时，设计必须降级为提炼后的模式。
- MCP 已支持的 API token 认证（Hacker API，`/me/reports`）无法获取任意已披露正文——它只返回操作者自己的报告。因此通过 MCP 的凭据模型**不存在获取更完整正文的干净认证路径**；`get_report` 是**仅公开、无需密钥**的。（使用 Web 会话 cookie 可以获取更多内容，但那不属于 MCP 的认证模型，且超出范围。）
- 服务端结构：`mcp/hackerone/server.py` 通过 `_graphql(query)` 使用 GraphQL（POST，L64）。`.json` 路由是 REST GET → 需要新增一个小型辅助函数。工具注册表是 `(spec, fn)` 元组列表（L287–341）；`_tools()`（L342）在无凭据时返回 3 个公开工具，有凭据时返回 6 个。
- 需更新的测试契约：`tests/test_hackerone_mcp.py:70` 断言公开工具列表恰为 `["search_disclosed_reports","get_program","get_program_scope"]`；`:76` 断言有凭据时数量为 `6`。新增一个公开工具后，这些变为 `+get_report` 和 `7`。

## 目标

1. 新增一个**公开、无需密钥、只读**的 MCP 工具 `get_report`，返回已披露报告的正文 + 一个小型公开元数据白名单。
2. 优雅降级：正文过短/为空 → 显式信号，让调用方回退到提炼后的模式。
3. 消费逻辑仅接入**可选的挖掘路径**（`skills/hunt-dispatch/SKILL.md` 中的 LLM 层指令），与 `/intel` 已有的 MCP 调用方式一致。
4. 所有现有护栏保持通过；`$0`/无网络的默认路径不受影响。

## 非目标

- 不存储、缓存或提交任何报告正文（那是方案 C，已推迟）。
- 不批量抓取，不改动 `harvest_h1.py` / `research/reports/`。
- 不提供获取更完整正文的认证/cookie 路径。
- 不改动 `engine/engine.py` 的 `map()`/`recon()`/`rank()` 或默认阶段。
- 不改动 433 条引用的语料库内容。
- 不编辑任何 `hunt-*` 技能正文（消费由 `commands/hunt.md` 中的搜索驱动）。
- 不修改安装程序（B 不随附文件 → 不触发 `install-smoke.yml`）。

## 反目标（即使“能跑”也算失败）

- 任何报告正文被提交到仓库，或被写入受跟踪文件。
- 在默认 `recon`/`rank`/`map` 路径中发起实时 H1 网络调用。
- 静默破坏“3 个公开工具”的契约。
- 返回原始 `.json` 对象（它包含 `is_triager`、成员标志、reporter/team 对象）——只能返回经过审查的公开子集。

## 约束

- 兼容 Python 3.9（runtime-tests 矩阵运行 3.9 和 3.12），仅用标准库（`urllib`），与 `server.py` 的其余部分保持一致。
- 复用现有的浏览器 `HEADERS`、`TIMEOUT`，以及 `_graphql` 的错误映射风格。
- 与其它工具一样带有 `readOnlyHint: True` 注解。
- 输入经过校验，report id 在接触 URL 前必须为整数（无注入面；无需 GraphQL 转义）。
- leak-guard：新增文本/测试不得包含客户标识符（像 `826361` 这样的报告 id 是通用的，没问题）。

## 考虑过的方案

- **A——把提炼后的语料库安装到 `references/`。** 零网络、零法律风险，但随附的模式摘要已经塑造了 SKILL 正文。只是可信度润色，不是能力跃升。_作为主方案被否决；_ 之后可作为可选的廉价附加项。
- **B——实时临时的 `get_report` MCP 工具，在可选的挖掘路径中消费。** _已选定。_ 能力跃升、边界安全（不存储任何内容）、默认无需密钥、可选闸门控制、惰性（一个工具 + 一条指令），并叠加了 MCP 投入的价值。
- **C——操作者本地预先抓取的缓存（`research/reports/raw`）。** 正文更完整、挖掘时无延迟，但增加了前置步骤和更多引擎代码；纯 Python 引擎消费该缓存比 B 的实时工具带来更大的攻击面。_已推迟_——之后可在 B 之上叠加而无需返工（相同的 report-id 键）。

维护者于 2026-11-19 选定 **B**。

## 实现方式——已作出的决定

### 新的 REST 辅助函数（位于 `server.py`）

`_report_json(rid: int) -> dict`——使用现有的 `HEADERS` 和 `TIMEOUT` 发起 `GET https://hackerone.com/reports/{rid}.json`；将 `HTTPError 404` 映射为 `ToolError`（"report not found or not disclosed"）；其它非 200 / URLError → `ToolError`，风格与 `_graphql` 相同。返回解析后的 JSON 字典（由调用方提取白名单——辅助函数本身不会向上泄露）。

### 工具 `get_report(args)`（注册表的公开部分，位于凭据闸门之前）

- **输入：** `id`（整数或数字字符串）或 `url`（`https://hackerone.com/reports/<id>`，解析末尾数字）二者恰选其一。都未提供/都提供/非数字 → `InvalidParams`（映射到 JSON-RPC `-32602`，与现有未知工具/参数约定一致）。
- **获取：** `_report_json(rid)`。
- **返回（仅白名单）——关键路径已于 2026-11-19 针对 `reports/826361.json` 实时核实：**
  `{ id (int), url (str), title (str), severity (from `severity_rating`, str),
   substate (str), is_published (bool), disclosed_at (str),
   bounty (from `formatted_bounty`, present only if `has_bounty?`),
   body (from `vulnerability_information`, or ""), body_len (int) }`。
  当 `body` 为空/过短时，包含 `note: "no/thin public body — fall back to the distilled pattern in docs/disclosed-reports/"`。**绝不**返回 `reporter`、`team`、`voters`、`is_triager?`、`can_view_*`、`abilities` 或原始对象——这些都存在于 `.json` 中，必须丢弃。
- **注解：** `_RO`（`readOnlyHint: True, openWorldHint: True`）。
- **认证：** 公开、无需密钥——注册在公开组；不加入有凭据集合。
- **礼貌性：** 每次调用一次 GET，不循环。挖掘指令只对当前漏洞类别**排名第一**的引用报告调用它，而不是对每条引用调用。

### 消费逻辑接线（LLM 层，仅可选路径）——搜索驱动

2026-11-19 决定（解决了 builder-check 缺口 1）：消费步骤是**自包含的**，不依赖各个 `hunt-*` 技能正文中引用的报告 ID。在 **`commands/hunt.md` step-4（active testing）** 中添加一条简短指令——那是探测开始的挖掘时高度：

> 在项目中测试某个漏洞类别时，调用
> `search_disclosed_reports(query=<vuln-class>, program=<handle>)`，然后调用
> `get_report(url=<top result's url>)`（搜索暴露的是 `url`，而非裸 id），
> 阅读报告正文，并在实时目标上复现完全一致的
> 技术/绕过手法。如果正文过短/为空，回退到提炼后的模式。

它在使用点触发，通过 `search_disclosed_reports` 自行生成报告 ID（因此**不**依赖埋在技能正文中的精选引用），并产生**实时的、按项目限定范围的**先例。仅限 LLM 层 → 确定性的 `$0` 默认路径不受影响。不编辑任何 `hunt-*` 技能正文，也不编辑 `docs/disclosed-reports/` 语料库内容。

为什么不用 `hunt-dispatch`：它是纯加载器（“不要在此运行探测”）；一个休眠的加载器层指令可能不会在使用点稍后触发。为什么不用语料库驱动（在每个技能正文中写使用点语句）：会触及约 30 个技能，并有 `skill-lint` / `gen_skill_index` 漂移的风险（本设计正是要避免这一点），相比按项目限定范围的实时搜索并没有质量收益。

### 测试

更新 `tests/test_hackerone_mcp.py:70`（公开列表 `+get_report`）和 `:76`（数量 `6`→`7`）。为 `get_report` 添加模拟 REST GET 的测试（mock 必须通过 URL 区分 `.json` GET 与 GraphQL POST）：完整正文、空正文（→ `note`）、404（→ ToolError），以及错误输入（都未提供/都提供/非数字 → InvalidParams）。

## 验收闸门（必须全部保持通过）

- `PYTHONPATH=".:engine" python3 -m unittest discover -s tests`（包括更新后的 + 新增的 `test_hackerone_mcp.py`）以及 `-s engine`——86 个测试，**通过 `runtime-tests.yml`** 在 Python 3.9 **和** 3.12 上运行。
- `skill-lint.yml`——**不触发**（无 `skills/**` 变更；消费逻辑位于 `commands/hunt.md`）。影响范围是 `mcp/hackerone/server.py` + `tests/**` + `commands/hunt.md`。
- `leak-guard.yml`——每个 PR 都会运行；新增文本/测试必须不含标识符。
- `doc-count-check.yml`——由 `commands/hunt.md` 的编辑触发；新增指令不得改变任何被计数的行/数字，也不得改变带计数的正则目标。只添加正文；运行 `check_doc_counts.py` 确认通过。
- 实时冒烟：启动服务器，`tools/list` 在公开集合中显示 `get_report`；对一个已知已披露 id 发起一次真实的 `get_report` 调用，返回正文。
- 人工确认：没有任何报告正文写入受跟踪文件；`git status` 不显示 `research/reports/raw/` 产物。

## 留给构建者的内容

- 空正文时的 `note` 文本，以及判定为“过短”的 body_len 阈值。
- `commands/hunt.md` step-4 的确切措辞（仅正文；保持 `doc-count-check` 通过）。
- 在 `.json` GET 与 GraphQL POST 之间路由的测试 mock 管道。
- `get_report` 输入校验分支的确切顺序，以及如何从 `search_disclosed_reports` 输出中取“排名第一的结果”（它返回排序列表 → 取第一个）。

## 发布

从 `main` 拉出单个分支（绝不直接提交到 `main`），一个 PR，提交中带署名 `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`，PR 中带 `🤖 Generated with [Claude Code]` 页脚。在本地 + CI 上完整闸门全部通过后合并。
