> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/cbh-cli.md](../cbh-cli.md)

# `cbh` —— claude-bughunter CLI

> **次要接口——斜杠命令才是首选。** 在 Claude Code 对话中，请使用斜杠命令（`/recon`、`/hunt`、`/triage`、`/report`、`/validate`、`/chain`、`/autopilot`、`/scope` 等）——它们能发挥完整的技能内容和 LLM 的判断力。
>
> `cbh` 是**终端原生的确定性运行器**——当你不在 Claude Code 中、在 CI/CD 中做自动化、执行定期侦察，或需要可复现地验证实验环境时使用它。同样的技能，不同的执行模型。
>
> **可用方式——运行 `cbh` 的三种途径：**
>
> 1. **从 git 克隆运行**（无需安装）：`python3 scripts/cbh.py <cmd>`——使用实时的 `skills/` + `docs/disclosed-reports/`。
> 2. **独立安装**（无需仓库即可工作）：`pipx install claude-bughunter`（已发布，可固定版本；或 `pipx install git+https://github.com/elementalsouls/Claude-BugHunter` 获取 main 最新代码，或在克隆目录中执行 `pip install .`）。它会提供全局的 `cbh`，背后是内置的技能索引；侦察输出写入 `./recon/`（可用 `--out` 覆盖），技能/报告指针则链接到 GitHub。
> 3. 它**不**随插件发布——插件只提供技能和斜杠命令。
>
> 编辑技能后请重新生成内置索引：`python3 scripts/gen_skill_index.py`。

## 何时使用 `cbh` 而非斜杠命令

| 使用场景                             | 选用方式                                                           |
| ------------------------------------ | ------------------------------------------------------------------ |
| 以对话方式挖掘新目标、需要运用判断力 | Claude Code 中的**斜杠命令**（`/hunt`、`/triage` 等）              |
| 跨多个原语构建利用链                 | **斜杠命令**——LLM 在对话中保持状态                                 |
| 定时 / CI / 脚本化运行               | **`cbh`**——确定性的退出码，各次运行输出一致                        |
| 批量被动侦察（数百个子域名）         | **`cbh recon`**——真实的 `subfinder`/`dig`/`curl`，流程中不涉及 LLM |
| 验证实验环境 / 复现结论              | **`cbh`**——每份阶段 2 文档中的 curl 命令也都能通过 `cbh` 运行      |
| 未安装 Claude Code 时阅读技能        | **`cbh`** + 浏览 `skills/` 和 `docs/disclosed-reports/`            |
| PR 时的研判闸门 / 提交前检查         | **`cbh triage`**——针对 7-Question Gate 的确定性关键词匹配          |

这两种接口消费相同的内容（`skills/` + `docs/disclosed-reports/`）。由于执行方式不同，产出也不同。请根据场景而非偏好选择。

## CLI 的运行模式

> 仅用标准库，可选 `subfinder` 以获得更丰富的侦察结果。无需构建步骤。
>
> CLI 内有**两种 HTTP 路由模式**——按你的环境选择：
>
> 1. **仅 Curl（默认）**——标准库 HTTP，不依赖 Burp。任何装有 Python 3.9+ 的笔记本都能运行。
> 2. **Burp Suite 集成**——`--burp` 标志将所有请求路由经 Burp 代理（默认 `127.0.0.1:8080`）。请求和响应会出现在 Proxy → HTTP history 中；你可以把任意一条发送到 Repeater/Intruder/Scanner/Collaborator。可配合 **Burp MCP 服务器**（端口 9876）进行 Claude Code 对话式挖掘。

## 安装

```bash
# Symlink the script to PATH (Linux / macOS)
chmod +x scripts/cbh.py
ln -sf "$(pwd)/scripts/cbh.py" /usr/local/bin/cbh

# Verify
cbh --help
```

或者在仓库检出目录中直接运行：

```bash
scripts/cbh.py --help
```

## 运行模式

### 模式 1——仅 Curl（默认）

开箱即用。所有 HTTP 流量通过 Python `urllib` 发送。无需 Burp。

```bash
cbh recon hackerone.com
cbh classify "https://api.target.com/v1/users/42?next=..."
```

### 模式 2——Burp Suite Pro 集成

两个集成点：

**A. `--burp` 标志——代理路由。** 将 `cbh` 发出的每个 HTTP 请求都经 Burp 代理路由。每个请求和响应都会出现在 Burp Proxy → HTTP history 中，完整捕获请求/响应以供重放。

```bash
# Start Burp Suite Pro, ensure Proxy listener is on 127.0.0.1:8080
cbh recon hackerone.com --burp
cbh classify "https://target.com/api/users/42" --burp

# Or use a custom proxy URL (Burp on a different port, mitmproxy, ZAP, etc.)
cbh recon hackerone.com --proxy http://127.0.0.1:8081

# Or set the env var once
export CBH_BURP_PROXY=http://127.0.0.1:8080
cbh recon target.com   # auto-detected
```

之后会发生什么：`cbh recon` 探测过的每个主机都会出现在 Burp 的 Target → Site map 中。每个提取到标题的存活主机离 Repeater 只有一次点击。实际的攻击由你在 Burp 中发起；`cbh` 完成了批量发现和分类。

**B. Burp MCP——通过 Claude Code 进行对话式挖掘。** 如果你已安装 Burp MCP 服务器 BApp 扩展（典型端口 `127.0.0.1:9876`），并通过 `claude mcp add burp -s user -- java -jar ~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar` 将其注册到 Claude Code，就可以完全在 Claude 对话中完成挖掘循环：

```
You:  cbh classified /api/users/42 as IDOR-prone. Send it to Burp Repeater
      with X-User-Id: 99 swapped in.
LLM:  [uses Burp MCP tool calls: get last response, send to Repeater with
       header swap, returns the new response]
You:  Looks like cross-tenant read. Apply triage-validation 7-Question Gate.
LLM:  [reads hunt-idor + triage-validation skills, runs 7Q against the
       captured req/resp pair, returns PASS/DOWNGRADE/KILL]
```

这种模式体验最顺滑——LLM 在查阅技能内容的同时通过 MCP 驱动 Burp。`cbh` 与 Burp MCP 是互补的：`cbh` 擅长批量分类 + 结构化研判；Burp MCP 擅长深度的单请求分析。

### 何时使用哪种模式

| 阶段                                                | 仅 Curl | Burp 代理              | Burp MCP            |
| --------------------------------------------------- | ------- | ---------------------- | ------------------- |
| 侦察（批量子域名 + 对 50+ 主机做 HTTP 探测）        | ✓ 最快  | ✓ + 审计记录           | 大材小用            |
| 单 URL 分类                                         | ✓       | ✓ + 捕获流量           | ✓（对话式）         |
| 细粒度请求篡改（替换请求头、fuzz 请求体、Intruder） | 很痛苦  | ✓（Repeater/Intruder） | ✓（LLM 驱动）       |
| 研判 + 起草报告                                     | ✓       | ✓                      | ✓                   |
| 纪律规则执行（OOB 闸门、标记纪律、响应体差异对比）  | 手动    | 手动                   | ✓（LLM 可执行规则） |

**操作者默认选择：** 如果 Burp Suite Pro 已打开，使用 `--burp` 模式；否则使用仅 curl 模式。若希望在 Claude Code 中最大程度由 LLM 驱动工作流，则使用 Burp MCP 模式。

---

## 子命令

### `cbh recon <target>`——被动侦察 + 存活主机探测

```bash
cbh recon hackerone.com
```

处理流程（按顺序）：

1. **被动子域名枚举**——`crt.sh` 证书透明度日志（始终可用，无需密钥）+ `subfinder`（若已安装），合并并去重。
2. **DNS 解析**——使用标准库 `socket.getaddrinfo()`，以规避在 macOS arm64 上有记录的 `dnsx` 段错误问题（见 `web2-recon` 操作者说明）。
3. **HTTP 探测**——并发（10 线程）`urllib.request` → 状态码、Server 头、X-Powered-By、X-Drupal-Cache，以及 `<title>` 提取。重定向按其首个响应状态记录，不请求目标地址。
4. **汇总**——写入 `recon/<target>/RECON_SUMMARY.md`，包含存活主机表格以及指向 `classify` 的“建议下一步”指引。

输出：

- `recon/<target>/subdomains.txt`
- `recon/<target>/resolved.txt`
- `recon/<target>/live-hosts.json`
- `recon/<target>/RECON_SUMMARY.md`
- `recon/<target>/manifest.json`——**侦察→挖掘的交接契约**（[`docs/recon-manifest.md`](recon-manifest.md)）

### `cbh surface <target>`——基于侦察清单的排序攻击面

```bash
cbh surface hackerone.com
```

读取 `recon/<target>/manifest.json`，打印排序后的 **P1 / P2 / Kill** 攻击面（api/auth/admin 主机 → P1；静态/CDN → Kill）。同一份清单也是 `hunt <target>` 用于生成 `scope.md` + `notes.md` 初始内容的输入，`offensive-osint` 技能会向其追加密钥/身份架构数据。这是 `/surface` 斜杠命令的确定性后端。完整契约见 [`docs/recon-manifest.md`](recon-manifest.md)。

### `cbh classify <url>`——将 URL 模式匹配到 hunt-* 技能

```bash
cbh classify "https://api.target.com/v1/users/42?next=https://evil.com"
```

两阶段匹配器：

1. **URL 模式触发器**（高置信度）——19 条人工整理的正则，将 URL 形态映射到 `hunt-*` 技能名称。示例：
   - `[?&](url|next|redirect|return)=` → `hunt-ssrf`
   - `/api/users/{id}` → `hunt-idor` + `hunt-api-misconfig`
   - `/graphql` → `hunt-graphql`
   - `/oauth/(authorize|token|callback)` → `hunt-oauth`
   - `/_layouts/15/` 或 `/_vti_bin/` → `hunt-sharepoint`
   - `/functionRouter` → `hunt-rce` + `hunt-ssti`（Spring Cloud Function CVE-2022-22963）
   - `/cli` 或 `/jnlpJars` → `hunt-rce`（Jenkins CVE-2024-23897）
2. **描述关键词匹配**（较低置信度）——与各技能 `description:` frontmatter 的关键词重叠度。

输出包含指向 `docs/disclosed-reports/<skill>.md` 中匹配技能的模式库文档的指引（若存在）。

### `cbh triage <finding.md>`——7-Question Gate

```bash
cbh triage findings/idor-2026-05-15.md
```

针对发现项文本运行 `triage-validation` 技能中的全部 7 个问题。返回：

- **PASS**——全部 7 问都有证据作答。可进入 `cbh report`。
- **DOWNGRADE**——恰好有一个问题未通过，且是 Q2（严重性）或 Q5（重复）。可继续，但需调低严重性主张。
- **KILL**——其他任何失败情形：除 Q2 或 Q5 之外的单个问题失败（包括 Q7 命中永不提交清单：self-XSS、缺失安全响应头等），或有两个及以上问题失败。按 `triage-validation` 纪律：不要起草报告。

闸门按问题匹配关键词信号；缺少证据视为“未作答”。这能捕获最常见的阶段 2D 已验证误报（FP）形态：

- Q1 缺少 curl/POST/GET → 该发现项实际上未经测试
- Q6 缺少“leaked / exfiltrated / oob callback”→ 影响仅为“技术上可能”
- Q7 命中“self-xss / rate-limit only / clickjacking”→ 自动 KILL

### `cbh report <finding.md> [--platform h1|hackerone|bugcrowd|intigriti|immunefi] [--reporter handle] [--out path]`

```bash
cbh report findings/idor-2026-05-15.md --platform bugcrowd --out submissions/h1-draft.md
```

`--platform hackerone` 是 `h1` 的别名。**Reporter** 一行来自 `--reporter`，否则取自 `CBH_REPORTER` 环境变量，再否则使用 `(your handle)` 占位符——它绝不会使用你的操作系统登录名。

解析发现项的 YAML frontmatter 和章节标题，生成针对平台的草稿：

- **H1**——通用模板；CVSS 可选。
- **Bugcrowd**——增加 VRT 映射 + 严重等级申诉段落（遵循 `bugcrowd-reporting` 技能）。
- **Intigriti**——通用模板 + CVSS 3.1 向量槽位。
- **Immunefi**——要求 Foundry PoC 的结构；预填 `forge test --match-test` 调用。

识别的 `##` 标题：Summary / Description；Steps / Reproduction / Proof of Concept / PoC；Impact；Remediation / Fix / Mitigation / Recommendations。标题可以在关键词后加词（`## Steps to reproduce`），也可以在前面加一个限定词（`## Recommended Fix`、`## Suggested remediation`），这样 report-writing 技能的模板和 `cbh report` 的草稿都能被解析。

发现项文本未包含相关章节的地方，草稿中会留有 `(fill in)` 占位符。**CLI 从不编造内容**——每个占位符都由操作者负责填写。

### `cbh scope import <program> [-o scope.md]`——项目范围 → `scope.md`

```bash
cbh scope import h1:acme -o ~/Targets/acme/scope.md          # HackerOne
cbh scope import bugcrowd:acme-mbb -o scope.md                # Bugcrowd (engagement slug)
cbh scope import intigriti:acme/acmebbp -o scope.md           # Intigriti (company/handle)
cbh scope import https://yeswehack.com/programs/acme          # a program URL works too; no -o prints
cbh scope import --json acme-scope.json -o scope.md           # HackerOne MCP output (private programs)
pbpaste | cbh scope import --text - --name acme -o scope.md   # pasted program-page text
```

填充 `## In scope` / `## Out of scope` 章节，供 `engine/scope.py`（以及 `/scope`）执行校验。公开项目来自 [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data)，这是每小时更新、MIT 许可的 HackerOne、Bugcrowd、Intigriti 和 YesWeHack 范围转储；文件缓存在 `~/.cache/claude-bughunter/` 下 6 小时（用 `--refresh` 强制刷新，用 `--data FILE` 使用本地副本，用 `CBH_CACHE_DIR` 移动缓存位置）。无需 API 密钥。对于私有 HackerOne 项目，将 HackerOne MCP 服务器的 `get_my_program`（或 `get_program_scope`）结果保存到文件，并用 `--json` 传入。`get_program_scope` 会报告 `scope_total` / `scope_returned`（以及 `scope_truncated`）；当返回的资产少于项目实际拥有时，导入会被拒绝，而不是静默丢弃缺失的拒绝规则。

导入器**默认拒绝（fail closed）**——无人值守引擎信任的正是范围闸门：

| 项目资产                                                                                                          | 转换结果                                                                                                                                                                          |
| ----------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `app.example.com`, `https://app.example.com:8443/`                                                                | `re:^app\.example\.com$`——精确主机规则。裸的 `app.example.com` 规则还会放行所有子域名。                                                                                           |
| `*.example.com`, `http://*.example.com/*`                                                                         | `*.example.com`（子域名；仅当明确列出时才包含根域 apex）                                                                                                                          |
| `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/48`, `198.51.100.0 - 198.51.100.255`                                 | IP / CIDR 规则（范围转换为覆盖它的 CIDR）                                                                                                                                         |
| `*.brand.{com,jp}`, `a.example.com,b.example.com`                                                                 | 每个条目一条规则                                                                                                                                                                  |
| 任意类型的范围外主机、范围外的 `www.*.example.com`                                                                | 拒绝规则（中间标签通配符转为正则）                                                                                                                                                |
| `https://api.example.com/v1/users`（一个路径）                                                                    | **待审核（review）**：范围按主机检查，因此限定路径的资产会连同建议规则一起列出，而不会被导入。如果整个主机已在范围内，则作为已覆盖项丢弃。                                        |
| 范围外的 `https://example.com/blog`                                                                               | **待审核（review）**：“不要测试 /blog”——主机检查无法执行的路径级排除                                                                                                              |
| `<your-tenant>.example.com`, `app[.staging].example.com`、自由文本、`co.uk`、中间标签的范围内通配符、被遮盖的条目 | **待审核（review）**                                                                                                                                                              |
| 移动应用 ID、源代码、硬件、可执行文件                                                                             | `## Other assets`，仅供参考                                                                                                                                                       |
| 一份 HackerOne 导出，其 `scope_returned` 小于 `scope_total`（或设置了 `scope_truncated`）                         | **拒绝（refused）**：被丢弃的尾部往往包含范围外的拒绝规则，若使用范围内通配符就会放行这些主机。请重新获取完整导出；`--allow-partial` 仍会导入，但会在 `scope.md` 中写入警告标记。 |

导入的条目位于 `<!-- cbh-import:start -->` / `<!-- cbh-import:end -->` 之间。对已有 `scope.md` 再次运行导入时，只会替换这两个块：你手动添加的规则、Focus areas，以及由侦察填充的主机章节都会保留，模板中的 `(paste …)` 占位符则会被移除。赏金资格、最高严重等级（或 Intigriti 档位）和项目说明会随每条规则行一并保留。`--text` 还会将研究人员行为规则（速率限制、必需请求头、自动化与 DoS 条款、测试账号域名）提取到 `## Engagement rules / safe harbor` 供你核对。

在 bounty-targets-data 中所有公开项目（939 个项目、52,947 项资产）上校验：HackerOne 主机资产有 97.5%、Intigriti 有 91%、YesWeHack 有 90%、Bugcrowd 有 68%（其公开转储会遮盖部分目标）被转换为规则；其余为限定路径、占位符或自由文本条目，会列出以待审核。对于全部 939 个项目，每条规则都能通过 `engine/scope.py` 往返转换，每个声明的资产都被放行，精确主机的任何子域名都不被放行，每条拒绝规则都会拒绝其主机，且重复导入是幂等的。

## 组合示例——完整评估项目循环

```bash
# Day 1 — intake
cbh scope import h1:target -o ~/Targets/target/scope.md   # then read "## Needs manual review"
cbh recon target.com
# → recon/target.com/RECON_SUMMARY.md

# Day 2 — hunt
# Find an interesting URL in the recon summary, classify it
cbh classify "https://api.target.com/v1/users/42?token=abc"
# → matches hunt-idor + hunt-api-misconfig + hunt-ssrf
# → read docs/disclosed-reports/hunt-idor.md for the IDOR pattern library

# Day 3 — validate
# Wrote the finding up as a markdown
cbh triage findings/idor.md
# → PASS — eligible for report drafting

# Day 4 — submit
cbh report findings/idor.md --platform h1 --out drafts/h1-draft.md
# Review the draft, fill in placeholders, attach evidence, submit
```

## CLI 不做什么

- **不会自动攻击。** 它只呈现候选目标并应用纪律规则。实际的探测由操作者执行。
- **不会编造发现项内容。** 没有来源文本的章节会变成 `(fill in)` 占位符。
- **不会绕过平台规则。** Bugcrowd VRT 映射留给操作者决定——CLI 只输出结构槽位，而不是代替你做选择。
- **不会替代技能内容。** CLI 只是进入技能内容的路由器；操作者级的深度内容仍在技能中。

## 为什么存在

其他漏洞赏金工具链要么 (a) 是只有 payload 列表、没有方法论，要么 (b) 是只有方法论 PDF、没有运行器。这个 CLI 在两者之间架起桥梁：它消费仓库中的技能内容，并产出评估项目各阶段的输出。`recon → classify → triage → report` 流程与 `bb-methodology` 描述的 6 阶段工作流相呼应，并在研判闸门以程序化方式执行 `triage-validation` 的纪律规则。

对于资深渗透测试人员：它是一个生产力倍增器，把枯燥的编排工作接管过去，让你专注于有趣的部分。

对于初级研究人员：它是一道护栏，防止最常见的三类 N/A 提交（没有真实 HTTP 测试、没有具体影响、发现项在永不提交清单上）。

**选择而非教条：** 没有 Burp 的操作者使用仅 curl 模式；使用 Burp Pro 的操作者通过 `--burp` 路由；同时使用 Burp + MCP 的操作者完全在 Claude Code 对话中驱动一切。三种方式都得到一等支持。
