简体中文 | [English](README.md)

> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[README.md](README.md)

![claude-bughunter banner](assets/banner-v2.svg)

# claude-bughunter

> 一个自包含的 Claude 技能（skill）包，用于漏洞挖掘与外部红队工作 · **87 个技能** · 17 个斜杠命令 · **681 个已公开披露报告模式**（其中 633 个现已逐条引用且可审计），覆盖 24 个核心漏洞类别 · 企业身份与基础设施攻击矩阵 · 评估项目文件夹脚手架 · Burp MCP 集成 · 已在经授权的红队和漏洞挖掘评估项目中久经实战检验，并覆盖公开训练平台（DVWA、OWASP Juice Shop、Hacker101、testphp.vulnweb.com）。

作者：**[Sachin Sharma](https://www.linkedin.com/in/sachinsharma8080/)** —— 漏洞挖掘与 GenAI 安全研究。

<p align="center">
  <sub>SPONSORED BY</sub>
  <br/>
  <br/>
  <a href="https://www.apismart.ai/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/apismart-dark.png">
      <img alt="ApiSmart" src="assets/sponsors/apismart-light.png" height="28" align="middle">
    </picture>
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://threatwatch360.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/tw360-badge-dark.svg">
      <img alt="ThreatWatch360" src="assets/sponsors/tw360-badge-light.svg" height="26" align="middle">
    </picture>
  </a>
</p>

---

## 这是什么？

`claude-bughunter` 是一个可直接安装的 [Claude Code skills 系统](https://docs.claude.com/en/docs/claude-code/skills) 技能包。安装一次，Claude Code 便不再是聊天机器人，而开始表现得像一位资深漏洞挖掘研究员或红队操作者：它了解相关技术、攻击链模板、VRT 映射、平台 CVE 攻击链以及证据规范——并且始终保持在授权范围内。

它由四层叠加而成：

- **思考** — `bb-methodology` + `redteam-mindset`：5 阶段非线性工作流、批判性思维框架，以及红队操作者纪律。
- **挖掘 Web 应用** — 58 个 `hunt-*` 技能，整理自 681 份已公开的 HackerOne 报告：按漏洞类别划分的检测模式、payload、绕过表和攻击链模板。
- **打击外围** — 企业平台攻击链（M365/Entra、Okta、vCenter、SSL-VPN 设备、SharePoint、云 IAM）：当前的 2024–2026 CVE 攻击链 + 凭据获取后提权。
- **交付** — `triage-validation` + 报告 + `evidence-hygiene`：7-Question Gate、VRT 感知的严重等级、OOS 反驳话术、PII 打码，以及红队交付物。

全部按主题自动触发——用日常英语描述你在测试什么，相关技能就会加载。无需按名称调用。

---

## 快速开始

**方式 A — 作为 Claude Code 插件安装（推荐）。** 在 Claude Code 内执行：

```text
/plugin marketplace add elementalsouls/Claude-BugHunter
/plugin install claude-bughunter@elementalsouls
```

全部 87 个技能 + 17 个命令都会以 `claude-bughunter:` 命名空间加载，并随插件版本升级而更新——无需把文件复制到 `~/.claude/`。

**HackerOne 账号是可选的。** 安装时会询问 HackerOne API 用户名和令牌。它们仅用于让 HackerOne MCP 读取你的私有项目和自己的报告；如果不需要，两项留空即可。所有技能、命令以及 MCP 的公开工具（重复报告搜索、项目范围）在没有它们的情况下都能正常工作。

**方式 B — 复制安装（不使用插件系统 / 固定到某个克隆）：**

```bash
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter
```

```bash
# macOS / Linux
bash scripts/install.sh

# Windows (PowerShell)
pwsh ./scripts/install.ps1
```

两者都会把技能 + 命令复制到 `~/.claude/`（macOS/Linux）或 `%USERPROFILE%\.claude\`（Windows），并配置好 `hunt` 评估项目脚手架。

**各种安装方式分别提供什么：**

| 方式             | 87 个技能 + 17 个斜杠命令              | `cbh` CLI                  | `hunt` 脚手架   |
| ---------------- | -------------------------------------- | -------------------------- | --------------- |
| **A — 插件**     | ✅ 以 `claude-bughunter:` 命名空间加载 | ➕ 单独执行 `pipx install` | ❌ 仅限克隆安装 |
| **B — 复制安装** | ✅ 复制到 `~/.claude/`                 | ✅ 来自克隆                | ✅ 来自克隆     |

插件是获得技能 + 斜杠命令的最快途径。终端原生的
`cbh` 运行器需独立安装 —— `pipx install claude-bughunter`（或 `pipx install git+https://github.com/elementalsouls/Claude-BugHunter` 以获取 main 分支最新代码）
—— 因此插件用户无需完整克隆即可添加它（参见 [`cbh` CLI](docs/cbh-cli.md)）。
`hunt` 评估项目脚手架随克隆提供（方式 B）。

就这样。打开 Claude Code 并用日常英语描述你在测试什么——正确的技能会自动加载，无需按名称调用：

```text
> Testing acme.com — an in-scope HackerOne target. Run recon and rank the surface.

  ⟳ loading skills: web2-recon, offensive-osint, bb-methodology …
    → subdomain enum (subfinder + crt.sh) … 47 hosts
    → live hosts (httpx) … 12 · tech fingerprint … 6 distinct stacks
    → ranked surface: api.acme.com (GraphQL, introspection ON)  ← start here
                      auth.acme.com (OAuth, SSO)               ← hunt-oauth

  Next: want me to probe the GraphQL introspection + OAuth redirect_uri?
```

→ 完整[安装指南](INSTALL.md) · [使用指南](USAGE.md) · [可搜索的技能目录](docs/skills.md)。

> 上述内容是一段示意性的会话记录。要录制你自己的真实演示：`asciinema rec demo.cast` → 上传到 [asciinema.org](https://asciinema.org)，然后把徽章放到这里。

---

## 可在多个智能体运行框架（harness）上运行

![一次安装，多智能体运行框架 —— Claude Code、OpenCode、Codex CLI、Hermes Agent、Google AntiGravity](assets/harness-routing.svg)

这些技能是普通的 [Agent Skills](https://docs.claude.com/en/docs/claude-code/skills)——**Claude Code · OpenCode · OpenAI Codex CLI · Hermes Agent · Google AntiGravity** 都加载同一种 `SKILL.md` 格式。一条命令即可安装到所有这些环境：

```bash
# macOS / Linux
bash scripts/install.sh --all --burp-mcp

# Windows (PowerShell)
pwsh ./scripts/install.ps1 -All -BurpMcp
```

| 运行框架（harness）     | 目标技能目录                                    | 参数                    |
| ----------------------- | ----------------------------------------------- | ----------------------- |
| **Claude Code**（基准） | `~/.claude/skills/`                             | _（默认）_              |
| **OpenCode**            | 读取 `~/.claude/skills/` 与 `~/.agents/skills/` | _（默认）_ / `--agents` |
| **OpenAI Codex CLI**    | `~/.agents/skills/`                             | `--agents`              |
| **Hermes Agent**        | `~/.hermes/skills/`                             | `--hermes`              |
| **Google AntiGravity**  | `~/.gemini/config/skills/`                      | `--antigravity`         |

`--all`（`-All`）会检测已安装的运行框架，并将技能复制到各自路径（`~/.claude/skills`、`~/.agents/skills`、`~/.hermes/skills`、`~/.gemini/config/skills`）；`--burp-mcp`（`-BurpMcp`）把 Burp MCP 服务器接入各个框架。完整的*知识*层可以移植到全部五个框架——斜杠命令和 `/hunt` 引擎按设计仅限 Claude Code 使用。

→ [多运行框架指南](docs/multi-harness.md)

---

## Star 历史

<a href="https://github.com/elementalsouls/Claude-BugHunter/stargazers">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="assets/star-history-dark.svg" />
   <source media="(prefers-color-scheme: light)" srcset="assets/star-history-light.svg" />
   <img alt="Star history chart for Claude-BugHunter" src="assets/star-history-light.svg" width="840" />
 </picture>
</a>

<sub>图表自托管——用 `python3 scripts/gen_star_history.py` 重新生成（需要 `gh auth login`）。
每天通过 `.github/workflows/star-history.yml` 自动刷新。</sub>

---

## 范围——这个包适用于什么，不适用于什么

本包覆盖**外部攻击面**——即无需先攻破某个内部端点即可从互联网到达的任何内容。

### 范围内

- **漏洞赏金挖掘** — Web 应用、API、SaaS、GraphQL、OAuth、JWT、文件上传、IDOR、SSRF、RCE 攻击链
- **Web 应用渗透测试** — 按 OWASP 映射的漏洞类别提供完整的 hunt-* 覆盖 + 纪律规则
- **公开漏洞利用研究** — 扫描器/CVE 研判、Exploit-DB/Metasploit/PoC 检索，以及针对面向互联网服务的修改/编译
- **外部红队评估项目** — 针对面向互联网的企业资产的初始访问：M365 / Entra ID、作为 IdP 的 Okta、本地部署 SharePoint（ToolShell + 遗留 SOAP）、VMware vCenter / Workspace ONE、SSL VPN 设备（Cisco / Fortinet / Citrix / Palo Alto / Pulse / SonicWall / F5）、Android APK 红队、供应链侦察
- **云配置错误 + 凭据后提权** — 公开 S3、IMDS 攻击链、STS AssumeRole、跨账号 confused-deputy
- **侦察 + OSINT** — 子域名枚举、身份基础设施测绘、证书透明度、JS 分析、密钥扫描
- **报告** — HackerOne、Bugcrowd（VRT 感知）、Intigriti、Immunefi，以及面向客户的客户红队交付物格式

### 范围外（有意为之——不是缺口，而是设计决策）

- **内部 Active Directory 攻击** — BloodHound、Kerberoasting、ASREProast、DCSync、Pass-the-Hash、AD CS 滥用、ntlmrelayx、Responder、PetitPotam 等。风险特征不同；需要不同的工具和判断。**属于未来的技能包，而非本包。**
- **C2 框架** — Cobalt Strike、Sliver、Mythic、Havoc、BRC4 战术。在纯外部评估项目模型下属范围外。
- **后渗透 / 持久化 / 横向移动** — Mimikatz/comsvcs 的 LSASS 转储、golden/silver 票据、命名管道伪装、持久化（注册表、计划任务、WMI 事件、COM 劫持）、令牌窃取。这些都在外围已被攻破之后才发生——属于另一个技能包的领域。
- **规避** — AMSI 绕过、ETW 修补、AV/EDR 绕过。与上面的 C2 战术绑定。
- **iOS 渗透测试 / 硬件 / RF / ICS** — 按设计属于范围外。
- **二进制漏洞利用 / 内核 pwn / 浏览器内部机制** — 属于不同的技能宇宙。

如果你正在执行包含通过 Kerberos 进行域接管攻击链或横向移动的内部红队，**本包在这些阶段帮不了你**——我们宁愿提前说明，而不是让你在评估项目中途才发现。向内部红队工具（Impacket、NetExec、CrackMapExec、Rubeus、Certify、BloodHound）的外部攻击面交接有意被排除在我们的范围之外。**对内部 AD 和后渗透的覆盖可能会在未来的更新中提供。**

---

## 包内有什么

**87 个技能**，按主题自动加载——无需按名称调用。覆盖整个外部攻击面：

| 类别                     | 数量 | 示例                                                                                    |
| ------------------------ | ---- | --------------------------------------------------------------------------------------- |
| 挖掘 —— Web 应用漏洞类别 | 58   | XSS、SQLi、SSRF、IDOR、LFI、SSTI、XXE、CSRF、CORS、开放重定向、SharePoint、ASP.NET/NTLM |
| 企业平台攻击 ★           | 10   | M365/Entra、Okta、cloud-IAM-deep、vCenter、企业 VPN、APK/iOS 红队流水线、供应链侦察     |
| 报告与验证               | 7    | triage-validation、evidence-hygiene、report-writing、bugcrowd-reporting                 |
| 侦察与 OSINT             | 5    | web2-recon、offensive-osint、osint-methodology、recon-scope-triage                      |
| 方法论与思维模式         | 7    | bb-methodology、bug-bounty、redteam-mindset、bb-local-toolkit、exploit-research         |

完整可搜索目录 → **[docs/skills.md](docs/skills.md)**。此外还附带 **17 个斜杠命令**（`/hunt`、`/recon`、`/report` 等）和一个确定性的**评估项目引擎**（`engine/`），它负责绘制目标的攻击面，并把每个发现项路由到处理它的技能。

---

## 工作原理

一个 6 阶段、非线性的工作流——**侦察 → 测绘与排序 → 挖掘 → 验证 → 报告**——在代码中强制执行范围，并在提交任何内容之前经过 **7-Question Gate**。有两种驱动方式：

- **日常英语** — 描述你在测试什么，相关技能会自动加载。
- **`/hunt` 脚手架 + `cbh` CLI** — 评估项目文件夹结构、状态与编排。

→ [使用指南与完整示例](USAGE.md) · [6 阶段架构与技能到阶段映射](docs/architecture.md) · [`cbh` CLI](docs/cbh-cli.md)

---

## 授权

这些技能仅用于你**拥有**或已获得**书面授权进行评估**的资产（漏洞赏金项目中范围内的资产、渗透测试合同函、CTF 挑战、你自己的基础设施）。

这些技能包含验证闸门，当你把 Claude 指向未经核实的第三方目标时会自动触发——`triage-validation` 的 7-Question Gate 会明确询问该资产是否在范围内（Q3）以及是否在项目接受的影响列表上（Q2）。`bugcrowd-reporting` 技能包含研究者侧的规范做法（Bugcrowdninja 别名、账号状态恢复、友好测试者姿态），向目标的欺诈团队表明这是合法的授权测试。

本包明确**排除**：针对未授权目标将 0-day 武器化、后渗透工具、恶意软件开发、大规模目标基础设施。完整立场参见 [`SECURITY.md`](SECURITY.md)。

> **提示——Anthropic 运行时网络防护。** Anthropic 的模型会应用实时防护，**默认拦截“漏洞利用或攻击性安全工具开发”**——因此即便是*已授权、范围内*的工作也可能遇到并非本包所致的拒绝。如果你从事授权攻击性安全工作（渗透测试 / 漏洞赏金 / 红队），请注册 Anthropic 免费的、基于申请的 **[Cyber Verification Program (CVP)](https://claude.com/form/cyber-use-case)**，以便针对合法的双用途工作调整防护。（大规模数据外泄和勒索软件开发仍被禁止，且*不可*调整。）详情：[Anthropic — 实时网络防护](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude)。

### 为什么你的模型会在会话中途被切换

与拒绝无关，而且容易被忽略。在 **Opus 5** 上，一小部分较高风险的网络请求——
Anthropic 点名了*漏洞利用生成*、*基于二进制的漏洞扫描*和*渗透测试*——
**会回退到 Opus 4.8**，而不是被拒绝。你会收到一条通知，且回答会标注实际作答的模型，但在长时间的智能体运行中这很容易被滚过去，因此看起来像是 Opus 5 悄悄变差了。参见[为什么 Claude 在对话中切换了模型](https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5)。

该怎么做取决于你实际在做的事：

| 情况                                                       | 有帮助的做法                                                                                                                                                     |
| ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **审计你自己的代码** —— 审查你拥有的仓库中的缺陷           | 直接说明。“对我自己仓库的防御性审查”、“对照 OWASP Top 10 检查这个”、“进行安全重构以修复”能准确描述工作，读起来就是修复工作。这不是变通，这项工作确实是防御性的。 |
| **授权攻击性工作** —— 实战评估项目、用于漏洞赏金提交的 PoC | 这正是本包的用途，受支持的途径是 [CVP](https://claude.com/form/cyber-use-case)。不要为了绕过分类器而把攻击性评估项目改写得看起来像防御性工作——请改为注册。       |
| **你只想关闭切换**                                         | 设置 → 能力（Capabilities）可禁用自动模型切换。                                                                                                                  |

`/hunt` 在第一轮就说明评估项目框架（已授权、范围受限、可修复的发现项），
正是这个原因——评估项目背景应当明确出现在会话中，而非隐含。

---

## 文档

| 文档                                           | 内容                                                                                    |
| ---------------------------------------------- | --------------------------------------------------------------------------------------- |
| [`README.md`](README.md)                       | 本文件——概览、快速开始、范围、技能摘要                                                  |
| [`INSTALL.md`](INSTALL.md)                     | 完整设置，含 Burp MCP 集成和可选的技能再生成器                                          |
| [`USAGE.md`](USAGE.md)                         | 工作流演练 · 决策树 · 完整评估项目示例                                                  |
| [`docs/architecture.md`](docs/architecture.md) | 6 阶段架构 · 技能到阶段映射 · 评估项目组合                                              |
| [`docs/cbh-cli.md`](docs/cbh-cli.md)           | `cbh` CLI——编排侦察 + 分类 + 研判 + 报告的本地运行器                                    |
| [`docs/cve-coverage.md`](docs/cve-coverage.md) | CISA KEV 覆盖快照——通过 `docs/automation/cve-refresh.yml.template` 的工作流模板每周刷新 |
| [`docs/credits.md`](docs/credits.md)           | 完整署名：57 个原创 + 20 个社区 + 8 个内置（vendored）技能                              |
| [`CONTRIBUTING.md`](CONTRIBUTING.md)           | PR 指南 · 技能质量标准 · 范围                                                           |
| [`SECURITY.md`](SECURITY.md)                   | 授权使用立场 · 负责任披露 · 排除内容                                                    |
| [`LICENSE`](LICENSE)                           | MIT                                                                                     |
| [`NOTICE`](NOTICE)                             | 上游技能署名 · 不再分发说明                                                             |
| [`LICENSE-CONTENT`](LICENSE-CONTENT)           | CC BY 4.0（技能方法论、词表、文档）                                                     |

---

## 为什么存在这个项目

大多数漏洞挖掘的 Claude 配置要么过于泛化（一个大的“安全”提示词），要么过于碎片化（你收藏了 30 份已公开披露报告，每次评估项目都重读一遍）。两者都无法扩展到第二个目标之后。

本技能包是在多个授权评估项目中构建并验证的，这些项目暴露了不同的能力缺口：

**漏洞赏金评估项目**——暴露出一个入门级 3 技能栈无法弥补的四个缺口：

1. **没有假设纪律**——在验证之前就写草稿 → 浪费数小时，损害有效性比率
2. **没有针对各项目的报告策略**——VRT 默认值会把本应 P3 的发现项自动降级为 P4
3. **没有评估项目协调**——发现项、证据和提交 ID 散落在各个文件夹
4. **没有证据规范**——截图泄漏了 Cookie 和受害者 PII

**外部红队评估项目**——又暴露出五个被漏洞赏金默认值恶化了的额外缺口：

1. **保守的默认值会撤回真实发现项**——WAPT 思维会在已有防护的目标上过早停止测试，而红队的持续推进本会挖出绕过链 → `redteam-mindset`
2. **没有评估项目中的态势感知**——客户 SOC 在 30 分钟内修补了已确认的 SQLi；外部攻击者在一次实际测试会话中锁定了 14 个账号——没有明确的检测方法论，这两者都无从察觉 → `mid-engagement-ir-detection`
3. **没有企业平台攻击链**——M365 + Entra ID、本地 SharePoint、Cisco SSL VPN、vCenter 和 7 个 Android APK 都需要当前的 2024-2026 CVE 知识和平台特定战术 → `m365-entra-attack`、`okta-attack`、`hunt-sharepoint`、`hunt-aspnet`、`hunt-ntlm-info`、`vmware-vcenter-attack`、`enterprise-vpn-attack`、`apk-redteam-pipeline`
4. **没有面向客户的交付物格式**——漏洞赏金报告模板不适合企业红队，因为后者输出的是 50KB+ 的 MD + DOCX（内含嵌入的截图）→ `redteam-report-template`
5. **没有凭据后的提权模型**——当侦察获得了凭据（AWS 密钥、JWT、GCP JSON）时，不清楚它们能授予什么或如何提权 → `cloud-iam-deep`

按类别划分的 `hunt-*` 技能解决了第零个缺口（_“在 Web 应用里我该找什么”_）——最初那 24 个从 681 份已公开披露的 HackerOne 报告中整理出的模式，以及社区 v3 扩展新增的 20+ 个框架/攻击面技能——Claude 了解的是真实研判员愿意付费的真正的攻击链模板，而不是抽象的 OWASP Top 10。企业平台层和红队战术层解决了单靠漏洞赏金无法解决的：针对受监控企业目标的外部红队评估项目。

---

## 路线图

- [x] HackerOne MCP 集成——[`mcp/hackerone/`](mcp/hackerone/README.md)：已公开披露报告的重复搜索、项目统计与范围；可选的登录模式用于私有项目和你自己的报告
- [ ] 按评估项目的记忆层——跨目标的模式回忆
- [x] 行业特定挖掘技能——`hunt-fintech-graphql` 已交付；`hunt-healthcare-fhir`、`hunt-gov-compliance` 仍待完成
- [x] 项目范围导入器——`cbh scope import` 根据项目公布的范围构建 `scope.md`（HackerOne、Bugcrowd、Intigriti、通过 [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) 获取的 YesWeHack；私有项目使用 HackerOne MCP 输出；或粘贴的项目文本），对任何含糊之处默认拒绝——参见 [`cbh` CLI](docs/cbh-cli.md)
- [ ] 用更新的已公开披露报告刷新 `hunt-*` 技能（重新运行 `public-skills-builder`）
- [ ] 额外的企业平台技能——`citrix-netscaler-deep`、`f5-bigip-attack`、`ad-cs-attack`（AD Certificate Services）
- [ ] 每季度刷新企业 VPN 的 CVE 矩阵以跟踪 2026 年公告
- [ ] 更新架构 SVG 以纳入 7 个技能的企业平台层

---

## 赞助商

<p align="center">
  <a href="https://www.apismart.ai/"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/apismart-dark.png">
    <img alt="ApiSmart" src="assets/sponsors/apismart-light.png" width="210">
  </picture></a>
</p>

**[ApiSmart](https://www.apismart.ai/)** 通过一个 OpenAI 兼容 API 统一领先的 LLM、图像和视频模型。用一个密钥即可切换模型、简化计费，并通过自动故障转移提高可靠性。

<p align="center">
  <a href="https://threatwatch360.com"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/sponsors/tw360-dark.svg">
    <img alt="ThreatWatch360" src="assets/sponsors/tw360-light.svg" width="430">
  </picture></a>
</p>

**[ThreatWatch360](https://threatwatch360.com)** 是一个 AI 驱动的攻击性安全平台：集持续攻击面管理、AI 辅助渗透测试、品牌保护、暗网监控和网络威胁情报于一体。发现项经 PoC 验证，并按业务影响排序——提供信号而非告警疲劳。

---

## 关于

在漏洞赏金评估项目和授权渗透测试中积累的实战战术，被整理成 Claude 技能。平台无关——可以嵌入你已经在用的任何评估项目工作流，或者完全不用。

**作者：** [ElementalSoul](https://github.com/elementalsouls) · GenAI 安全研究

**姊妹项目：** [Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) —— 与本包衔接的侦察阶段配套技能。它的两个侦察技能（`offensive-osint`、`osint-methodology`）**在此处作为规范维护**并再导出到那边，因此两者逐字节一致。**同时安装两者是安全的：**每个包的安装器（macOS/Linux 上为 `install.sh`，Windows 上为 `install.ps1`）都会记录清单，脚本会跳过对相同技能的重复复制，并且 `--uninstall` 会保留仍由另一个包拥有的任何技能——卸载其中一个绝不会破坏另一个。

**内置（vendored）基础：** [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) —— 方法论、验证、报告、payload 库（87 个技能 + 17 个斜杠命令中的 8 个来自此处）

**使用过的生成工具（未内置）：** [shuvonsec/public-skills-builder](https://github.com/shuvonsec/public-skills-builder) —— 用于从 HackerOne 披露报告搭建按类别的技能

**灵感来源：**

- [archangel / douglasday](https://hackerone.com/) —— HackerOne 前十挖掘者；按类别组织技能的模式
- [Trail of Bits — `trailofbits/skills`](https://github.com/trailofbits/skills) —— 技能编写纪律
- [SecSkills — `trilwu/secskills`](https://github.com/trilwu/secskills) —— 子代理模式

**工具清单：**

- [PortSwigger Burp Suite + MCP Server 扩展](https://portswigger.net/burp)
- [ProjectDiscovery](https://github.com/projectdiscovery) —— subfinder · dnsx · httpx · katana · nuclei
- [SecLists](https://github.com/danielmiessler/SecLists) · [Assetnote Wordlists](https://wordlists.assetnote.io/)

## 许可证

本项目采用双许可：

- **代码**（Python 辅助脚本、shell 脚本）—— [MIT](LICENSE)。
- **内容**（技能方法论、词表、正则目录、严重性评分标准、文档）—— [Creative Commons Attribution 4.0 International](LICENSE-CONTENT)（CC BY 4.0）。

精确说明边界：**`*.py`、`*.sh` 及其他源文件为 MIT；`*.md` 文档、词表、正则目录和评分标准为 CC BY 4.0。**

可自由复用内容——包括商业用途——只要署名 **Sachin Sharma / Claude-BugHunter** 并链接回本仓库。上游技能署名参见 [`NOTICE`](NOTICE)。

---

> _“给 Claude 正确的技能，它就不再是聊天机器人。它会变成一名操作者。”_
