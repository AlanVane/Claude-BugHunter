> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[USAGE.md](USAGE.md)

# Claude-BugHunter —— 使用指南

一份实用指南，介绍如何使用 87 技能的 Claude-BugHunter 技能包进行漏洞挖掘（漏洞赏金项目、授权渗透测试、CTF、漏洞研究）**以及针对企业目标的外部红队评估项目**。本文档介绍包内内容、各技能如何组合，以及如何在一个真实的评估项目中从接单到获得赏金（或最终客户交付物）全程使用它。

> 经授权的红队和漏洞赏金评估项目构建并验证——暴露出四个漏洞赏金能力缺口，以及围绕平台攻击链、评估项目中的 IR 检测和面向客户报告另外五个缺口。本文档所述的最终技术栈兼顾这两种模式。

---

## 0. 完全新手？从这里开始

本节面向**从未使用过本包、从未用过 Claude Code，或从未做过漏洞挖掘**的人。如果你已熟悉其中任何一项，可略读到第 1 节。

### 用日常英语说，这个包是什么？

它是一组 87 个 Markdown 文件（称为**技能/skill**）的集合，可把 Claude Code 变成一位有条不紊的漏洞挖掘助手。

没有这个包，问 Claude _“这是 XSS 吗？”_ 只会得到泛泛的回答。安装本包后，同样的问题会加载 `hunt-xss` 技能——其中包含从 681+ 份已公开披露报告中提炼的具体检测模式、曾经奏效的确切 payload，以及一道防止你提交误报漏洞报告的验证闸门。

你不需要“学习”这个包。你只需安装一次，然后用日常英语描述你在测试什么，相关技能会自动加载。你和 Claude 一起阅读它并跟着步骤操作。

### 开始前你确实需要什么

1. **一台运行 macOS、Linux 或 Windows 的笔记本电脑** —— macOS/Linux 使用 bash，Windows 使用原生 PowerShell。
2. **已安装 Claude Code**（来自 https://claude.ai/download ）—— 这是 CLI 应用，不是浏览器里的 Claude.ai。
3. **Claude 付费订阅**（Pro/Team/Max）或带余额的 Anthropic API 密钥。免费的 Claude.ai 不包含 Claude Code。
4. **打开终端应用**，并愿意复制粘贴 3 条命令。
5. **一个你有权测试的目标** —— 意味着：(a) 你拥有它，(b) 它在某个漏洞赏金项目的范围内列表中，(c) 你持有已签署的渗透测试合同函，或 (d) 它是一个故意存在漏洞的练习站点（OWASP Juice Shop、Vulnweb、HackTheBox 等）。

### 你不需要什么

- ❌ 你不需要会写漏洞利用程序。技能内包含可用的 payload。
- ❌ 你不需要会 Burp Suite。它是可选的。技能配合 curl + 浏览器即可工作。
- ❌ 你暂时不需要漏洞赏金账号。你可以先在 OWASP Juice Shop 上练习。
- ❌ 你不需要读完所有 87 个技能。它们会在相关时自动加载。
- ❌ 除 `python --version` 能运行外（macOS/Linux 上运行 `python3 --version`），你不需要了解 Python。

### 你的头 30 分钟

打开终端。复制粘贴对应平台的代码块：

```bash
# macOS / Linux
# 1. Get the bundle
mkdir -p ~/security-research && cd ~/security-research
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter

# 2. Install (copies 87 skills + 17 commands into Claude Code)
bash scripts/install.sh

# 3. Reload your shell so the 'hunt' command becomes available
source ~/.zshrc 2>/dev/null || source ~/.bashrc

# 4. Verify — running 'hunt' with no args should print usage info
hunt
```

```powershell
# Windows (PowerShell)
# 1. Get the bundle
New-Item -ItemType Directory -Force -Path "$HOME\security-research"
cd "$HOME\security-research"
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter

# 2. Install (copies 87 skills + 17 commands into Claude Code)
pwsh ./scripts/install.ps1

# 3. Reload your profile so the 'hunt' command becomes available
. $PROFILE

# 4. Verify — running 'hunt' with no args should print usage info
hunt
```

最后一行应打印：

```
Usage: hunt <target-name>
Creates a new engagement folder at $HUNT_BASE/<target-name>
Default $HUNT_BASE is /Users/you/Targets
```

如果显示 `command not found`（macOS/Linux）或 `not recognized`（Windows），请完全重启终端后再试。仍然失败？前往 [INSTALL.md → 故障排查](INSTALL.md#troubleshooting)。

### 选择一个练习目标

如果是第一次，**还不要把它指向真实的漏洞赏金项目**。先在一个故意存在漏洞的站点上练习，这样在涉及真实利害关系之前你能熟悉工作流。

三个不错的首个目标：

| 目标                          | URL                                                                      | 理由                                                 |
| ----------------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------- |
| **OWASP Juice Shop**          | https://juice-shop.herokuapp.com (或 `docker run bkimminich/juice-shop`) | 专为学习设计，包含每个 OWASP Top 10 漏洞，无授权顾虑 |
| **Acunetix testphp**          | http://testphp.vulnweb.com                                               | 公开、故意存在漏洞、无需注册                         |
| **HackerOne CTF (Hacker101)** | https://www.hacker101.com/                                               | HackerOne 提供的免费 CTF 挑战，有解题演示            |

### 在练习目标上完成你的首次挖掘

```bash
# Set up an engagement folder
hunt juiceshop-practice
cd ~/Targets/juiceshop-practice

# Open Claude Code in this folder
claude
```

Claude Code 打开。你会看到一个等待输入的提示。复制粘贴这段内容：

> _我正在 OWASP Juice Shop 上练习，它运行在 https://juice-shop.herokuapp.com 。这是一个故意存在漏洞的训练应用，没有授权问题。带我找到第一个漏洞——先从如何对这个目标做侦察开始。_

**接下来会发生什么：**

- Claude 读取你的 `CLAUDE.md`（`hunt` 创建的评估项目上下文文件）
- Claude 触发 `bb-methodology`（6 阶段工作流）并带你走完第 1 阶段（范围）
- Claude 询问：_“这是练习 / 训练模式吗？（不进行真实提交，仅供学习。）”_ —— 回答**是**
- Claude 触发 `web2-recon` 或 `offensive-osint`，并给出可直接运行的具体命令

**你跟着操作。** 每当 Claude 给你一条命令，就把它粘贴到另一个终端标签页中运行。把输出告诉 Claude。Claude 会识别出存在漏洞的模式并触发匹配的 `hunt-*` 技能。

例如，当你找到 Juice Shop 带 `id` 参数的 `/api/users` 端点时，Claude 会加载 `hunt-idor`，并带你测试不安全直接对象引用（Insecure Direct Object Reference）。

### 常见新手错误（以及本包如何防止）

1. **因“未授权访问 /admin 返回 200 OK”就提交报告** —— 该路径返回 200，但内容是登录页。本包能拦住：`triage-validation` 的 Q6 要求具体影响（实际显示管理员数据），而不是“技术上可能”。
2. **在范围外资产上测试** —— 本包能拦住：`triage-validation` 的 Q3 明确询问范围。
3. **提交在绝不提交清单上的发现项**（缺少安全响应头、非敏感页面上的点击劫持等）—— 本包能拦住：`triage-validation` 的 Q7 包含拒绝清单。
4. **分享可见 Cookie/PII 的截图** —— 本包能拦住：`evidence-hygiene` 技能会在你截图**之前**带你执行打码流程。
5. **对登录表单暴力尝试 10,000 次导致 IP 被封** —— 本包能拦住：`m365-entra-attack` + `bb-methodology` 第 3 部分强制执行每用户尝试上限（最多 1-2 次），并配合 Smart Lockout 计算。

### 到哪里求助

- 本包作者：[GitHub Issues](https://github.com/elementalsouls/Claude-BugHunter/issues)
- HackerOne 的漏洞赏金 Hacker Slack
- Bugcrowd 的 Discord
- Reddit r/bugbounty（先阅读，再搜索，最后提问）

### 当你准备好面对真实的漏洞赏金目标时

一旦你在 Juice Shop 上练习过，并至少完整走完一次工作流（侦察 → 挖掘 → 研判 → 报告）：

1. 注册 HackerOne（`hackerone.com`）和/或 Bugcrowd（`bugcrowd.com`）
2. 浏览公开项目——先筛选 **"VDP"**（漏洞披露项目，无奖金但压力较小）
3. 仔细阅读项目的范围页面——粘贴给 Claude，并让它用 `bb-methodology` 解析
4. 运行 `hunt <program-slug>`，开始与练习相同的流程

技能在真实目标和练习目标上的表现一致。唯一的区别是你最终生成的报告会交给真实项目，而不是丢进垃圾桶。

---

## 1. 架构概览

本技术栈映射到一个 6 阶段的漏洞赏金工作流。每个阶段有各自的技能集；技能在工作流中从左到右组合。

```
1 SCOPE  →  2 RECON  →  3 HUNT  →  4 VALIDATE  →  5 CAPTURE  →  6 REPORT
```

| 阶段        | 你在做什么                                            | 主要技能                                                                                                                                                |
| ----------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1. 范围** | 阅读项目规则、决定哪些在范围内/外、搭建评估项目文件夹 | `bug-bounty`、`bb-methodology`、`osint-methodology` + `hunt <target>` shell 命令                                                                        |
| **2. 侦察** | 资产发现、子域名枚举、端点测绘、密钥搜寻              | `offensive-osint`、`web2-recon`、`bb-local-toolkit`                                                                                                     |
| **3. 挖掘** | 针对特定漏洞类别主动测试漏洞                          | 58 个 `hunt-*` 技能 + 7 个企业平台技能（M365/Okta/cloud-IAM/vCenter/VPN/SharePoint/APK）+ `security-arsenal` + 用于扫描器/CVE 线索的 `exploit-research` |
| **4. 验证** | 判断一个线索是否确实是可报告的漏洞                    | 通过 `/triage` 或 `/validate` 调用 `triage-validation`（7-Question Gate）                                                                               |
| **5. 捕获** | PoC 截图、HAR 文件、证据打码                          | `evidence-hygiene`                                                                                                                                      |
| **6. 报告** | 撰写并提交                                            | `report-writing`、`bugcrowd-reporting`                                                                                                                  |

更详细的分解参见 [docs/architecture.md](docs/architecture.md)。

---

## 2. 技能清单（共 87 个技能）

### 工作流技能——任何评估项目的主干

| 技能                | 用途                                      | 自动触发于                                                    |
| ------------------- | ----------------------------------------- | ------------------------------------------------------------- |
| `bug-bounty`        | 主协调器——按需引入其他技能                | "start a hunt"、"bug bounty workflow"                         |
| `bb-methodology`    | 5 阶段工作流 + 挖掘思维模式               | "how do I plan"、"where do I start"                           |
| `osint-methodology` | 侦察框架、资产图谱、时间预算              | "how to scope"、"external recon plan"                         |
| `exploit-research`  | 扫描器/CVE → 公开漏洞利用研究、适配与验证 | "Nessus found CVE-X"、"adapt this public PoC"、"searchsploit" |

### 侦察——发现层

| 技能               | 用途                                           | 自动触发于                                       |
| ------------------ | ---------------------------------------------- | ------------------------------------------------ |
| `offensive-osint`  | 15 份参考资料的探测/正则/dork 武器库——按需加载 | 子域名枚举、密钥扫描、GraphQL 发现、身份基础设施 |
| `web2-recon`       | 子域名枚举、主机发现、URL 爬取                 | "find all subdomains of X"                       |
| `bb-local-toolkit` | 本地克隆的漏洞赏金仓库路由器                   | "which tool for X"，指向本地技术栈               |

### 挖掘——58 个按类别的 Web 技能

每个技能专注于一个漏洞类别，包含从已公开披露的漏洞赏金报告中提炼的检测模式、payload、绕过表和攻击链机会。

| 技能                   | 类别                                                                             |
| ---------------------- | -------------------------------------------------------------------------------- |
| `hunt-rce`             | 远程代码执行（赏金最高）                                                         |
| `hunt-sqli`            | SQL 注入 / NoSQL 注入                                                            |
| `hunt-xss`             | 反射型、存储型、DOM、盲 XSS                                                      |
| `hunt-ssrf`            | 服务端请求伪造 + 11 种 IP 绕过技术                                               |
| `hunt-xxe`             | XML 外部实体                                                                     |
| `hunt-idor`            | IDOR / 对象级授权失效                                                            |
| `hunt-csrf`            | 跨站请求伪造（需组合利用）                                                       |
| `hunt-oauth`           | OAuth 2.0 / OIDC 缺陷                                                            |
| `hunt-graphql`         | GraphQL 专属（introspection、APQ 绕过、node() IDOR）                             |
| `hunt-saml`            | SAML / SSO 攻击（XSW、签名剥离）                                                 |
| `hunt-ato`             | 9 条账号接管路径                                                                 |
| `hunt-mfa-bypass`      | 7 种 MFA / 2FA 绕过模式                                                          |
| `hunt-business-logic`  | 逻辑缺陷（竞态条件双花、优惠券滥用）                                             |
| `hunt-race-condition`  | 并发缺陷（TOCTOU、并行请求利用）                                                 |
| `hunt-cache-poison`    | Web 缓存投毒 + 缓存欺骗                                                          |
| `hunt-http-smuggling`  | CL.TE / TE.CL / H2.CL 请求走私                                                   |
| `hunt-ssti`            | 服务端模板注入（Jinja2、Twig、Freemarker、ERB）                                  |
| `hunt-file-upload`     | 文件上传绕过（10 种技术：双扩展名、魔法字节、多语言文件）                        |
| `hunt-auth-bypass`     | 认证失效 / 访问控制缺陷                                                          |
| `hunt-api-misconfig`   | 批量赋值、JWT 攻击、原型污染、CORS                                               |
| `hunt-cloud-misconfig` | AWS/GCP/Azure/K8s 配置错误                                                       |
| `hunt-subdomain`       | 子域名接管（27+ 个服务商指纹）                                                   |
| `hunt-llm-ai`          | 提示注入、ASCII 走私、智能体 AI 缺陷                                             |
| `hunt-aspnet`          | ASP.NET ViewState 反序列化、machineKey、WebForms、request-validator 绕过         |
| `hunt-sharepoint`      | 本地部署 SharePoint（ToolShell 攻击链、匿名 SOAP、SafeControl 枚举、FormDigest） |
| `hunt-ntlm-info`       | NTLM Type-2 匿名 AD 拓扑泄露                                                     |
| `hunt-misc`            | 较少见类别的兜底技能                                                             |
| `hunt-fintech-graphql` | 资金流动 GraphQL mutation、账本 IDOR、小数精度滥用、幂等键绕过                   |

外加 `hunt-dispatch` —— `/hunt` 斜杠命令用它选择红队模式还是 WAPT 模式，并加载对应的技能集。

**自动触发如何工作**：只需描述你在测试什么——例如 _“我在这个端点上看到一个 `?url=` 参数”_——Claude 就只加载 `hunt-ssrf`。你不需要按名称调用。技能匹配器会查看你的文字并根据描述字段触发。

### 企业平台攻击——7 个技能（红队层）

当目标是完整企业资产而非单个 Web 应用时，外部红队工作所必需。

| 技能                        | 用途                                                                                                |
| --------------------------- | --------------------------------------------------------------------------------------------------- |
| `m365-entra-attack`         | M365 / Entra ID —— AADSTS 错误码、用户枚举、Smart Lockout 计算、CA 绕过、ROPC、SAML SSO 浏览器流程  |
| `okta-attack`               | 作为 IdP 的 Okta —— 租户发现、因子枚举、推送疲劳、FastPass 滥用、OIDC redirect_uri 篡改             |
| `cloud-iam-deep`            | AWS / Azure / GCP IAM 提权——STS 链式利用、IMDS、K8s SA 令牌、confused-deputy                        |
| `vmware-vcenter-attack`     | vSphere / vCenter / Workspace ONE / Aria CVE 攻击链（CVE-2021-21972 → CVE-2024-37085）              |
| `enterprise-vpn-attack`     | SSL VPN 设备——Cisco ASA、Fortinet、Citrix NetScaler、PAN GlobalProtect、Pulse/Ivanti、SonicWall、F5 |
| `apk-redteam-pipeline`      | Android APK 获取 → jadx → 密钥 grep → Frida 插桩                                                    |
| `supply-chain-attack-recon` | 依赖混淆、GH Actions 注入、SBOM 挖掘、容器镜像仓库暴露                                              |

### 红队战术——2 个技能

| 技能                          | 用途                                                                               |
| ----------------------------- | ---------------------------------------------------------------------------------- |
| `redteam-mindset`             | 操作者纪律——区分攻击性与防御性 WAPT 的思维纠正。每次红队评估项目开始时加载。       |
| `mid-engagement-ir-detection` | 在测试中途检测 SOC 修补、外部攻击者活动、基线变化 → 将观察结果转化为可交付的发现项 |

### 挖掘支持——payload 与专项

| 技能               | 用途                                              |
| ------------------ | ------------------------------------------------- |
| `security-arsenal` | XSS / SSRF / SQLi / SSTI / IDOR / SAML payload 库 |
| `web3-audit`       | 智能合约审计（10 个漏洞类别，Foundry PoC 模板）   |
| `meme-coin-audit`  | 代币 rug-pull 检测                                |

### 验证——报告之前的闸门

| 技能                | 用途                                          | 斜杠命令               |
| ------------------- | --------------------------------------------- | ---------------------- |
| `triage-validation` | 7-Question Gate、4 道提交前闸门、绝不提交清单 | `/triage`、`/validate` |

### 捕获——证据规范

| 技能               | 用途                                                 |
| ------------------ | ---------------------------------------------------- |
| `evidence-hygiene` | Cookie 打码、PII 黑条、HAR 清理、Burp/控制台截图模式 |

### 报告——提交

| 技能                      | 用途                                                                                                         | 斜杠命令                   |
| ------------------------- | ------------------------------------------------------------------------------------------------------------ | -------------------------- |
| `report-writing`          | H1 / Bugcrowd / Intigriti / Immunefi 报告模板、CVSS 3.1 + 4.0                                                | `/report`                  |
| `bugcrowd-reporting`      | Bugcrowd 专属：VRT 搜索、严重性申诉段落、OOS 反驳话术                                                        | （随 report-writing 加载） |
| `redteam-report-template` | 面向客户的交付物：Subject / Observations / Description / Impact / Recommendation / PoC。MD + DOCX 内嵌截图。 | （在红队范围下自动加载）   |

---

## 3. 集成层

| 工具                                    | 用途                                                                                    | 配置                                                                                                                            |
| --------------------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| **Burp MCP**                            | Claude 直接从 Burp 的代理历史读取/重放 HTTP 流量——消除手动把 curl 粘贴进聊天            | Burp Suite + MCP Server 扩展（端口 9876）→ `claude mcp add burp -s user -- java -jar ~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar`  |
| **`hunt <target>` 命令**                | 搭建 `~/Targets/<name>/`，含 CLAUDE.md、scope.md、findings/、evidence/、submissions.txt | macOS/Linux：在 `.zshrc` 中 `source ~/.claude/scripts/hunt.sh` · Windows：在 `$PROFILE` 中 `. "$HOME\.claude\scripts\hunt.ps1"` |
| **Anthropic API（与 Claude Max 分开）** | 驱动 `public-skills-builder` 进行周期性技能再生成                                       | `console.anthropic.com/billing` → API 密钥 → `export ANTHROPIC_API_KEY=...`                                                     |
| **HackerOne API**                       | 为技能构建器拉取已公开披露的报告                                                        | `hackerone.com/settings/api_token` → 在 `.env` 中设置 `H1_API_KEY=username:token`                                               |

**重要——Claude Max ≠ API。** Claude Max 提供 Claude Code + 聊天。Anthropic API 按 token 计费，单独结算。如果你想运行技能生成工具，两个密钥都需要。

---

## 4. 决策树——哪项任务用哪个技能

| 任务 / 问题                                              | 技能                                                                         |
| -------------------------------------------------------- | ---------------------------------------------------------------------------- |
| “我想对 `target.com` 开始一个新的评估项目”               | 运行 `hunt target`（shell 命令）。阅读生成的 CLAUDE.md。                     |
| “这个挖掘我该如何规划？”                                 | `bb-methodology` + `osint-methodology`                                       |
| “查找子域名 / 端点 / 泄漏的密钥”                         | `offensive-osint` + `web2-recon`                                             |
| “我的本地技术栈里哪个工具能做 X？”                       | `bb-local-toolkit`                                                           |
| “我正在挖掘[某漏洞类别]”                                 | `hunt-<class>`（提及类别时自动触发）                                         |
| “我有一份 Nessus/OpenVAS 报告或一个公开漏洞利用需要适配” | `exploit-research`（若已交付但未确认，接着用 `exploit-completion`）          |
| “绕过[某过滤器]的 payload 是什么？”                      | `security-arsenal`                                                           |
| “对[某协议]进行智能合约审计”                             | `web3-audit`（代币则用 `meme-coin-audit`）                                   |
| “我觉得我发现了一个漏洞——应该报告吗？”                   | 运行 `/triage`（判定 PASS / KILL / DOWNGRADE / CHAIN-REQUIRED）              |
| “正要截取 PoC 的截图”                                    | 先阅读 `evidence-hygiene`（Cookie + PII 打码）                               |
| “附加前需要清理 HAR 文件”                                | `evidence-hygiene` §4（jq 过滤）                                             |
| “正在起草报告”                                           | `/report` 调用 `report-writing`（如果是 Bugcrowd 则加 `bugcrowd-reporting`） |
| “研判员以 OOS 关掉了”                                    | `bugcrowd-reporting` §4 OOS 反驳模板                                         |
| “研判员把我的严重等级降级了”                             | `bugcrowd-reporting` §3 严重性申诉段落                                       |
| “我有多个相互关联的发现项——如何组合？”                   | `bugcrowd-reporting` §5 攻击链交叉引用模式                                   |
| “需要用更新的已公开披露报告刷新 hunt-* 技能”             | 运行 `public-skills-builder`（需要 Anthropic + H1 API 密钥）                 |

---

## 5. 完整示例——一次评估项目全程演练

### 第 1 步 —— 搭建脚手架

```bash
hunt acme-bb
cd ~/Targets/acme-bb
```

这会创建 `CLAUDE.md`、`scope.md`、`findings/`、`evidence/`、`submissions.txt`、`notes.md`、`.gitignore`。从此目录打开 Claude Code：

```bash
claude
```

### 第 2 步 —— 阅读项目规则并填写 scope.md

告诉 Claude：

> _“这是项目页面文本：[粘贴]。帮我解析其中的范围和 OOS 到 scope.md 中。”_

Claude 触发 `bb-methodology`，带你梳理项目规则，填充范围内资产、OOS、重点区域、赏金档位和评估项目规则。

### 第 3 步 —— 侦察

> _“对 `*.acme.com` 跑一轮侦察。我要子域名、暴露的 API、S3 存储桶，以及 JS 包中任何泄漏的密钥。”_

Claude 触发 `offensive-osint` 和 `web2-recon`。如果已连接 Burp MCP，Claude 可以直接从你的浏览器会话重放请求。

### 第 4 步 —— 挖掘特定类别

> _“我在 JS 包里看到 `/api/users/{id}/orders`。准备用两个测试账号测试 IDOR。”_

Claude 触发 `hunt-idor`。它会讲解检测模式，建议 payload（HTTP 方法替换、数组包裹、GraphQL node() resolver），并提醒你用两个账号验证。

### 第 5 步 —— 起草前先验证

你认为自己有一个发现项。在写任何内容之前：

```
/triage
```

或者向 Claude 描述该发现项。`triage-validation` 技能运行 7-Question Gate：

- Q1：有真实 HTTP 请求吗？给我看。
- Q2：项目接受这种影响吗？
- Q3：在范围内吗？
- Q4：是否没有仅管理员假设？
- Q5：不是已知问题 / 设计如此吗？
- Q6：超出“技术上可能”吗？（展示真实受害者数据，而不只是 200 OK）
- Q7：不在绝不提交清单上吗？

你会得到 **PASS**、**KILL**、**DOWNGRADE** 或 **CHAIN REQUIRED**。如果是 KILL——继续前进，不要起草。（仅这一步就能在无数评估项目中省下数小时白费工夫的起草。）

### 第 6 步 —— 捕获证据

在任何截图之前，告诉 Claude：

> _“我要截取 IDOR 的 PoC 截图。需要打码什么？”_

Claude 触发 `evidence-hygiene`。你会得到 Cookie 打码流程、PII 黑条规则，以及截图捕获顺序。如果你使用 Burp Repeater，Claude 会提醒你把分隔条向下拖以隐藏 Cookie 面板。

### 第 7 步 —— 起草并提交

```
/report
```

Claude 触发 `report-writing`（用于报告正文模板）和 `bugcrowd-reporting`（用于 VRT 映射、严重性申诉、必要时的 OOS 反驳）。输出是一份可直接复制粘贴的报告。

### 第 8 步 —— 跟踪

提交后，追加到 `submissions.txt`：

```
<UUID>  P1  2FA Bypass  ATO via missing step-up on credential-change endpoint
```

之后归档任何链式提交时都交叉引用这个 UUID。

---

## 6. 面向新人的配置

如果另一位渗透测试者想复现这套技术栈，安装步骤在 [INSTALL.md](INSTALL.md)。简要版：

1. 克隆本仓库
2. 运行安装器——`bash scripts/install.sh`（macOS/Linux）或 `pwsh ./scripts/install.ps1`（Windows）——一步安装全部 87 个技能、17 个命令和 `hunt` 脚手架（使用 `--all` / `-All` 或 `--antigravity` / `-AntiGravity` 安装到其他运行框架，如 Google AntiGravity、Codex 或 Hermes）
3. 配置 Burp MCP（BApp Store 扩展 + `claude mcp add burp ...`）
4. （可选）通过 `./scripts/install-community-skills.sh`（macOS/Linux）或 `pwsh ./scripts/install-community-skills.ps1`（Windows）刷新上游快照
5. （可选）使用 Anthropic + H1 API 密钥配置技能再生成器

总配置时间：约 10 分钟，包括 Burp MCP。

---

## 7. 本技术栈强制的纪律

除了技能本身，这套技术栈还强制养成三个习惯，把高效的漏洞赏金研究员与噪声区分开：

1. **起草前先验证。** `triage-validation` 的 7-Question Gate 在 30 秒内否决薄弱的发现项。提交一个经过充分验证的 P3 胜过三个半成品的 P4，而且对你的研究员声誉好得多。

2. **默认打码。** `evidence-hygiene` 把打码作为证据捕获的第一步，而不是事后补课。你拍的每张截图都本能地兼顾 Cookie 安全和 PII 安全。

3. **报告要具体。** `bugcrowd-reporting` 的 OOS 反驳模板和严重性申诉段落，往往能把默认的 P4 变成 P3 的结果。研判员尊重具体性；他们会自动关闭含糊不清的报告。

产出这套技术栈的那次验证评估项目体现了上述全部三点：原评估项目提交了一些没有利用证明的“观察到 API 行为”式发现项（本来会被 Q6 否决）。新技术栈会在闸门处拦住它们。

---

## 8. 局限与已知问题

- **`offensive-osint` 体积大**，即使重构之后也是如此。15 份参考资料按需加载，但 SKILL.md 在每次触发时仍会消耗上下文。未来工作：如果上下文成为瓶颈，将其拆分为更小的子技能。
- **按类别的 `hunt-*` 技能在边界类别上存在重叠。** 既是 IDOR 又是业务逻辑缺陷的发现项可能会触发两个技能。可以管理，但值得了解。
- **`public-skills-builder` 还比较粗糙。** 该脚本需要 Python 3.10+，存在硬编码的 `master` 分支引用，且 H1 查询需要 `--program`。修补方法记录在 INSTALL.md 中。
- **没有评估项目协调技能。** 跨发现项的跟踪和提交 ID 管理目前通过 `submissions.txt` 手动完成。未来可考虑的技能候选。

---

## 9. 建议的后续迭代

如果你持续使用并想扩展它：

1. **按评估项目的记忆—— ✅ 现已交付（autopilot 账本）。** autopilot 账本将已确认的发现项和确定无结果的类别负数记录到 `~/.claude/bughunter/memory/`（主机名 + URL），自主挖掘循环可据此跳过可证明浪费的智能体调用——在后续运行中重新确认先前运行已确认的发现项，或重新测试在某技术栈上从未有收益的漏洞类别。
   - **需主动启用，默认关闭——且默认不记录任何内容。** `--use-memory` 同时控制**读取**（跳过）**和写入**（跨评估项目捕获）。默认运行保持完整覆盖**并且**不会跨评估项目持久化任何可识别目标的信息——这对授权的客户工作很重要。按评估项目的状态仍然存留（并消亡）在 `<base>/<name>/` 中。
     ```bash
     python3 engine/engine.py --scope <engagement>.json --hunt --use-memory
     ```
   - `/autopilot` 将模式映射到它：`--paranoid`（默认）/ `--normal` → 记忆**关闭**（完整覆盖，不记录任何内容）；`--quick` / `--yolo` → 记忆**开启**（持久化回忆 + 节省 token 的跳过）。
   - 从未在某技术栈上挖掘过的类别绝不会被跳过，并且每次跳过都有日志——覆盖范围绝不会被悄悄削减。用 `/memory-gc` 管理存储；用 `/pickup <host>` 查看目标的历史（仅在 `--use-memory` 运行时才有内容）。
   - 收益随重复目标 / 反复遇到的技术栈而增长；冷启动（全新或一次性的技术栈）时预期效果很小。
   - **防泄漏替代方案—— `--use-metrics`。** 想要跨目标学习而不存储任何主机/URL？`--use-metrics` 记录一个独立存储，**仅包含通用计数器**——按技术栈指纹 + 漏洞类别划分的尝试/成功/成本——并在 `arsenal.md` 中按历史命中率对类别建议排序。它绝不存储主机名、URL、payload 或正文（默认拒绝），绝不自动触发，且范围、佐证器和 7-Question Gate 仍完全主导。跨客户保留开启也是安全的。
2. **HackerOne MCP 集成—— ✅ 现已交付（`mcp/hackerone/`）。** 报告期间对已公开披露报告进行实时重复搜索、项目统计和结构化范围；设置 `HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN` 后还可读取私有项目和你自己的报告。配置见 [`mcp/hackerone/README.md`](mcp/hackerone/README.md)。
3. **针对你专注的高赏金细分领域的专用 `hunt-*` 技能**（例如 `hunt-fintech-graphql`、`hunt-healthcare-fhir`）。
4. **一个 `program-rules-parser` 技能**，接收项目文本并自动生成结构化的 `scope.md`。
5. **一个评估项目协调技能**，自动更新 `submissions.txt` 并呈现攻击链候选项。

这些是锦上添花的功能。当前技术栈按现状即达到生产可用水平。

---

## 10. 致谢

完整署名参见 [docs/credits.md](docs/credits.md)。
