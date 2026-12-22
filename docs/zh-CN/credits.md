> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/credits.md](../credits.md)

# 致谢

Claude-BugHunter 是**作者的漏洞挖掘工具栈**，其基础层以内置（vendor）方式来自上游社区工作。完整署名如下。

---

## 本仓库再分发的内容

这是一个**技能包（bundle）**：技能和命令直接内置到 `skills/` 和 `commands/`，因此安装只需一步。内置内容保留其原始许可证；本仓库中的原创内容（占多数，详见下方分项）由作者双许可：代码采用 MIT，内容采用 CC BY 4.0。

| 类别                    | 数量                  | 来源                               |
| ----------------------- | --------------------- | ---------------------------------- |
| **原创 / 个人策展技能** | 58                    | 本仓库                             |
| 社区贡献技能（v3）      | 20                    | 社区 PR（例如 #7）                 |
| 内置基础技能            | 8                     | shuvonsec/claude-bug-bounty（MIT） |
| 内置斜杠命令            | 12                    | shuvonsec/claude-bug-bounty（MIT） |
| **总计**                | 87 个技能 + 17 个命令 |                                    |

---

## 本仓库中的原创作品

### 24 个按类别划分的 `hunt-*` 技能：策展自已公开披露的 HackerOne 报告与评估项目数据

每项 `hunt-*` 技能都固化了检测模式、payload 和利用链模板，这些内容源自真实的已公开披露 HackerOne 报告（21 项技能），另有三项额外技能（`hunt-aspnet`、`hunt-sharepoint`、`hunt-ntlm-info`）基于涉及本地部署 SharePoint 服务器群的授权评估项目构建。报告集的选取、提炼内容的策展以及最终技能内容，均属作者的工作；内容源自公开披露的漏洞赏金报告（HackerOne 的公开披露旨在供社区学习）以及授权评估项目中的观察。

shuvonsec/public-skills-builder 生成工具被用作脚手架，基于策展的报告集生成技能文件；该工具作为灵感/脚手架予以致谢（见下文“工具”一节），但内容属于作者的策展成果。

| 技能                         | 策展的 H1 报告数 |
| ---------------------------- | ---------------- |
| `hunt-misc`                  | 225              |
| `hunt-xss`                   | 174              |
| `hunt-rce`                   | 67               |
| `hunt-idor`                  | 26               |
| `hunt-subdomain`             | 11               |
| `hunt-csrf`                  | 10               |
| `hunt-oauth`                 | 10               |
| `hunt-ssrf`                  | 9                |
| `hunt-sqli`                  | 8                |
| `hunt-business-logic`        | 7                |
| `hunt-cache-poison`          | 4                |
| `hunt-auth-bypass`           | 4                |
| `hunt-xxe`                   | 4                |
| `hunt-graphql`               | 3                |
| `hunt-race-condition`        | 3                |
| **策展的已公开披露报告总计** | **574+**         |

此外还有 12 项额外的 `hunt-*` 技能，按主题策展，未带明确的报告数量标签：`hunt-saml`、`hunt-ato`、`hunt-mfa-bypass`、`hunt-http-smuggling`、`hunt-ssti`、`hunt-file-upload`、`hunt-api-misconfig`、`hunt-cloud-misconfig`、`hunt-llm-ai`，另有三项源自评估项目（`hunt-aspnet`、`hunt-sharepoint`、`hunt-ntlm-info`），以及替代版本（`hunt-cache-poison`、`hunt-race-condition`、`hunt-subdomain`），再加上元路由器 `hunt-dispatch`。

### 其他个人技能

- **`offensive-osint`（v3.0）**：从 4,168 行的单体文件重构为精简的 SKILL.md（约 400 行），外加 `references/` 中的 15 个模块化参考文件（子域名枚举、身份织体、密钥模式、dorks、行业特定侦察等）。详细内容按需加载：Claude 只读取当前任务相关的参考文件。
- **`osint-methodology`（v2.1）**：5 阶段侦察流水线、29 类资产图谱、严重性评分标准、身份织体映射、漏洞优先级排序（CVE/EPSS/KEV）、漏洞赏金提交模板、威胁行为者调查、加密货币追踪、图像/视频取证。
- **`bugcrowd-reporting`**：Bugcrowd 专用报告策略：VRT 类别回退层级、严重性请求段落、OOS 条款反驳模板（认证流程端点速率限制、调试信息框架、含敏感 PII 的用户枚举、理论性问题反制）、链式发现项交叉引用模式、QA 与生产项目的目标选择、研究人员侧的证据规范。
- **`evidence-hygiene`**：Cookie 脱敏协议、PII 黑条纪律、HAR 净化配方、Burp/DevTools 截图模式、提交后轮换规范。脱敏协议区分“你自己的账户密钥”（一律脱敏）、“其他用户 PII”（默认脱敏，但跨账户影响有明确例外）以及“对研判人员有用的元数据”（保持可见）。
- **`bb-local-toolkit`**：按作者流水线偏好对漏洞赏金总工作流所做的个人定制。

### 企业平台攻击技能

基于授权的红队评估项目（包括本地部署 SharePoint 服务器群在内的企业目标）以及公开的 CVE / 公告目录和 IdP 厂商文档构建。每项技能均为原创作品：厂商文档和公开 CVE 提供了技术原语；策展、2024-2026 年当前利用链的组装以及操作者纪律框架均出自作者。

- **`m365-entra-attack`**：M365 / Entra ID 完整利用链。AADSTS 错误参考、用户枚举向量（附加固状态）、Smart Lockout 数学、Conditional Access 绕过选项、ROPC + SAML SSO 浏览器流程。在授权工作中，ROPC 喷洒暴露了预先存在的账户锁定和受 CA 阻止的凭据。
- **`okta-attack`**：面向 Okta 与 Entra 并存或以 Okta 替代 Entra 的组织的 Okta-as-IdP 攻击链。端点不同、限速不同、因子流程不同。
- **`cloud-iam-deep`**：AWS / Azure / GCP IAM 红队凭据后模型。24+ 个 AWS、8+ 个 Azure、6+ 个 GCP 权限提升模式。面向“侦察得到了一份凭据，它能授予什么权限”的工作流构建。
- **`vmware-vcenter-attack`**：vSphere / vCenter / Workspace ONE / Aria 外部攻击矩阵。仅限互联网暴露面。
- **`enterprise-vpn-attack`**：Cisco ASA、Fortinet、Citrix NetScaler、PAN GlobalProtect、Pulse/Ivanti、SonicWall、F5：版本识别、2018-2026 年 CVE 矩阵、AAA 后端识别、默认凭据、配置泄露路径。
- **`apk-redteam-pipeline`**：端到端 Android APK 流水线。在授权工作中手动处理多个 APK；恢复了硬编码 JWT 和内部 API 端点。
- **`supply-chain-attack-recon`**：仅限侦察与识别：实际发布软件包或仿冒包（typosquat）攻击需要明确的书面批准，因为它们可能影响整个 npm/PyPI 生态系统。
- **`hunt-sharepoint`**：SharePoint Server 2013 至 Subscription Edition 本地部署服务器群。匿名端点枚举、旧版 SOAP 登录绕过、ToolShell 前置条件链（CVE-2025-53770）、SafeControl 反射枚举、NTLM Type-2 泄露、自定义区域 Forms 认证桥接。基于针对一个生命周期结束（EoL）SharePoint 服务器群的授权评估项目构建。
- **`hunt-aspnet`**：ASP.NET 专用攻击面。ViewState 反序列化、machineKey 恢复、双解析器 MAC 绕过反模式、请求验证器绕过。同一 SharePoint 评估项目。
- **`hunt-ntlm-info`**：互联网可达的 IIS/SharePoint/Exchange 上的 NTLM/Negotiate 匿名信息泄露。AV_PAIRS 泄露内部 DNS 林、NetBIOS 域、计算机名、AD 时间戳。同一 SharePoint 评估项目。

### 红队技艺技能

- **`redteam-mindset`**：操作者纪律纠正，用于区分进攻性红队工作与防御性 WAPT。每次红队评估项目开始时加载；在受防御的目标上感到受阻时重新加载。
- **`mid-engagement-ir-detection`**：用于检测评估项目进行期间客户 SOC 修补、攻击者活动和安全状态变化的方法论。在一次测试会话中观察到客户在检测到已确认 SQLi 后的 30 分钟内完成修补，并且外部攻击者锁定了 14 个新账户之后构建。
- **`redteam-report-template`**：面向客户的交付格式：主题 / 观察 / 描述 / 影响 / 建议 / PoC。基于一份包含 14 个发现项的交付物（52KB MD + 2.2MB DOCX，含 16 张嵌入截图）构建。

### 工具与文档

- **`hunt <target>` 命令**：评估项目文件夹脚手架：创建 `~/Targets/<name>/`，内含 `CLAUDE.md`、`scope.md`、`findings/`、`evidence/`、`submissions.txt`、`notes.md`，以及一份合理的 `.gitignore` 用于忽略评估项目产物。以 `scripts/hunt.sh`（bash）和 `scripts/hunt.ps1`（PowerShell）形式发布。
- **技能包打包**：单步安装程序，将所有 87 个技能、17 个命令和 hunt 脚手架复制到 `~/.claude/`：`scripts/install.sh`（macOS/Linux）和 `scripts/install.ps1`（Windows/PowerShell）。
- **Autopilot 账本（`engine/memory.py`）+ `/remember`、`/memory-gc`、`/pickup` 命令**：原创设计与实现（跨评估项目记录 + 引擎挖掘循环的跳过决策）。并非源自任何外部记忆实现。
- **`assets/banner-v2.svg`**：手工编写的 SVG 横幅。
- **文档**：`README.md`、`INSTALL.md`、`USAGE.md`、`CONTRIBUTING.md`、`docs/architecture.md`，以及本致谢文件。

---

## 内置基础层（来自 shuvonsec/claude-bug-bounty）

这 8 个技能 + 12 个斜杠命令构成了技能包的方法论骨干。它们按原样内置（MIT 许可），因此整个工具栈可一步安装。

### 技能（8）

| 技能                | 用途                                                          |
| ------------------- | ------------------------------------------------------------- |
| `bb-methodology`    | 5 阶段非线性漏洞挖掘工作流 + 批判性思维框架                   |
| `bug-bounty`        | 总编排器                                                      |
| `triage-validation` | 7-Question Gate、4 道提交前闸门、永不提交清单                 |
| `report-writing`    | H1 / Bugcrowd / Intigriti / Immunefi 报告模板、CVSS 3.1 + 4.0 |
| `security-arsenal`  | payload、绕过表、词表（wordlist）、gf 模式                    |
| `web2-recon`        | 子域名枚举、主机发现、URL 爬取                                |
| `web3-audit`        | 10 类 DeFi 漏洞、Foundry PoC 模板                             |
| `meme-coin-audit`   | 代币跑路（rug-pull）检测                                      |

### 斜杠命令（12）

`/hunt` `/recon` `/scope` `/triage` `/validate` `/report` `/autopilot` `/chain` `/intel` `/surface` `/token-scan` `/web3-audit`

**仓库**：https://github.com/shuvonsec/claude-bug-bounty
**许可证**：MIT（请在上游仓库核实）

---

## 工具致谢（未内置，仅用作脚手架）

### shuvonsec：`public-skills-builder`

从已公开披露的 HackerOne 报告生成技能脚手架的生成器工具。在作者进行策展之前，它被用于生成按类别划分的 `hunt-*` 技能的初始脚手架。该工具本身未在本仓库中再分发。

**仓库**：https://github.com/shuvonsec/public-skills-builder
**许可证**：MIT（请在上游仓库核实）

---

## 灵感来源

### archangel / douglasday

历史上排名前十的 HackerOne 漏洞挖掘者。带利用链模板的按类别 `hunt-*` 模式（模板来自已公开披露报告）受到其公开技能栈截图的启发，`hunt <target>` 评估项目脚手架 Shell 模式同样如此。

### Trail of Bits：`trailofbits/skills`

技能编写纪律的参考。其 CLAUDE.md 写道：

> “技能应当具体且可操作，而不是参考资料堆砌，着重提供行为指导而非冗长全面的文档。”

这一原则影响了 `offensive-osint` v3 重构（精简的 SKILL.md + 用于渐进式披露的 `references/` 子目录）。

**仓库**：https://github.com/trailofbits/skills

### SecSkills：`trilwu/secskills`

16 个专业安全技能 + 6 个专家 AI 子代理。展示了面向复杂多步骤任务的子代理模式。

**仓库**：https://github.com/trilwu/secskills

### 社区贡献

- **[@sseshachala](https://github.com/sseshachala)（PR #30 → 在 #58 中挽救并入）**：全新的攻击技术被并入现有技能，而不是作为重复技能合并：
  - `hunt-jwt-crypto`：`jwk` 头部自签名密钥注入、跨租户声明注入、HMAC 密钥破解、`jwt_tool -X` 自动化
  - `hunt-oauth`：OIDC 动态客户端注册滥用、跨客户端令牌混淆、`prompt=none` 静默重新认证、`sub` 声明混淆
  - `hunt-ssrf`：云元数据 payload（AWS ECS 凭据、GCP 备用主机、Azure IMDS 令牌、Kubernetes SA `file://` 路径）
  - `hunt-graphql`：订阅劫持、通过别名批处理进行 OTP 暴力破解、`inql`/`graphql-cop` 工具
  - `hunt-llm-ai`：提供商/模型响应头指纹识别、多租户上下文泄漏 IDOR
  - `hunt-websocket`：签名消息重放、乱序状态机滥用
  - `supply-chain-attack-recon`：GitHub Actions 上下文注入、`zizmor`、Actions 运行日志密钥提取、polyfill.io 检测

### 其他社区资源

- `Eyadkelleh/awesome-claude-skills-security`：策展技能索引
- `transilienceai/communitytools`：社区技能、代理、斜杠命令
- `dmore/claude-bug-bounty-ai-skill-claude-code`：shuvonsec 项目的分叉
- `travisvn/awesome-claude-skills`：通用 awesome 清单
- `VoltAgent/awesome-claude-code-subagents`：渗透测试人员子代理模式

---

## 工具

### PortSwigger：Burp Suite + MCP Server 扩展

Burp Suite Pro/Community 是基础 HTTP 拦截工具。其 BApp Store 包含一个“MCP Server”扩展，通过 Model Context Protocol 将 Burp 的代理历史暴露给 Claude Code。

**Burp Suite**：https://portswigger.net/burp
**MCP Server 扩展**：通过 Burp 的 BApp Store 安装

### Anthropic：Claude Code、Skills、MCP

平台本身。

**Claude Code**：https://claude.ai/download
**Skills 文档**：https://code.claude.com/docs/en/skills
**MCP 文档**：https://docs.claude.com/en/docs/build-with-claude/mcp

### HackerOne API + Bugcrowd VRT

- HackerOne 的公开披露项目使作者能够基于真实世界报告数据策展按类别的 hunt 技能。
- Bugcrowd VRT（Vulnerability Rating Taxonomy）在 `bugcrowd-reporting/SKILL.md` 中被广泛引用。

---

## 验证

构建并经由**授权评估项目**验证：

### 评估项目 1：授权的漏洞赏金项目

暴露了四个漏洞赏金能力缺口，作者的贡献直接弥补了这些缺口：

1. 假设纪律（起草前先验证）：由 `triage-validation`（内置）解决
2. 面向不同项目的报告策略：由 **`bugcrowd-reporting`**（原创）解决
3. 评估项目协调 / 脚手架：由 **`hunt`** Shell 命令（原创）解决
4. 证据规范 / 脱敏：由 **`evidence-hygiene`**（原创）解决

### 评估项目 2：外部红队评估项目

针对企业目标的授权外部红队评估项目。暴露了五个额外缺口，而漏洞赏金的默认做法使这些缺口更加严重：

1. 保守的默认做法导致真实发现项被撤回 → 由 **`redteam-mindset`**（原创）解决
2. 评估进行期间缺乏态势感知（客户在 30 分钟内修补了 SQLi；测试中途外部攻击者锁定了 14 个账户）→ 由 **`mid-engagement-ir-detection`**（原创）解决
3. 缺少面向 M365、本地部署 SharePoint、SSL VPN、vCenter、APK 的企业平台攻击链 → 由 **`m365-entra-attack`**、**`okta-attack`**、**`hunt-sharepoint`**、**`hunt-aspnet`**、**`hunt-ntlm-info`**、**`vmware-vcenter-attack`**、**`enterprise-vpn-attack`**、**`apk-redteam-pipeline`**（均为原创）解决
4. 缺少面向客户的交付格式 → 由 **`redteam-report-template`**（原创）解决
5. 缺少凭据后权限提升模型 → 由 **`cloud-iam-deep`**（原创）解决

评估项目特定的标识符（目标名称、域名、账户 UID、IP、端点名称、内部应用名称、员工姓名、租户 ID，以及任何其他可识别客户的数据）在所有源自评估项目的技能的发布版本中均已替换为抽象占位符。评估项目细节不再分发。

---

## 许可证说明

- 本仓库中的原创作品采用双许可：代码（`*.py`、`*.sh`）适用 [MIT](https://github.com/elementalsouls/Claude-BugHunter/blob/main/LICENSE)，内容（技能方法论、词表、正则目录、评分标准、文档）适用 [CC BY 4.0](https://github.com/elementalsouls/Claude-BugHunter/blob/main/LICENSE-CONTENT)
- 内置的上游技能保留其原始许可证，通常为 MIT，但请核实上文的每个上游来源
- 如果你是上游作者，希望调整、移除或扩展署名，请提交 issue
