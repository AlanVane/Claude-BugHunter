> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/architecture.md](../architecture.md)

# 架构

Claude-BugHunter 技能包对应一个 6 阶段工作流，同时支持漏洞挖掘（bug hunting）和外部红队评估项目。每个阶段都有一组聚焦的技能（skill）；随着工作流推进，技能从左到右组合，但你可以在评估项目中随时从任一阶段进入。

## 主视图：逐阶段架构

87 个技能映射到 6 个阶段，包含一个 58 个技能的 `hunt-*` 子技能栈、一个 8 个技能的企业平台攻击层、集成层以及使用决策树。这是回答“何时该用哪个技能？”的主要参考。

![架构概览](assets/architecture-overview.svg)

下方各阶段表格中的“Source”列标注了每个技能的来源：**`original`** = 作者在本仓库中的原创工作，`community` = 社区贡献（v3），`vendored` = 来自 [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)（MIT）。87 个技能中：59 个原创、20 个社区贡献（v3）、8 个内置引入（vendored）。

## 备选视图：3 层能力栈

同样的 87 个技能，按**在评估项目中的角色**而非按阶段重新分组。方法论 + 侦察（底层）为狩猎军火库（Hunt Arsenal，中层）提供输入，后者产出的发现项（finding）向上流经交付层（Ship It，顶层），最终形成付费提交或客户交付物。

![能力图谱](assets/capability-map.svg)

## 备选视图：带分支结果的评估流水线

将 6 阶段工作流展开为一条流水线，展示各阶段的活跃技能、工具、产出、时间预算，以及验证（Validate）闸门的 **4 种分支结果**（PASS · KILL · CHAIN-REQUIRED · DOWNGRADE）。

![评估流程](assets/engagement-flow.svg)

---

---

## 阶段 1：SCOPE（项目接入、规划）

**使用时机**：启动新项目、解析范围、判断哪些在范围内/范围外

| 技能                         | 来源     | 用途                                                                                                                                          |
| ---------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `bug-bounty`                 | vendored | 总编排器——按需引入其他技能                                                                                                                    |
| `bb-methodology`             | vendored | 5 阶段工作流 + 漏洞挖掘思维                                                                                                                   |
| **`grill-me`**               | original | 评估前接入——围绕范围、可接受影响/核心资产（crown-jewel）、认证、时间预算与停止条件进行盘问，在侦察前形成完整的 scope.md 与简报（`/grill-me`） |
| **`osint-methodology`**      | original | 侦察框架、29 类资产图谱、时间预算                                                                                                             |
| **`bb-local-toolkit`**       | original | 本地克隆的漏洞赏金仓库的完整流水线路由器                                                                                                      |
| **`hunt <target>`（shell）** | original | 用完整模板搭建 `~/Targets/<name>/` 目录骨架                                                                                                   |

## 阶段 2：RECON（发现）

**使用时机**：资产枚举、子域名发现、密钥猎取、身份架构（identity-fabric）测绘

| 技能                     | 来源     | 用途                                                                                                                 |
| ------------------------ | -------- | -------------------------------------------------------------------------------------------------------------------- |
| **`offensive-osint`**    | original | 包含 15 个参考文件的探测/正则/dork 军火库——按需加载                                                                  |
| **`recon-scope-triage`** | original | 收到 ASM/侦察数据集时——做归属与命名空间冲突去重，在测试前进行范围内研判（triage）                                    |
| `web2-recon`             | vendored | 子域名枚举、主机发现、URL 爬取                                                                                       |
| **`bb-local-toolkit`**   | original | 在适用时路由到本地克隆的漏洞赏金仓库                                                                                 |
| **`regression-hunting`** | original | 重新测试目标：将当前侦察清单与上次快照做差异对比（`cbh diff` / `/diff`）——新增资产、技术栈漂移、状态码变化、新增密钥 |

## 阶段 3：HUNT（主动测试）

**使用时机**：测试特定的漏洞类别

| 技能                    | 来源                 | 用途                                                                            |
| ----------------------- | -------------------- | ------------------------------------------------------------------------------- |
| **58 个 `hunt-*` 技能** | original + community | 按漏洞类别/框架划分，从已公开披露的 H1 报告 + v3 社区扩展中精选——按主题自动触发 |
| `security-arsenal`      | vendored             | payload 库（XSS / SSRF / SQLi / SSTI 等）                                       |
| `web3-audit`            | vendored             | 智能合约审计（10 类漏洞、Foundry PoC）                                          |
| `meme-coin-audit`       | vendored             | 代币卷款跑路（rug-pull）检测                                                    |

### 按类别划分的 hunt 技能（58）

```
hunt-api-misconfig                      hunt-mfa-bypass       (5)
hunt-aspnet           (5)               hunt-misc
hunt-ato              (7)               hunt-nextjs
hunt-auth-bypass      (5)               hunt-nodejs           (28)
hunt-brute-force      (6)               hunt-nosqli           (5)
hunt-business-logic   (25)              hunt-ntlm-info
hunt-cache-poison     (8)               hunt-oauth            (22)
hunt-cicd             (2)               hunt-open-redirect    (7)
hunt-cloud-misconfig  (6)               hunt-race-condition   (10)
hunt-cors             (7)               hunt-rce              (87)
hunt-csrf             (18)              hunt-saml             (6)
hunt-deserialization  (20)              hunt-session          (2)
hunt-dom              (14)              hunt-sharepoint       (5)
hunt-file-upload      (5)               hunt-source-leak      (7)
hunt-graphql          (26)              hunt-springboot       (9)
hunt-grpc             (1)               hunt-sqli             (29)
hunt-host-header      (2)               hunt-ssrf             (34)
hunt-http-smuggling   (12)              hunt-ssti             (6)
hunt-idor             (39)              hunt-subdomain        (9)
hunt-k8s              (18)              hunt-tls-network      (6)
hunt-laravel          (3)               hunt-websocket        (8)
hunt-ldap                               hunt-xss              (29)
hunt-lfi              (24)              hunt-xxe              (21)
hunt-llm-ai           (21)

# added this release (all original):
hunt-jwt-crypto       (6)               hunt-forgot-password  (6)
hunt-shadow-api                         hunt-exceptional-conditions
hunt-spa-api                            hunt-captcha-bypass   (6)
hunt-rag-vector                         hunt-clickjacking     (6)
hunt-html-injection   (6)               hunt-fintech-graphql
```

此外还有备选技能：`hunt-cache-poison`、`hunt-race-condition`、`hunt-subdomain`。以及元路由 `hunt-dispatch`（由 `/hunt` 斜杠命令内部使用，不供用户直接调用）。

**精选的已公开披露报告总数**：681 —— 其中 633 份现已逐一引用且可审计，分布在 48 个模式库文件中（另有未计入 H1 报告统计的企业 CVE 目录）

**自动触发的工作方式**：只需描述你正在测试什么——例如 _“我在此端点上看到一个 `?url=` 参数”_——Claude 就会只加载 `hunt-ssrf`。无需按名称调用。

### 企业平台攻击（阶段 3 扩展——8 个技能）

针对企业环境的外部红队评估项目需要覆盖完整平台栈的攻击链，而不仅仅是 Web 应用。这 8 个技能用 2024-2026 年的最新 CVE 利用链和平台专属的实战手法扩展了阶段 3。

| 技能                            | 来源     | 用途                                                                                                                     |
| ------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------ |
| **`m365-entra-attack`**         | original | M365 / Entra ID 完整利用链——AADSTS 错误参考、用户枚举、智能锁定（Smart Lockout）计算、CA 绕过、ROPC、SAML SSO 浏览器流程 |
| **`okta-attack`**               | original | Okta 作为 IdP——租户发现、因子枚举、推送疲劳攻击、FastPass 滥用、OIDC redirect_uri 篡改                                   |
| **`cloud-iam-deep`**            | original | AWS / Azure / GCP IAM 权限提升——STS 链式调用、IMDS、K8s SA 令牌、混淆代理（confused-deputy）。获取凭据后的提权模型。     |
| **`vmware-vcenter-attack`**     | original | vSphere / vCenter / Workspace ONE / Aria CVE 利用链（CVE-2021-21972 → CVE-2024-37085）                                   |
| **`enterprise-vpn-attack`**     | original | Cisco ASA、Fortinet、Citrix NetScaler、PAN GlobalProtect、Pulse/Ivanti、SonicWall、F5 SSL VPN                            |
| **`apk-redteam-pipeline`**      | original | Android APK 红队流水线——获取 → jadx → 密钥 grep → Frida 插桩                                                             |
| **`ios-redteam-pipeline`**      | original | iOS 红队流水线——IPA 获取、解密、class-dump、keychain/ATS/证书固定（pinning）分析、Frida/objection 插桩                   |
| **`supply-chain-attack-recon`** | original | 依赖混淆、GH Actions 注入、SBOM 挖掘、容器镜像仓库暴露面（仅侦察，不含发布环节）                                         |

### 红队实战手法（跨阶段——3 个技能）

| 技能                              | 来源     | 用途                                                                                                                                                        |
| --------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`redteam-mindset`**             | original | 在任何红队评估项目开始时加载。操作者纪律纠偏，区分进攻性测试与防御性 WAPT。                                                                                 |
| **`mid-engagement-ir-detection`** | original | 在测试过程中检测 SOC 补丁、外部攻击者活动、基线偏移 → 将观察结果转化为可交付的发现项                                                                        |
| **`exploit-research`**            | original | 扫描器/CVE 线索 → 适用性闸门 → 公开利用研究（Exploit-DB、Metasploit、GitHub PoC）→ 阅读、改造、编译/移植 → 最小影响证明。仅针对外部服务；不涉及后渗透手法。 |

## 阶段 4：VALIDATE（报告前的闸门）

**使用时机**：你认为自己有了一个发现项——在起草任何报告之前

| 技能                | 来源     | 用途                                                      |
| ------------------- | -------- | --------------------------------------------------------- |
| `triage-validation` | vendored | 7-Question Gate（七问闸门）、4 道提交前闸门、永不提交清单 |

斜杠命令：`/triage`、`/validate`

7-Question Gate（七问闸门）：

1. 攻击者现在就能用真实的 HTTP 请求利用它吗？
2. 该影响是否在项目接受的影响类型列表中？
3. 该资产是否在范围内？
4. 它是否不依赖攻击者无法获得的高权限访问也能生效？
5. 这是否不是已知或已有文档记录的行为？
6. 影响能否被证明，而不仅仅是“技术上可能”？
7. 这是否不在永不提交清单上？

任一答案为 NO = KILL。继续前进。正是这一纪律把高产研究人员与噪音区分开来。

## 阶段 5：CAPTURE（证据规范）

**使用时机**：准备截图、导出 HAR 或附加证据时

| 技能                   | 来源     | 用途                                              |
| ---------------------- | -------- | ------------------------------------------------- |
| **`evidence-hygiene`** | original | Cookie 脱敏、PII 黑条遮挡、HAR 净化、截图采集顺序 |

涵盖的规程：

- Cookie 脱敏（哪些字段、用什么工具、截图时机）
- PII 黑条遮挡（其他用户数据、人脸、地址、SSN）
- HAR 文件净化（jq 过滤器）
- Burp 截屏规范（Repeater、Intruder、Proxy）
- DevTools 控制台 PoC 模式
- 多步骤 PoC 的命名约定
- 提交后的轮换规范

## 阶段 6：REPORT（提交）

**使用时机**：起草最终报告时

| 技能                          | 来源     | 用途                                                                                        |
| ----------------------------- | -------- | ------------------------------------------------------------------------------------------- |
| `report-writing`              | vendored | H1 / Bugcrowd / Intigriti / Immunefi 模板，CVSS 3.1 + 4.0                                   |
| **`bugcrowd-reporting`**      | original | Bugcrowd VRT 查询、严重等级申诉段落、OOS 反驳                                               |
| **`redteam-report-template`** | original | 面向客户的红队交付物——主题 / 观察 / 描述 / 影响 / 建议 / PoC。带嵌入截图的 MD + DOCX 打包。 |

斜杠命令：`/report`

---

## 集成层

工作流中技能所调用的工具。

| 工具                  | 用途                                                                                                                              |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| **Burp MCP**          | Claude 直接从 Burp 的代理历史记录中读取/重放 HTTP 流量。免去手动把 curl 粘贴到对话中的麻烦。                                      |
| **`hunt` shell 命令** | 评估项目文件夹骨架（`~/Targets/<name>/CLAUDE.md` + scope.md + findings/ + evidence/ + submissions.txt + notes.md + .gitignore）。 |
| **HackerOne API**     | 在外部与 `public-skills-builder` 配合使用，根据新公开披露的报告刷新 `hunt-*` 技能内容。                                           |

---

## 组合示例：完整评估项目演练

```
1. SCOPE
   $ hunt acme-bb              → scaffolds ~/Targets/acme-bb/
   $ cd ~/Targets/acme-bb
   $ claude                    → opens Claude Code in this folder
   "Help me parse the program page into scope.md"
   → triggers bb-methodology, populates scope.md

2. RECON
   "Run external recon on *.acme.com"
   → triggers offensive-osint + web2-recon
   → suggests: certificate transparency, JS endpoint extraction, S3 enum

3. HUNT
   "I see /api/users/{id}/orders in JS — testing IDOR with two test accounts"
   → triggers hunt-idor
   → walks through detection patterns, payloads, two-account verification

4. VALIDATE
   /triage
   "I get back the victim's order data when I change the user_id"
   → 7-Question Gate
   → returns PASS (assuming all checks pass)

5. CAPTURE
   "About to take a screenshot of the IDOR PoC"
   → triggers evidence-hygiene
   → reminds you to redact cookies, mask victim PII

6. REPORT
   /report
   → triggers report-writing + bugcrowd-reporting
   → produces ready-to-paste body + VRT mapping + severity request paragraph
```

---

## 技能加载机制

**自动触发**：当技能描述与你的提示词匹配时，技能就会加载。技能匹配器使用 YAML frontmatter 中的 `description` 字段。

**渐进式披露**：大型技能（例如 `offensive-osint`）保持 SKILL.md 精简，将详细的参考内容放在子文件夹中，仅在需要时加载。

**斜杠命令**：部分技能有显式的斜杠命令调用方式（`/triage`、`/validate`、`/report`、`/recon`、`/hunt`、`/scope` 等），可强制加载对应技能。

---

## 技能包中不包含的内容（有意留白）

- **没有自动化利用工具**——本技能包指导漏洞挖掘与报告撰写，不会自动发送 payload。自动化工作请使用 Burp 的 Active Scanner、sqlmap 等。
- **没有 CI/CD 集成**——这是面向个人研究人员的工作流技术栈，而非持续扫描流水线。
- **不处理泄露密钥的删除**——如果这套技术栈帮你发现了泄露的凭据，由你（和项目方）负责修复处置。
- **移动端覆盖双平台**——`apk-redteam-pipeline`（Android）和 `ios-redteam-pipeline`（iOS）覆盖移动红队侦察与插桩；深度运行时工作仍可配合 `Mobile-Security-Framework-MobSF` 或 Burp Mobile Assistant 使用。

---

## 延伸阅读

- [USAGE.md](https://github.com/elementalsouls/Claude-BugHunter/blob/main/USAGE.md) —— 带实战示例的完整用法演练
- [INSTALL.md](https://github.com/elementalsouls/Claude-BugHunter/blob/main/INSTALL.md) —— 分步安装指南
- [docs/credits.md](credits.md) —— 对上游来源的完整署名
- [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) —— 内置引入的基础
