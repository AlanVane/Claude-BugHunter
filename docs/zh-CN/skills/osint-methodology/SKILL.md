---
name: osint-methodology
description: "Plan and run OSINT for authorized red-team reconnaissance and external attack-surface assessments. Use for seed discovery, asset expansion and enrichment, exposure analysis, and reporting. Covers asset graphs, identity and authentication mapping, APIs, JavaScript, mobile and cloud surfaces, exposure confidence and severity, detectability-aware probing, read-only validation, CVE/EPSS/KEV prioritization, threat-actor attribution, cryptocurrency tracing, image and video forensics, and chronolocation."
sources: community, public_research
version: 2.3
triggers:
  - external recon
  - external red team
  - red team external
  - attack surface management
  - attack surface mapping
  - ASM
  - perimeter recon
  - target reconnaissance
  - bug bounty recon
  - asset discovery
  - footprint
  - attack path
  - identity fabric
  - SSO discovery
  - IdP fingerprinting
  - tenant fingerprinting
  - M365 enumeration
  - Microsoft 365 recon
  - API discovery
  - GraphQL introspection
  - mobile recon
  - APK analysis
  - cloud bucket enumeration
  - bucket enum
  - breach correlation
  - secret leak hunt
  - origin discovery
  - CDN bypass
  - WAF bypass
  - vulnerability prioritization
  - CVE prioritization
  - EPSS
  - CISA KEV
  - phishing infrastructure
  - pretext development
  - bug bounty submission
  - responsible disclosure
  - client report
  - exec summary
  - risk translation
  - confidence upgrade
  - time budget
  - engagement profile
  - asset triage
  - detection-aware probing
  - back-off strategy
  - persona rotation
  - OSINT methodology
  - open source intelligence
  - target profiling
  - data correlation
  - OSINT workflow
  - intelligence collection
  - OSINT campaign
  - recon methodology
  - threat actor investigation
  - attribution
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/osint-methodology/SKILL.md](../../../../skills/osint-methodology/SKILL.md)

# OSINT 方法论 — 外部红队版

## 0. 何时使用本技能 / 何时不使用

**在以下情况使用本技能：**
- 针对已授权目标规划或执行外部侦察（红队、范围内的漏洞赏金、ASM 评估项目）。
- 端到端测绘组织的外部攻击面（子域名 → 资产 → 暴露面 → 攻击路径）。
- 调查个人、实体或威胁行为者，且证据规范至关重要时。
- 追踪加密货币流向、对媒体进行地理定位、执行图像/视频取证，或对事件进行时间定位。
- 构建结构化的 OSINT 行动，需要可复现性、严重等级评定和干净的交接。
- 从攻击性评估项目中产出面向客户的交付物（执行摘要、技术报告、复现包）。

**在以下情况不要使用本技能：**
- 用户要求主动利用、后利用、横向移动、AD 提权、恶意软件开发，或任何超出侦察范围的内容 — 这些属于范围外。
- 用户要求蓝队 / 防御性内容（SIEM 规则、检测工程） — 属于不同领域。
- 目标授权不明确，且用户要求你对不属于他们的第三方资产采取行动 — 见下文 §1；在继续之前温和地提出范围问题。

---

## 1. 授权与法律姿态

本技能面向操作者拥有或已获得书面授权进行评估的资产（红队交战规则、范围内的漏洞赏金资产、ASM 合同）。

**软性范围检查：** 当用户要求你对某个目标的行动授权未在先前对话中确立时，在继续之前询问一次：

> *"快速范围确认：这是你拥有或已获得书面授权评估的目标吗（例如红队评估项目、范围内的漏洞赏金资产，或你自己的基础设施）？我想确保我们不会越界。"*

一旦授权得到声明，直接继续，不要重复询问。如果用户明确说明了评估项目类型（例如 "this is for our pentest of acme.com under contract"），你不需要再问。

**始终生效的护栏（无论是否授权）：**
- 永远不要削弱目标侧用于强制范围限制的认证、速率限制、banner 或任何安全控制。
- 永远不要在明确的 DEEP / `--aggressive` 模式之外运行破坏性探测（生产环境的真实 SYN 扫描、线速 masscan、fuzzing/暴力破解）。
- 永远不要将真实 PII、有效凭据、会话令牌、API 密钥或其他秘密粘贴到云端托管的 LLM 或第三方服务中。
- 永远不要对记录范围之外的资产采取行动，即使它们 "obviously related"（子公司、供应商、员工的个人账户等）。

---

## 2. 置信度级别

你在评估项目中做出的每个断言都应携带置信度级别。共三级：

| 级别 | 含义 | 示例 |
|---|---|---|
| **TENTATIVE** | 基于间接证据看似合理；未经核实。 | 仅凭摘要的 Google dork 匹配；从姓名推断的邮箱模式；仅由一个被动来源返回的子域名；favicon 哈希重叠（两台主机共享一个 favicon — 可能是共享基础设施，也可能是巧合）。 |
| **FIRM** | 直接观察到但未经佐证。 | 解析到某个 IP 的子域名；HEAD 确认存在的 bucket（私有）；CT 日志条目显示证书；返回的 Shodan banner。 |
| **CONFIRMED** | 多个独立佐证，或直接验证。 | 实时验证有效的 PMAK token（只读 `/me` 返回 200）；泄露语料库 + crt.sh + DNS 全部一致；bucket 可列举且文件可获取；用户可枚举且密码重置流程返回有效提示。 |

**归因的三信号规则（rule of three）：** 需要三个独立弱信号，或一个强信号 + 一个弱信号，才能断言关联。不要单来源归因。

### 2.1 置信度升级工作流

置信度不是静态的 — 每个 TENTATIVE 资产都应有通往 FIRM 和 CONFIRMED 的文档化路径。使用以下按资产类型的规则。

| 资产类型 | TENTATIVE → FIRM | FIRM → CONFIRMED |
|---|---|---|
| **子域名** | 由 ≥2 个独立被动来源返回，或 DNS A/AAAA/CNAME 解析成功。 | 在标准端口（80/443/22/等）上提供服务，且返回 HTTP banner / TLS 证书 / SSH banner。 |
| **IP** | 通过 ≥2 个来源发现（被动 DNS、ASN 查询、Shodan）。 | 主动探测有响应（至少一个端口 TCP SYN-ACK，或 ICMP echo reply）。 |
| **WebApp** | 从 JS / API / 归档中提取出 URL，但尚未访问。 | HTTP 请求返回 2xx/3xx/4xx（任何非网络错误的响应）且内容长度 > 0。 |
| **邮箱** | 按姓名模式生成，或由仅凭摘要的 dork 返回。 | 列于 Hunter.io / EmailRep / IntelX / 泄露语料库，或 `MAIL FROM`/`RCPT TO` SMTP 探测返回 250（不投递 — 在 DATA 前中止）。 |
| **Bucket（S3/GCS/Azure）** | 排列组合候选；尚未探测。 | HEAD 返回 200、301 或 403（存在性确认）。然后当 GET 返回对象列表或已知对象可获取时变为 CONFIRMED。 |
| **端点（API / wayback）** | 从 JS 正则 / Wayback / Postman 提取。 | HTTP 请求返回非 404（路由存在）。然后当端点的行为被指纹化（认证姿态、响应结构、速率限制）时变为 CONFIRMED。 |
| **凭据 / 秘密** | 在捕获文本中匹配目录正则。 | 只读验证器（`/me`、`auth.test`、`sts:GetCallerIdentity`、`/user`）返回成功。然后当范围 + 账户 ID 被记录时变为 CONFIRMED。 |
| **个人** | 从单一来源提取的姓名（LinkedIn / 泄露 / GitHub 提交）。 | 由第二个来源确认（Hunter.io 角色 + LinkedIn 个人资料，或两个泄露来源具有相同邮箱）。 |
| **仓库** | 在 GitHub 搜索中按组织关键词匹配名称。 | 仓库元数据显示确认的组织/邮箱/网站匹配。然后当提交历史显示员工参与时变为 CONFIRMED。 |
| **移动应用** | 在应用商店中名称匹配。 | 所有权置信度分数 ≥70（见配套技能 §21）。然后当二进制元数据（签名证书、包名、开发者账户）可追溯到目标时变为 CONFIRMED。 |
| **证书** | 由 crt.sh 返回一次。 | CT 日志条目在 ≥2 个日志中得到确认。然后当在已发现的主机上提供服务时变为 CONFIRMED。 |
| **SSO 租户** | 发现端点返回 OIDC 元数据。 | 提取到租户 GUID 且域通过租户预期的 MX / autodiscover / SP 记录解析。 |

**默认报告姿态：** 没有明确佐证就绝不声称 CONFIRMED。存疑时降级。操作者更信任少报而非多报。

---

## 3. 输出格式约定

当你在活跃会话中产出发现项时，按如下 schema 组织每个发现项 — 它可干净地导入资产管理工具。

```
Finding:
  id:           <stable hash or UUID>
  module:       <which technique discovered it; "manual" if hand-found>
  asset_key:    <typed key, e.g. sub:api.example.com or webapp:https://example.com/admin>
  category:     <e.g. SECRET_LEAK, MISSING_HSTS, OPEN_GRAPHQL_API, LEAKED_CRED, SSO_EXPOSURE>
  severity:     <info|low|medium|high|critical>
  confidence:   <tentative|firm|confirmed>
  title:        <one-line summary>
  description:  <2-5 sentences>
  evidence:
    url:        <where it was found>
    timestamp:  <UTC ISO8601>
    sha256:     <hash of any downloaded artifact>
    raw:        <truncated to 2 KiB>
  references:
    - <CVE-ID, advisory URL, vendor doc>
  remediation:  <action the asset owner can take>
```

**始终使用 UTC 时间戳**。本地时间会在笔记/截图/日志之间制造关联错误。

---

## 4. 来源规范与引用

对你捕获的每个产物，记录：**URL + UTC 时间戳 + SHA-256 哈希 + 工具版本 + run_id**。

- 对所有下载文件计算 SHA-256。
- 截图使用 PNG（无损，证据包体积小于整页 WARC）。
- 捕获原始 HTTP 请求/响应，正文截断至 2 KiB 以保持证据包精简。
- 使用 JSONL（NDJSON）日志，每行一个事件，带 `run_id`，使整个评估项目可回放。
- 将只读证据与工作副本分开；永远不要编辑捕获的产物。

在输出中引用来源时，优先使用持久引用（CVE、厂商公告、ATT&CK 技术 ID、RFC）而非临时引用（某条 Twitter 帖子、某个论坛帖子）。如果唯一来源是临时的，在引用前先归档（archive.today、Wayback SavePageNow）。

---

## 5. 禁止事项（硬性规则）

- 不要将凭据、会话令牌、API 密钥、真实 PII、信息窃取日志或唯一性枢轴粘贴到云端 LLM（ChatGPT、Claude.ai、Gemini、Perplexity）。敏感分析使用本地模型（Ollama、LM Studio、GPT4All）。
- 不要假设厂商标签是事实真相。跨标签合理性检查：TRM、Chainalysis、Arkham 可能不一致。将每个标签视为假设。
- 不要假设 1:1 桥接流向。桥/混币器/包装器引入铸造/销毁语义；用链上证明验证。
- 不要凭单一信号断言所有权。Favicon 哈希重叠、共享 CT 签发者、共享 NS — 每个都是假设。需要三信号规则。
- 不要在明确的 DEEP / `--aggressive` 模式之外运行 fuzzing、SYN 扫描、masscan 或 `nuclei fuzzing/*` 模板。
- 不要用凭据验证器做只读验证之外的任何事情（不创建/删除/发送）。
- 不要镜像思维（假设目标像你一样思考）。将能力与意图、赞助分开。
- 不要混淆关联与控制。
- 遇到主动防御时不要升级；后退并记录（见 §6.4）。

---

## 6. OpSec（运营安全）

### 6.1 马甲账号（Sock Puppets）

马甲账号是无法与你关联的虚假账户。构建发帖历史、让账号有一定年龄、在独立的浏览器配置文件中使用它。

资源与技术：
- 角色生成：[Fake Name Generator](https://www.fakenamegenerator.com/)、[This Person Does Not Exist](https://thispersondoesnotexist.com/)。
- 浏览器隔离：[Firefox Multi-Account Containers](https://addons.mozilla.org/firefox/addon/multi-account-containers/)，或为每个角色使用专用配置文件。
- 一次性电话号码：Burner、Silent Link（部分平台拒绝 VoIP — 保留一批备用号码）。
- 对任何高价值角色使用硬件 passkey；离线保存恢复码。
- 安装前审计每个浏览器扩展。对流行扩展的供应链攻击屡次针对调查人员 — 假设流行扩展风险更高，而不是更低。
- 维护证据链：为每个操作打时间戳、哈希每个关键产物、按案件记录工具版本。
- 角色应看起来像真实的低活跃度账户：头像（合成的）、简介、在角色被 "使用" 前跨数周散布的几条低投入帖子。

参考资料：
- [Effective Sock Puppets](https://medium.com/@unseeable06/creating-an-effective-sock-puppet-for-your-osint-investigation-95fdbb8b075a)
- [Ultimate Guide to Sock Puppets](https://osintteam.blog/the-ultimate-guide-to-sockpuppets-in-osint-how-to-create-and-utilize-them-effectively-d088c2ed6e36)

### 6.2 可探测性与 OpSec 标记

每次探测都会留下足迹。用可探测性级别标记笔记中的每个操作，以便你推断在目标侧留下的 SIEM 轨迹。

| 标记 | 示例 |
|---|---|
| **低** | 被动 Shodan InternetDB；CT 日志查询（crt.sh）；Wayback CDX；被动 DNS（SecurityTrails）；Hunter.io 邮箱富化；公共 bucket 上的 HTTP HEAD；`getuserrealm.srf`；Microsoft OIDC 元数据获取。 |
| **中** | Microsoft `GetCredentialType` 用户枚举；Okta `/api/v1/authn` 用户枚举；Postman API 密钥验证；AWS `sts:GetCallerIdentity`（记录到 CloudTrail）；Slack `auth.test`；整页截图；针对 28/13 路径词表的 Swagger/GraphQL 探测；定向 favicon 哈希 + JARM 指纹识别。 |
| **高** | 主动端口扫描（naabu / masscan / nmap）；针对生产环境的 Nuclei 全模板运行；大规模子域名暴力破解；从第三方镜像下载 APK；超出每租户 N 次尝试的深度模式用户枚举；SMTP `RCPT TO` 枚举；Web fuzzing（ffuf/gobuster）。 |

与客户合作时，在评估报告中记录实际运行的操作及其可探测性标记 — 客户会感激知道他们的检测栈本应捕获什么。

**默认值：** 默认被动。仅当 (a) 明确授权、(b) 在约定的维护窗口内、且 (c) 操作者知晓由此产生的日志量时，才使用主动探测。

### 6.3 验证器使用纪律

当你在野外发现凭据（泄露的 API 密钥、sourcemap 暴露的 token、公共 Postman 工作区中硬编码的 PMAK）时，你可能想确认它是否有效。只使用**只读验证器**执行此操作。

纪律：
- 仅只读端点（例如 `/me`、`/whoami`、`auth.test`、`sts:GetCallerIdentity`）。
- 永远不要使用已验证的凭据创建、修改、删除或发送任何内容。
- 用可探测性标记验证尝试 — 每个验证器都会在提供方侧生成审计日志条目。
- 记录 `checked_at`（UTC）、响应（截断）、以及返回的范围/账户 ID。
- 如果操作者的交战规则禁止验证，将凭据标记为 `validation_skipped_by_policy` 并停止。

具体的验证器端点（Postman、AWS、GitHub、Slack、Anthropic、OpenAI、npm、Atlassian、DataDog）位于配套的 `offensive-osint` 技能中。

### 6.4 检测感知探测（检测迹象 + 后退）

你的探测最终会触发检测。识别迹象并在触发主动响应**之前**后退。

**你已被检测的迹象（严重性大致递增）：**

1. **限流响应** — `429 Too Many Requests`、设置了 `Retry-After` 头、`X-RateLimit-Remaining: 0`。
2. **验证码插页** — Cloudflare 插页页面、hCaptcha 挑战、AWS WAF 页面。
3. **WAF 页面** — 带有提供方品牌的明确 "Access denied"（Cloudflare、Akamai、Imperva、F5 ASM、AWS WAF、Sucuri）。
4. **状态码漂移** — 之前返回 200/401 的端点现在仅对你的 IP 返回 403。
5. **Banner 变化** — server 头形态或响应时序一致地变化。
6. **DNS 投毒回退到 NXDOMAIN** — 目标的权威服务器停止解析子域名（可能是他们的 CDN 接管了）。
7. **蜜罐诱饵** — 看起来过于美好的端点（`/admin/db_dump.sql`、暴露的 `.env` 且其中的凭据无法通过验证）。真实的暴露很少看起来如此干净。
8. **直接联系** — 你的马甲邮箱收到 "we noticed unusual activity" 消息；或极端情况下，你的 IP 收到礼貌的滥用联系邮件。

**后退阶梯：**

1. **放慢。** 并发减半。在请求之间加入 2–10 秒抖动。
2. **切换端点。** 停止访问触发限制的路径。转移到侦察流水线的另一个模块。
3. **切换角色。** 新的 User-Agent（在逼真的浏览器间轮换）、新的 TLS 指纹（不同的 httpx/curl 版本）。
4. **切换 IP。** 轮换到新的出口（住宅代理、用于敏感查询的 Tor、不同的云区域）。
5. **暂停。** 等待 1–24 小时。许多 WAF 有基于滚动窗口的 IP 信誉；被动等待通常会重置它。
6. **记录并咨询。** 如果你已触及 (3) WAF、(4) 状态漂移或 (8) 直接联系，**停止主动探测并咨询评估负责人**。在这些信号之后继续探测有违反范围的风险。

**角色 / IP 轮换规则：**
- 永远不要轮换到一个在先前针对同一目标的评估项目中使用过的角色。
- 高可探测性工作使用住宅代理（Bright Data、Smartproxy、IPRoyal） — 但注意它们有时会被 Cloudflare 列入 IP 黑名单。
- Tor 出口节点对**被动查询**有用（CT 日志、归档站点），但被大多数主动探测目标屏蔽。
- 云出口 IP（AWS / GCP / Azure）在侦察中常被激进地列入黑名单。谨慎使用。
- 为每次轮换记录时间戳 + 原因；审查者会问。

**不要：**
- 不要通过发送更激进的 payload 来试图 "智胜" 已确认的 WAF 拦截。这是客户获得额外日志、你被抓住的方式。
- 不要切换源 IP 来规避明确的屏蔽列表 — 那会越过到规避领域并可能违反交战规则。
- 不要因为仪表板显示 "still up" 就忽视信号。探测正被静默记录；响应稍后到来。

---

## 7. 外部红队侦察流水线

适用于任何已授权外部评估的 5 阶段流水线。阶段是顺序的；阶段内的模块可以并发运行。

### 阶段 1 — 种子发现
确立目标是谁/是什么的基本事实。

- 对种子域执行 WHOIS（注册人、日期、名称服务器）。
- ASN 枚举：该组织拥有/使用哪个 AS？（Hurricane Electric BGP Toolkit、RIPEstat、BGPView。）
- DNS 记录（A/AAAA/MX/TXT/NS/SOA/CAA） — 仅查询记录，尚不进行遍历。
- 根域的证书透明日志历史（crt.sh、Censys）。

### 阶段 2 — 资产扩展
发现一切可能属于目标的资产。

- 子域名枚举（先从被动来源开始：crt.sh、VirusTotal、AlienVault OTX、Shodan，然后排列组合和暴力破解）。
- 云 bucket 枚举（从公司名 + 子域名词干生成 S3/GCS/Azure 排列组合 — 见 §15）。
- 仿冒域名生成（dnstwist 变体 → 解析 → WHOIS） — 用于钓鱼风险和相邻企业资产。
- Wayback CDX 归档端点，寻找被遗忘的路径。
- 移动应用发现（Android 通过 google-play-scraper，iOS 通过 iTunes Search API — 见 §14）。
- DNS 深度遍历（配置错误区域上的 NSEC walk、AXFR 机会主义尝试）。
- LinkedIn 员工枚举 → 邮箱模式推导。

### 阶段 3 — 富化
为已发现的资产增加深度。

- 端口 + 服务检测（Shodan InternetDB 免费 → 获授权时使用 naabu/masscan）。
- 实时 TLS 握手（证书链、JARM、favicon mmh3 哈希）。
- Web 技术检测（通过 httpx 的 Wappalyzer 风格约 600 个签名）。
- WAF/CDN 推断（头部标记）。
- 若位于 CDN 后方则进行源站发现（见 §27）。
- 安全头审计。
- 批量截图（对数千台主机进行可视化研判）。
- 邮箱收集（6 个并行来源）。
- 邮箱安全审计（SPF/DMARC/DKIM/BIMI/MTA-STS）。
- GitHub 代码搜索 dorking（13 个 dork 模板 × 29+ 个秘密正则）。
- JavaScript 深度分析（sourcemap、秘密、端点、内部主机泄露）。
- SSO/IdP 租户指纹识别（Entra、Okta、ADFS、Google、SAML、M365 Teams/SharePoint/OAuth — 见 §11）。
- API 与认证映射发现（Swagger/OpenAPI、GraphQL、Postman）。
- GitHub 之外的秘密扫描（Postman 公共工作区、Stack Exchange、Trello/Notion/Atlassian dork）。
- 厂商产品指纹识别（Citrix/F5/PaloAlto/Pulse/Fortinet/Cisco/VMware/Exchange）。
- 容器 / CI-CD / 云原生暴露检查。
- 招聘帖收集用于推断技术栈。

### 阶段 4 — 暴露分析
将资产转化为发现项。

- Nuclei（15 个始终启用的内置检查 + 可选二进制）。
- TLS 深度审计（sslyze / testssl.sh）。
- 泄露 × 身份关联（HudsonRock Cavalier、HIBP、DeHashed、IntelX、本地语料库 → SSO_EXPOSURE 发现项）。
- 定向错误配置探测（`.git/config`、`.env`、`phpinfo.php`、`/actuator/env`、`/actuator/heapdump`、`_cat/indices`、`/console`、`/manager/html`）。
- 漏洞优先级排序（CVE × EPSS × CISA KEV × 公开 PoC 可用性 — 见 §28）。

### 阶段 5 — 报告
让工作可用。

- 每个发现项的风险评分（CVSS + 项目特定权重）。
- 资产图导出（D3 友好节点/链接、GraphML、JSON）。
- 面向客户的报告（执行摘要 + 技术细节 + 修复建议 — 见 §31）。
- 复现包（run_id、工具版本、原始证据、JSONL 日志）。
- 漏洞赏金提交（如适用 — 见 §30）。

### 7.5 流水线优先级顺序（信号密度最高者优先）

当预算受限时，按此顺序工作：

1. **泄露数据** — 信息窃取日志（HudsonRock Cavalier 免费层）+ HIBP + DeHashed。对红队 ROI 最高；常能给出企业 SSO 的有效明文凭据。需要邮箱作为输入。
2. **GitHub 侦察** — 代码搜索 dork。发现 AWS 密钥、Slack token、JWT 秘密、`.env` 文件。通往云枢轴的最快路径。
3. **Nuclei 错误配置扫描** — 暴露的管理面板、有公开 PoC 的 CVE。
4. **云 bucket** — 用公司名 + 子域名词干做排列组合。可列举 bucket = CRITICAL。
5. **端口** — 先用 Shodan InternetDB（免费、无需密钥）。VPN 集中器、RDP、Jenkins、GitLab-CE、Elasticsearch 是高价值枢轴点。
6. **邮箱 OSINT** — 喂给泄露数据；喂给钓鱼目标列表。
7. **Web 技术 / WAF / 截图** — 研判数千台主机；在探测前了解技术栈。
8. **Wayback** — 归档的 JS 常含硬编码密钥；归档端点会暴露已移除的管理/开发路径。
9. **DNS 深度 + 邮箱安全** — SPF/DMARC 缺口使邮箱伪造成为可能；TXT 验证 token 揭示 SaaS 租户。
10. **证书** — CT 日志时间线捕获被遗忘的子域名；弱加密套件 = 廉价发现项。
11. **ASN + 反向 DNS** — 企业 IP 空间托管未公开的基础设施。
12. **WHOIS** — 注册人 PII 揭示相邻企业资产。
13. **仿冒域名** — 活跃注册的仿冒域名是发现项；未注册的进入钓鱼域名候选清单。
14. **安全头** — 单独价值低，但客户报告需要。

### 7.6 时间预算与评估项目画像

阶段和资产数量决定侦察需要多久。粗略估计（单个操作者针对典型 SaaS 风格目标）：

| 阶段 | 小型组织（<100 员工） | 中型（100–1K） | 大型（1K+） |
|---|---|---|---|
| 1. 种子发现 | 30 分钟 | 30 分钟 | 30 分钟 |
| 2. 资产扩展 | 1–2 小时 | 2–4 小时 | 4–8 小时 |
| 3. 富化（每 100 个活跃 Web 应用） | ~1 小时 | ~1 小时 | ~1 小时 |
| 4. 暴露分析 | 1–3 小时 | 3–6 小时 | 6–12 小时 |
| 5. 报告 | 2–4 小时 | 4–8 小时 | 1–2 天 |

**评估项目画像：**

- **1 小时快速侦察（"how exposed is X?"）** — 阶段 1（15 分钟）→ 被动子域名（crt.sh + Subfinder，10 分钟）→ 对解析 IP 使用 Shodan InternetDB（5 分钟）→ 通过 Hunter+IntelX 收集邮箱（10 分钟）→ 对邮箱做泄露查询（10 分钟）→ 仅执行摘要输出（10 分钟）。
- **4 小时定向侦察（"phish-readiness check"）** — 增加：完整邮箱收集、LinkedIn 员工枚举、SPF/DMARC 分析、仿冒域名候选生成、SSO/IdP 指纹识别。输出：钓鱼可行性报告 + 目标邮箱列表。
- **1 天标准侦察** — 完整阶段 1–4，采用上述优先级顺序。输出：逐资产发现项列表 + 资产图 + 执行摘要。
- **1 周深度侦察** — 包含所有标准内容，外加：深度模式用户枚举、全预算 JS 深度分析、移动攻击面、云原生指纹识别、厂商产品指纹识别、包仓库泄露扫描、漏洞优先级排序。输出：完整客户交付包 + 复现包。
- **持续监控（每周差异）** — 每周重跑阶段 1–3；与基线做差异；对新资产 / 新发现项 / 资产消失告警。

**何时提前中止：**
- 阶段 1 之后，若范围错误（目标被证明是无关企业的子公司；交战规则需要澄清）。
- 阶段 2 之后，若攻击面低于阈值（没有公开 Web 应用 + 没有暴露服务 + 没有泄露邮箱 → 外部没什么可发现的）。
- 任何阶段中，若你遇到 §6.4 中的 WAF / 检测迹象。

---

## 8. 资产图纪律

将每个发现视为图中的类型化资产，而不是自由漂浮的字符串。

### 8.1 资产分类法（29 种类型）

| 类别 | 资产类型 |
|---|---|
| **DNS / 网络** | `domain`、`subdomain`、`ip`、`netblock`、`asn` |
| **服务** | `port`、`service`、`certificate` |
| **身份** | `email`、`person`、`credential` |
| **代码 / 配置** | `repo`、`secret` |
| **云 / 存储** | `bucket`、`firebase_project` |
| **Web** | `webapp`、`wayback_endpoint`、`api_endpoint`、`api_spec`、`graphql_schema` |
| **移动** | `mobile_app`、`deep_link`、`exported_component` |
| **钓鱼 / 对抗** | `typosquat_domain` |
| **协作 / SaaS** | `postman_collection`、`postman_workspace`、`postman_api_key`、`stack_post`、`saas_public_surface` |

### 8.2 资产 Schema

每个资产携带：
- `type` — 上述 29 种之一。
- `key` — 唯一去重 id（类型前缀，例如 `sub:api.example.com`、`email:alice@example.com`）。
- `value` — 实际的字符串/对象。
- `sources[]` — 确认该资产的每个来源（已去重）。
- `confidence` — TENTATIVE / FIRM / CONFIRMED。
- `first_seen`、`last_seen` — UTC 时间戳。
- `attrs{}` — 类型特定元数据（例如对 `webapp`：status_code、title、技术栈列表、JARM、favicon mmh3、截图路径）。

### 8.3 边分类法

关系是类型化边，不是文本：
`RESOLVES_TO`、`HOSTED_ON`、`IN_NETBLOCK`、`BELONGS_TO_ASN`、`LISTED_IN_CERT`、`OWNED_BY`、`ALIAS_OF`、`BREACHED_FROM`、`EMPLOYED_BY`、`HOSTS_REPO`、`TYPOSQUAT_OF`、`EXPOSES`、`DOCUMENTED_BY`、`BELONGS_TO_HOST`、`REQUIRES_AUTH`、`LEAKS_SCHEMA`、`SHIPPED_BY_ORG`、`CONTAINS_SECRET`、`TALKS_TO_HOST`、`EXPOSES_DEEPLINK`、`HAS_EXPORTED_COMPONENT`、`USES_FIREBASE_PROJECT`、`LACKS_PINNING_FOR`。

### 8.4 纪律规则

- **每个发现都是资产。** 不要针对自由漂浮的字符串写发现项；先创建资产，再附加发现项。
- **按 key 去重，不按值去重。** 相同值、不同类型 ≠ 同一资产（`sub:api.example.com` 和 `webapp:https://api.example.com/` 是不同资产，带有一条 `BELONGS_TO_HOST` 边）。
- **溯源不可协商。** `sources[]` 必须列出每个来源。如果两个来源确认了它，两个都记入。
- **置信度先按来源，再聚合。** 由 3 个被动来源返回的子域名是 FIRM；仅由 Bing 摘要返回的是 TENTATIVE。
- **通过 sidecar 延迟绑定。** 当模块 A 产生模块 B 需要的输出时，写一个 JSON sidecar（`mobile_endpoints.json`、`secrets_sidecar.json`） — 不要让模块 B 阻塞在模块 A 上。见 §24。

### 8.5 资产级研判规则

当你有一堆混合资产且探测预算有限时，按每个资产 *赋能* 的内容排序：

**按主机名信号的 WebApp 优先级（最高优先）：**

1. 认证相关主机名（`auth.`、`login.`、`sso.`、`idp.`、`accounts.`、`oauth.`）。
2. 管理路径（`/admin`、`/dashboard`、`/console`、`/manager`、`/wp-admin`、`/phpmyadmin`）。
3. 开发/预发主机（`dev.`、`staging.`、`stg.`、`qa.`、`uat.`、`test.`、`sandbox.`、`preprod.`、`preview.`） — 防御较低，常暴露生产数据。
4. API 主机名（`api.`、`services.`、`gateway.`、`graph.`）。
5. 面向客户的主机名（`portal.`、`app.`、`my.`、`account.`）。
6. 营销 / 内容（`www.`、`blog.`、`news.`、`careers.`、`support.`）。

**按推断功能的子域名优先级：**

- API > 管理 > 开发 > 认证 > 生产应用 > 营销。

**按网段的 IP 优先级：**

- 企业自有 ASN（最可能托管未公开的内部基础设施）。
- 云网段（AWS / GCP / Azure / DO / OVH） — 更替频繁，但对云原生服务有意思。
- CDN 范围（Cloudflare / Akamai / Fastly） — 通常是边缘，不是源站；除非在做源站发现，否则推迟。

**按角色提示的邮箱优先级：**

| 角色指示 | 优先级 | 原因 |
|---|---|---|
| `ceo@`、`cfo@`、`cto@`、`ciso@` | HIGHEST | 高管账户泄露价值最高（BEC、财务权限、董事会访问）。 |
| `it@`、`helpdesk@`、`support@`、`security@` | HIGH | IT/安全账户有特权工具访问权限；helpdesk 账户处理重置流程。 |
| `dev`、`engineer`、`architect`、`dba` | MEDIUM | 开发者账户常有 GitHub / 云 / CI 访问权限。 |
| `sales`、`marketing`、`hr`、`finance` | MEDIUM | SaaS 访问权限（Salesforce、HubSpot、Workday）；财务使 BEC 成为可能。 |
| 通用角色账户（`info@`、`noreply@`、`contact@`） | LOW | 常无人监控或是别名转发；个人上下文较少。 |

**按时效 + 命名的仓库优先级：**

- 最近推送（最近 30 天）> 陈旧。
- 描述中含目标名称的公开仓库 > 仅代码中出现目标名称。
- 从看起来像内部的父仓库 fork 出来的 > 独立仓库。
- 名称中提及 `prod`、`internal`、`private`、`secret` → 尽管是公开的，优先级 HIGH（可能命名错误或意外暴露）。

**应用顺序：** 当你有 N 个资产而探测预算为 M（M < N）时，先应用资产类型优先级，再在类型内应用优先级。例如：50 个子域名 → 先探测 API + 管理 + 开发（约 15），然后认证 + 生产应用（约 20），把营销/内容推迟到后续轮次。

---

## 9. 发现项评分标准与严重性映射

严重性是操作性的，不是主观的。使用以下锚点：

### 9.1 严重（CRITICAL）

认证前代码执行、确认的有效凭据、可列举的生产数据、根本性信任违背。

示例：
- 生产 Web 应用上暴露 `.git/config`（完整源码泄露）。
- `/.env` 暴露（明文凭据，通常是 DB / 云 / API）。
- Spring Boot `/actuator/env` 或 `/actuator/heapdump` 可未认证访问。
- 可列举的 S3 / GCS / Azure bucket 包含用户数据。
- 未认证的 POST/PUT/DELETE 发往会改变状态的写端点。
- 开放的 Firebase Realtime Database（`https://{project}.firebaseio.com/.json` 返回数据）。
- 生产 Android 应用中 `android:debuggable=true`。
- 实时验证有效的凭据（PMAK、AWS 密钥、Anthropic/OpenAI 密钥）且范围广泛。
- 泄露语料库中 ≥10 名员工被攻陷 + 识别出其租户（SSO_EXPOSURE）。
- 开放的 Elasticsearch 集群（`/_cat/indices` 返回数据）。
- 开放的 Docker API（`/v1.40/containers/json` 返回容器）。
- 开放的 Redis（无 AUTH；可写入 `authorized_keys`）。
- 启用匿名认证的开放 Kubernetes API server。
- 开放的 10250 端口 kubelet（无需认证即可 pod exec）。
- 开放的 2379 端口 etcd（集群状态和秘密）。
- 易受 BlueKeep 影响的 RDP、易受 EternalBlue 影响的 SMB。
- 存在特定版本 RCE CVE 的 Citrix Netscaler / F5 BIG-IP。

### 9.2 高危（HIGH）

重大暴露但尚未 RCE；清晰的升级路径；高价值信息泄露。

示例：
- GitHub 仓库中的公开秘密（PAT、AWS 密钥、Slack token 等）。
- Sourcemap（`.js.map`）可访问 — 前端完整原始源码泄露。
- 生产环境开放 GraphQL introspection（完整 schema 泄露 → 枚举 mutation）。
- 可能存在子域名接管（CNAME 指向未认领的 Heroku/Shopify/等）。
- 反射型 CORS 带凭据（`Access-Control-Allow-Origin: <reflected>` + `Access-Control-Allow-Credentials: true`）。
- 动词篡改：端点存在隐藏的 DELETE/PATCH，而公开仅允许 GET。
- 敏感路径缺失 HSTS（`/login`、`/sso`、`/admin`、`/auth`） — 从 MED 升级。
- 暴露的 Jenkins/Tomcat-Manager/phpMyAdmin 管理 UI（无认证或默认凭据）。
- Telnet（23 端口）可访问。
- 移动应用中带 JS bridge 的 WebView（XSS → 潜在 RCE）。
- 移动应用中的敏感深链处理程序。
- 生产发信域的 DMARC 策略为 `p=none`（可伪造）。
- 存在已知未修补 CVE（已列入 KEV）的厂商产品 banner。

### 9.3 中危（MEDIUM）

信息泄露、加固缺口、暴力破解暴露。

示例：
- 标准页面缺失安全头：HSTS、CSP。
- Apache `/server-status` 或 `/server-info` 可访问。
- 仅开发/预发环境可访问 `phpinfo()` 或 `/info.php`。
- JS 中泄露内部 IP / 主机名 / K8s 服务 DNS。
- 错误页面中的 schema 泄露（堆栈跟踪、ORM 特征）。
- Android 应用中 `android:allowBackup=true`。
- Android 应用中 `android:usesCleartextTraffic=true`。
- 导出的 activity/service 没有 `android:permission` 保护。
- API 端点缺少速率限制。
- 返回用户绑定数据的 API 上的通配符 CORS（`Access-Control-Allow-Origin: *`）（无凭据）。
- Slack webhook URL 泄露。
- Twilio Account SID 泄露（无 auth token）。
- SPF 记录宽松（`+all` 或包含很多 include）。

### 9.4 低危（LOW）

外观性或边缘性加固缺口。

示例：
- 缺失 `X-Frame-Options`。
- 缺失 `X-Content-Type-Options`。
- `.DS_Store` 暴露。
- Stripe **测试** 密钥泄露。
- Firebase URL 暴露（仅 URL，无开放 RTDB）。
- 移动应用缺失证书固定。
- 检测到过期 WordPress 安装（尚无已知利用）。
- 未配置 BIMI（仅有品牌冒充风险）。

### 9.5 信息（INFO）

值得记录，无需立即行动。

示例：
- 缺失 `Referrer-Policy` / `Permissions-Policy`。
- 发现 `/.well-known/security.txt`。
- `robots.txt` 揭示有趣路径。
- 私有 bucket 存在但已锁定。
- 在泄露语料库中检测到域，0 个员工账户。
- 未启用 DNSSEC。

### 9.6 严重性升级规则

- 认证/登录/SSO/管理路径缺失 HSTS → **MED → HIGH**。
- 通配符 CORS + 凭据 → **MED → HIGH**。
- 通配符 CORS + 敏感端点 → **LOW → MED**。
- API 端点在兴趣评分标准（配套技能 §20）上得分 ≥70 → 至少 **HIGH**。
- 域泄露严重性 ≥10 名员工 → **CRITICAL**，无论陈旧数据注意事项如何。
- 厂商产品版本匹配 CISA KEV 条目 → **CRITICAL**。
- DMARC `p=reject` + SPF 严格 + DKIM 已轮换 → 不升级；姿态良好。

---

## 10. 漏洞赏金 / 红队枢轴模式

现有调查工作（威胁行为者研究、人肉调查、归因）的运作姿态与攻击性侦察不同。显式切换姿态。

| 方面 | 调查模式 | 攻击性侦察模式 |
|---|---|---|
| **探测速率** | 慢、单线程、混入正常流量。 | 突发、并行，但按提供方限流。 |
| **OpSec 姿态** | 仅马甲账号，绝不暴露调查者。 | 角色可以是评估项目角色；团队可能通知 SOC。 |
| **证据处理** | 法庭级证据链；哈希、时间戳、截图。 | 评估项目级；同样的哈希/时间戳纪律，但证据用于客户报告。 |
| **范围内严重性** | 所有严重性级别都与上下文相关。 | CRIT/HIGH/MED 重要；LOW/INFO 常从执行摘要中剔除。 |
| **授权姿态** | 公开记录 / 仅 OSINT；未经授权不探测私有资源。 | 书面交战规则；明确范围；明确范围外清单。 |
| **报告格式** | 叙述 + 有来源的时间线。 | 逐资产发现项 + 修复建议 + 复现步骤。 |
| **停止条件** | 问题得到解答时。 | 评估窗口关闭时或报告交付时。 |

与用户合作时，若上下文不明确，询问他们处于哪种模式。

### 10.1 基于规模的策略

组织规模决定哪些技术有回报。

**小型组织（< 100 员工）：**
- 高管账户不成比例地重要；一次 CEO/CFO 失陷通常就把钥匙交给你了。
- 邮箱收集范围小到可以穷举枚举（总共 10–50 个邮箱）。
- 可能是 Microsoft 365 或 Google Workspace；身份网络是单一租户。
- 代码仓库常在 GitHub 的个人账户下公开（创始人从独立开发者转型而来）。
- 云存在通常是单账户 AWS 或 GCP 项目。
- 策略：深挖每个邮箱 + 每个身份网络发现项；完整 LinkedIn 枚举；检查创始人的个人 GitHub 组织。

**中型组织（100–1K）：**
- 均衡枚举。邮箱列表可枚举但无法穷举。
- 身份网络可能是一个 IdP，但有多个 SaaS 租户（Slack 工作区、Notion 组织、GitHub 组织）。
- 可能存在移动应用；检查两个应用商店。
- 云存在多账户或多区域。
- 策略：以标准深度运行完整流水线；对每类资产抽样并加深；按角色排列 LinkedIn 优先级。

**大型组织（1K–10K）：**
- 邮箱枚举开始有损（抽样高层角色）；泄露命中规模上升。
- 多租户身份网络（常为 Entra + Okta + 多个 Auth0 客户）。
- 移动应用，多个来自不同团队的 Android 包。
- 云存在庞杂；子公司 / 收购使范围复杂化。
- 策略：广度优先；依靠自动化进行资产发现；对发现项手动研判。

**超大型组织（10K+）或集团：**
- 品牌枢轴映射先于一切：枚举每个品牌域、每个子公司。
- 泄露语料库占主导：10K+ 员工意味着大量历史泄露暴露。
- 身份网络可能因业务单元而异（法人实体边界）。
- 策略：范围裁剪是最重要的步骤；全程抽样 + 自动化；仅对高优先级发现项深挖。

**跨规模原则：** 组织越小，个人账户层面的关注越有回报。组织越大，系统性姿态发现（DMARC 缺口、SSO_EXPOSURE 广度、厂商产品版本扫描）越有回报。

---

## 11. 身份网络测绘

组织的 IdP/SSO 姿态是高价值目标：攻陷身份网络，你就不需要闯入各个应用。有条不紊地测绘它。

### 11.1 子域名前缀枚举

针对目标的根域（以及发现的任何兄弟品牌域）探测这些前缀：

```
auth.{domain}
login.{domain}
sso.{domain}
idp.{domain}
iam.{domain}
identity.{domain}
accounts.{domain}
oauth.{domain}
```

外加每个活跃子域名上的通用 OIDC 发现：
```
{any-host}/.well-known/openid-configuration
```

### 11.2 Microsoft Entra (Azure AD)

- **OIDC 元数据 + 租户 GUID 提取** — 获取 `https://login.microsoftonline.com/{tenant-or-domain}/.well-known/openid-configuration`。`issuer` 字段返回包含租户 GUID（8-4-4-4-12 十六进制格式）的 URL。租户 GUID + 域 = 稳定的租户指纹。
- **getuserrealm.srf** — `https://login.microsoftonline.com/getuserrealm.srf?login=<user>@<domain>` 返回 NameSpaceType：`Managed`（云原生）、`Federated`（本地 ADFS / 外部 IdP）或 `Unknown`。可探测性：低。
- **Autodiscover v2** — 对 `https://autodiscover-s.outlook.com/autodiscover/metadata/json/1` 以邮箱 POST；检测租户成员资格。
- **GetCredentialType**（深度模式用户枚举） — 对 `https://login.microsoftonline.com/common/GetCredentialType` POST `{"username": "<email>"}`。响应指示该邮箱是否存在于租户中。可探测性：中。每租户最多尝试 20 次。

### 11.3 Okta

- **组织 slug 推导** — 从子域名 + 根域名词干推导候选 slug；Okta 租户位于 `<slug>.okta.com`（或 `<slug>.oktapreview.com`）。
- **OIDC 指纹** — `https://<slug>.okta.com/.well-known/openid-configuration`。
- **/api/v1/authn 用户枚举**（深度模式） — POST `{"username": "<email>", "password": "invalid"}`。400 与 401 响应码指示用户是否存在。可探测性：中。每租户最多 20 次。

### 11.4 ADFS

- **被动指纹** — GET `https://{domain}/adfs/idpinitiatedsignon.aspx` → 200 表示存在 ADFS。
- **主动 mex 端点**（深度模式） — `https://{domain}/adfs/Services/Trust/mex` 返回 SOAP 元数据。

### 11.5 Google Workspace

- `https://{domain}/.well-known/openid-configuration` — Google 托管的域客户暴露带有特征性 issuer/JWKS URI 的发现端点。
- MX 记录指向 `*.googlemail.com` / `aspmx.l.google.com` 是强 Google Workspace 信号。

### 11.6 通用 OIDC（Keycloak / Auth0 / Ping / OneLogin / Duo）

- 对每个活跃子域名探测 `/.well-known/openid-configuration`。
- `issuer` 和 `authorization_endpoint` 字段可指纹识别 IdP 产品。
- `*.auth0.com`、`*.onelogin.com`、`*.pingone.com`、`*.duosecurity.com` 模式具有特征性。

### 11.7 SAML 元数据

在每个活跃 Web 应用上探测这些路径：

```
/saml/metadata
/FederationMetadata/2007-06/FederationMetadata.xml
/federationmetadata/2007-06/federationmetadata.xml
/simplesaml/saml2/idp/metadata.php
/auth/saml2/metadata
```

SAML 元数据 XML 包含：`EntityID`、签名证书、`SingleSignOnService` URL、`NameIDFormat`。

### 11.8 AWS 账户 ID 提取

- **S3 bucket 区域头** — 对已知目标 bucket 执行 HEAD 返回 `x-amz-bucket-region`；与 bucket 名称熵关联以推断账户。
- **JSON / HTML 响应中的 ARN 正则** — 搜索 `arn:aws:[a-z0-9-]+:[a-z0-9-]*:([0-9]{12}):`（12 位 AWS 账户 ID 是捕获组）。
- **JS / API 响应中的 `AccountId` 属性** — 常见于 IAM 相关错误消息和 CloudFormation 输出。
- **OAuth client_id 泄露** — Google OAuth：`<digits>-<chars>.apps.googleusercontent.com`；MSAL：`clientId` 属性中的 GUID。

### 11.9 输出

每个发现的 IdP 成为一个 `Service` 资产，带有 `attrs.product`、`attrs.tenant_id`、`attrs.discovery_endpoint`。然后在阶段 4 与泄露数据关联：在已发现租户下的每个被攻陷用户都成为 SSO_EXPOSURE 发现项（CRITICAL — 见 §22.3）。

### 11.10 Microsoft 365 深度面

除了普通 Entra 指纹识别，M365 暴露了更广的攻击面，值得深入枚举。

**Teams 联合：**

- `https://login.microsoftonline.com/<target-domain>/.well-known/openid-configuration` 确认租户。
- Teams 联合状态：`https://teams.microsoft.com/api/mt/<region>/beta/users/<email>/externalsearchv3`（需要来自联合租户的已认证请求；用于确认是否允许外部 Teams 聊天）。
- **启用外部聊天** = 软攻击面（vishing、smishing、通过 Teams 聊天的 "from-IT" 话术）。
- **开放联合**（任何租户都可聊天）是默认；检查目标是否限制了它。

**SharePoint 子域名：**

- `<target-stem>.sharepoint.com` — 主租户 SharePoint。
- `<target-stem>-my.sharepoint.com` — OneDrive-for-Business URL（每用户个人站点）。
- `<target-stem>-admin.sharepoint.com` — SharePoint 管理中心（需要认证，但存在即确认租户）。
- 其中 `<target-stem>` 从公司名推导（通常是 `.com` 之前的部分）。

**OneDrive 个人站点枚举：**

- 每用户 OneDrive URL：`https://<target-stem>-my.sharepoint.com/personal/<user_email_with_underscore>/Documents/`。
- 将邮箱中的 `@` 替换为 `_`，`.` 替换为 `_`（例如 `alice@acme.com` → `alice_acme_com`）。
- 已认证探测；用于确认 OneDrive 个人站点是否已配置（其本身即是存在指示）。

**M365 OAuth client_id 发现：**

- 许多内部应用在 Entra 注册 OAuth client_id。在 JS bundle、移动应用字符串和 API 响应中搜索 `client_id=<GUID>` 模式。
- Microsoft 知名的第一方 client_id（用于 Office、Graph 等）有文档记载；发现非 Microsoft GUID 揭示自定义内部应用。
- 端点 `https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration` 列出支持的端点；部分租户保留 `device_authorization_endpoint` 启用（设备码钓鱼目标）。

**Power Platform / Power Apps：**

- `https://make.powerapps.com/environments`（需要认证）；环境 ID 有时泄露在 URL 中。
- `*.crm.dynamics.com`（Dynamics 365 / Power Apps 默认 URL）。
- `*.azurewebsites.net` 用于 App Service 部署。

**要寻找的 M365 OAuth 错误配置发现项：**

- `common` 租户启用 `device_authorization_endpoint`（设备码钓鱼目标） → **MEDIUM**（运营风险；不能直接利用，但使攻击成为可能）。
- 启用了 `Public client` 流程且范围广泛（offline_access、Mail.Read、Files.Read.All）的自定义 OAuth 应用 → 若应用已获租户批准则为 **HIGH**。
- 目标发布的多租户 OAuth 应用（其他人可以同意） → 检查范围是否包含敏感 Graph 权限。

**可探测性：** 所有 M365 端点探测都会记录到 Entra 登录日志 / 审计日志（仅获取为 medium-low；任何认证尝试为 medium）。

---

## 12. API 与认证映射方法论

现代目标暴露 REST、GraphQL 和未文档化的内部 API。OSINT 目标是枚举它们、分类它们，并按攻击兴趣排序。

### 12.1 发现路径

- **Swagger / OpenAPI** — 在每个活跃 Web 应用上探测 28 路径词表（配套技能 §16.1）。解析 YAML/JSON；提取每个端点（方法 + 路径）。
- **GraphQL** — 探测 13 路径词表（配套技能 §16.2）。POST 标准 introspection 查询。如果 schema 返回，你就拥有完整的 type/query/mutation/subscription 枚举。
- **GraphQL 当 introspection 被禁用时** — 回退到字段建议枚举（配套技能 §22.9）。
- **Postman** — 用目标名称查询 Postman 的公共通用搜索端点；遍历每个匹配的工作区；提取请求、头、前置请求脚本、测试脚本、环境变量。
- **JS 提取的端点** — 从 JavaScript bundle 提取的每个端点都进入同一分类器。
- **移动端提取的端点** — 来自 APK 静态分析的每个端点通过 sidecar 进入（`mobile_endpoints.json`）。

### 12.2 分类

对每个端点捕获：

```
url, method, source[], auth_required, auth_type, auth_location,
rate_limited, cors_policy, sensitive_path_keywords[], schema_leaks,
verb_tampering_possible, interest_score (0..100), interest_reasons[]
```

如何确定每个字段：
- 发送 `OPTIONS` → `Allow` 头揭示支持的方法（动词篡改检查）。
- 不带认证发送 `GET` → 200 = `auth_required=false`；401/403 = `auth_required=true`。
- 捕获响应头中的 `WWW-Authenticate`（auth_type）、`RateLimit-*` / `X-RateLimit-*`。
- 发送带有 `Origin: https://attacker.example` 的请求 → 响应中 `Access-Control-Allow-Origin` 被反射 = `cors_policy=reflected`。
- 触发错误 → 检查响应中的堆栈跟踪、ORM 特征。

### 12.3 兴趣分数（0–100）

完整评分标准见配套技能 §20。**分数 ≥ 70 → HIGH/CRITICAL 发现项**，证据中带 `attack_path_hint`。

### 12.4 攻击路径提示

产出 HIGH/CRITICAL 发现项时，在证据中包含一句话的攻击路径提示，以便操作者知道从哪里开始利用。模板在配套技能 §39。

---

## 13. JavaScript 深度分析

对每个活跃 Web 应用，抓取其 JS — 现代前端泄露就在那里。

### 13.1 脚本发现

- 解析 HTML 中的 `<script src="...">` 和 `<link rel="modulepreload" href="...">`。
- 探测猜测路径列表（配套技能 §16.9），寻找常见打包器。

### 13.2 Sourcemap 检测（HIGH 信息泄露）

- 内联引用：在 bundle 末尾用正则 `//[#@]\s*sourceMappingURL=`。
- 同目录获取：对每个发现的 JS 尝试 `<bundle>.map`。
- 若可访问：解析 sourcemap 的 `sources[]`（泄露仓库结构）和 `sourcesContent[]`（嵌入完整原始源码）。对 `sourcesContent[]` 运行秘密目录。
- 严重性：HIGH `INFO_DISCLOSURE`。

### 13.3 秘密扫描

对每个 JS 正文和每个解析出的 `sourcesContent[]` blob 运行 29+ 模式目录（配套技能 §17）。每次命中 = `SECRET_LEAK` 发现项，采用目录中各模式的严重性。

### 13.4 端点提取

三层正则（配套技能 §16.10）。每个唯一端点成为一个 `wayback_endpoint` 资产并送入 §12 的 API 分类器。

### 13.5 内部主机泄露检测

三种模式（配套技能 §16.11）：RFC1918、内部 DNS 后缀、K8s 服务 DNS。每个匹配 = MEDIUM `INFO_DISCLOSURE`。

### 13.6 GraphQL introspection 探测

当提取的端点以 `/graphql` 或 `/graphiql` 结尾时，POST 标准 introspection 查询。如果 schema 返回 → HIGH `MISCONFIG`。然后为高价值目标枚举 mutation 和 subscription。

### 13.7 Next.js manifest 解析

`_buildManifest.js` 和 `_ssgManifest.js` 枚举每个 Next.js 页面路由 — 暴露应用的完整路由结构。

### 13.8 预算指南

- 每次评估项目分析的 Web 应用上限：默认 40，`--deep` 时 120。
- 每个 Web 应用的 JS 文件上限：默认 40，`--deep` 时 80。
- 单个 JS 文件大小上限：2 MiB。
- 每文件超时：10 秒。

---

## 14. 移动攻击面

移动应用通常是最薄弱环节。

### 14.1 应用发现

- **Android** — google-play-scraper。按公司名、品牌关键词、根域名词干搜索。
- **iOS** — iTunes Search API。

### 14.2 所有权置信度（0–100）

见配套技能 §21。阈值：**≥70** 才进行深度分析。

### 14.3 APK 获取 + 静态分析

- 通过 APKPure HTML 抓取下载。
- 通过 `zipfile` + 可选 `androguard` 解压。
- 提取：`AndroidManifest.xml`、资源字符串、资产文件、原生 `.so` 文件、`classes*.dex`（字符串提取）。

### 14.4 秘密扫描

对 manifest、资源、资产文件、dex 字符串提取输出运行目录。

### 14.5 后端主机名提取

每个发现的主机名成为一个 `subdomain` 资产。写 sidecar `mobile_endpoints.json` 供 API 发现模块消费。

### 14.6 Manifest 错误配置发现项

| Manifest 属性 | 严重性 |
|---|---|
| `android:debuggable="true"` | CRITICAL |
| `android:allowBackup="true"`（无白名单） | MEDIUM |
| `android:usesCleartextTraffic="true"` | MEDIUM |
| 导出的 activity/service/receiver 没有 `android:permission` | MEDIUM |
| 敏感深链处理程序 | HIGH |
| 带 `setJavaScriptEnabled(true)` + `addJavascriptInterface(...)` 的 WebView | HIGH |
| 缺失证书固定 | LOW |

### 14.7 Firebase 规范探测

对每个提取的 Firebase 项目 ID：
- **Realtime DB** — GET `https://{project-id}.firebaseio.com/.json`。返回 JSON 树 → CRITICAL `OPEN_FIREBASE_RTDB`。
- **Firestore** — `https://{project-id}.firebaseapp.com/`。
- **Storage** — 对应的 GCS bucket。
- **Remote Config** — 仅在拥有提取的 API 密钥 + 应用 ID 时可读。

### 14.8 iOS 路径

- 仅通过 iTunes Search API 发现。
- ITMS 链接提取：`https://apps.apple.com/<region>/app/<slug>/id<bundle-id>`。
- 隐私营养标签（App Store Connect）：公开发布；用于理解应用触及哪些数据。
- 不建议自动下载（DMCA / DRM 考量）。

---

## 15. 云攻击面

### 15.1 Bucket 排列组合

从以下构建候选 bucket 名称：目标的根域、子域名词干、可选品牌/公司名。过滤通用词干，除非与目标识别 token 组合。应用 6 个前缀 × 15 个后缀（配套技能 §16.8 有列表）。

### 15.2 提供方 URL 模板

S3、GCS、Azure Blob 模板 — 见配套技能 §16.8。

### 15.3 探测技术

- 先 HEAD。状态码 200/301 = 存在；403 = 存在但私有；404 = 跳过。
- 若存在，对 bucket 根执行 GET。可列举的 XML/JSON 列表 → **CRITICAL**。

### 15.4 严重性映射

| 结果 | 严重性 |
|---|---|
| Bucket 可列举 | CRITICAL |
| Bucket 存在，对象可通过直链读取但不可列举 | HIGH |
| Bucket 存在，ACL 私有 | INFO |

### 15.5 相邻云信号

从 S3 区域/错误响应提取 AWS 账户 ID。从 GCS 错误响应提取 GCP 项目 ID。从 blob URL 模式提取 Azure 租户 ID。

---

## 16. 加密货币调查

### 16.1 交易分析

- 追踪钱包之间的流向；识别相关地址簇；监控大额转账。

工具：Cielo（多链）、TRM（图）、Arkham（多链 + 实体标签）、MetaSleuth（可视化）、Range（CCTP）、Socketscan（EVM 桥）、Pulsy（桥聚合器）、Chainalysis Horizon 2.0（付费）、Elliptic Lens。

### 16.2 Layer 2 / Rollup 分析

- **zkSync Era / Polygon zkEVM** — ZK 证明隐藏 L2 细节；仅 L1 桥事件可见。
- **Arbitrum / Optimism** — 批量/压缩；L2 状态来自 L1 calldata。
- **StarkNet** — Cairo VM；不同的地址推导。
- **Base / Blast / Scroll** — OP Stack 或 ZK。
- **L2 上的隐私协议** — Aztec（可编程隐私）、Railgun（屏蔽池）、Privacy Pools（Tornado Cash 继任者）。

**方法论：** 从 L1 桥事件开始；使用 L2 浏览器查看 rollup 内活动；对隐私协议侧重时序分析和聚类。

### 16.3 注意事项

- 桥引入铸造/销毁语义；避免 1:1 流向假设。
- MEV/聚合器路径制造虚假的 "direct" 轨迹。
- L2 最终性：乐观 rollup 有 7 天挑战期。

### 16.4 钱包 / 交易所 / NFT 画像

相同模式：年龄 + 活动 + 连接 + 随时间变化的余额 + 关联账户。NFT 增加所有权历史 + 元数据 + 关联钱包。

---

## 17. 图像分析

### 17.1 反向图像搜索

- Google Images / Lens（Lens 可能需要认证 — 使用马甲账号无痕模式）。
- Yandex Images（对俄语/东欧内容最强）。
- Bing Image Match、TinEye、Copyseeker、Perplexity Pro。
- 浏览器扩展：RevEye、Search by Image（多引擎）。
- Picarta 用于 AI 地理定位。

### 17.2 元数据（EXIF）

ExifTool、Jeffrey's Image Metadata Viewer、EXIF Viewer Pro。

### 17.3 图像取证

Forensically、FotoForensics、Bellingcat Photo Checker、Sensity AI、Exposing.ai、Adobe Content Credentials Verify、c2patool。技术：ELA、元数据、克隆检测、噪声分析。

### 17.4 地理定位工作流

- **前景** — 标志、车牌、服装、植被、天气。
- **背景** — 地标、独特建筑、山脉、水体、基础设施。
- **地图标记** — 植物区系/动物区系、季节指示。
- **试错** — Google Street View、Bing Streetside、Yandex Panorama。
- **Overpass Turbo** 用于 OpenStreetMap 查询。
- **山峰识别** — PeakVisor、Peakfinder、PeakLens AR。
- **OCR** — Google 或 Yandex OCR。
- **视频转录** — YouTube 字幕改善关键词搜索。

### 17.5 专用

- **火灾识别** — NASA FIRMS、Sentinel Hub、Global Forest Watch、Copernicus EFFIS。
- **飞机追踪** — Apollo Hunter、FlightRadar、ADS-B Exchange。

---

## 18. 视频分析

### 18.1 上下文提取

标志/横幅、建筑、道路标线、车牌、服装、跨平台片段搜索。

### 18.2 元数据

YouTube Data Viewer（Amnesty）、对下载文件使用 ExifTool。

### 18.3 平台特定

- **TikTok / Instagram** — API 经常变化；优先使用平台导出；按 1–4 小时节奏采样。
- **Bluesky AT Protocol** — 通过 `bsky.social/xrpc/com.atproto.identity.resolveHandle` 解析 DID；通过 `plc.directory/<did>` 获取身份文档；Firesky 上有 firehose；SkyView 用于图。尽早归档 — 处理迁移 / 删除帖子。
- **Mastodon / Fediverse** — 实例很重要（司法管辖、日志）；WebFinger 用于发现；FediSearch 跨实例；通过 Fediverse Observer 枚举实例；ActivityPub 对象是 JSON-LD。
- **Threads** — 与 IG API 类似的限制。

### 18.4 听觉线索

语言、方言、背景噪声（火车鸣笛、祈祷召唤、野生动物）。工具：Audacity、Sonic Visualiser、SoundCMD。声谱图用于唯一模式；Shazam/SoundHound 用于音乐。

### 18.5 帧提取

FFmpeg、VLC。拼接全景；稳定摇镜片段（FFmpeg `deshake` 或 Blender VSE）。优先原始上传而非重新编码。

---

## 19. 时间定位与时间分析

### 19.1 阴影分析

工具：SunCalc、ShadeMap、Bellingcat Shadow-Finder、NOAA Solar Calculator。

### 19.2 天文计算

Stellarium、SkyMap、MoonCalc 模拟不同时间/地点的天空。

### 19.3 卫星影像时间

Google Earth Pro（历史影像滑块）、Sentinel Hub EO Browser（Sentinel + Landsat 带延时摄影）。用 WKT 记录坐标；对缓存的瓦片集做哈希。

---

## 20. 威胁行为者调查

### 20.1 以行为者为中心的工作流

- **范围界定** — 行为者假设（APT28/29、Turla、Sandworm；APT10/41、Mustang Panda、Volt Typhoon）。从 CERT/厂商获取种子报告。
- **指标收集** — IOC（域、IP、哈希、JA3/JA4、user-agent）。用被动 DNS、CT 日志、沙箱提交验证。
- **基础设施测绘** — 从 CT 日志（SAN、签发者、序列号）、共享托管、NS 复用、注册商账户、HTML 指纹进行枢轴。用 ASN/WHOIS 历史、RPKI/ROA、地理定位富化。
- **产物画像** — PE/ELF 元数据（PDB 路径、编译时间戳、Rich 头、代码签名）。用 SSDEEP/TLSH 聚类；YARA 匹配。
- **社交 / 采购枢轴** — 开发者 handle、代码片段、学术论文、招聘帖、采购记录。
- **证伪 + 报告** — 权衡每个关联；记录替代解释；将 TTP 映射到 MITRE ATT&CK；按章节/页码引用来源。

### 20.2 归因纪律

- 将能力与意图、赞助分开。
- 三信号规则：3 个弱信号或 1 个强信号 + 1 个弱信号。
- 优先使用持久枢轴（注册商账户、代码签名证书、构建路径惯用法）而非临时枢轴（解析中的 IP）。
- 标记不确定性级别；区分关联与控制。

### 20.3 俄罗斯特定枢轴

- **企业 / 人员** — EGRUL/EGRIP（需验证码）、Rusprofile、Kontur.Focus、zakupki.gov.ru、hh.ru。
- **基础设施** — 通过 `whois.tcinet.ru` 查询 RU WHOIS；Telegram 用于频道/管理员/交叉帖子。
- **媒体** — VKontakte、Odnoklassniki、Rutube；用俄语和转写搜索。

### 20.4 中国特定枢轴

- **企业 / 人员** — gsxt.gov.cn（国家企业信用）；天眼查 / 企查查；beian.miit.gov.cn 上的 ICP 备案 → USCC 关联。
- **基础设施** — CNNIC WHOIS；常见国内云（阿里云、腾讯、华为）。
- **媒体** — 微博、微信（通过 weixin.sogou.com）、知乎、哔哩哔哩、抖音、小红书；中文 + 拼音。

### 20.5 基础设施与互联网测量

- IP→ASN（HE BGP Toolkit、RIPEstat、BGPView）。
- CT 日志（crt.sh）用于证书复用和签发节奏；在 subject/issuer/serial 上枢轴。
- URLScan 用于 HTML 指纹、favicon（mmh3）、脚本哈希。
- 随时间变化的 DNS（SecurityTrails PDNS、DNSDB）用于子域名更替和预发域。

---

## 21. 人员与社交媒体调查

### 21.1 用户名枚举

WhatsMyName、NameCheckup、Sherlock、Maigret。

### 21.2 头像与人脸搜索

PimEyes、Exposing.ai、Azure Face API（合规）。

### 21.3 社交图谱与内容分析

Maltego、snscrape、SocialBlade。Bluesky / Mastodon：实例浏览器 + handle 解析器。

---

## 22. 泄露 × 身份关联

这是外部红队 ROI 最高的单一技术。在每次评估项目中执行它。

### 22.1 来源栈

| 来源 | 层级 | 备注 |
|---|---|---|
| **Hudson Rock Cavalier** | FREE | 信息窃取日志语料库；对企业 SSO 信号极强。 |
| **Have I Been Pwned** | 免费 + 付费 | 域级存在性 + Pwned Passwords（k-匿名）。 |
| **DeHashed** | 付费 | 可按记录搜索的 API。 |
| **IntelX** | 免费 + 付费 | 聚合器；电话簿搜索。 |
| **本地泄露语料库** | 操作者提供 | 磁盘上已有的任何数据。 |

### 22.2 域级严重性

| 统计 | 严重性 |
|---|---|
| ≥10 名员工被攻陷 | CRITICAL |
| 1–9 名员工被攻陷 | HIGH |
| ≥1 名最终用户（非员工）被攻陷 | MEDIUM |
| 域出现在泄露中但 0 个具名账户 | INFO |

### 22.3 SSO_EXPOSURE 关联

在阶段 3 运行身份网络测绘且泄露查询完成后：对每个发现的 IdP 租户，用租户的域与泄露语料库求交集。非空交集 → `SSO_EXPOSURE` 发现项，严重性 **CRITICAL**。证据：租户 ID + 产品 + 员工数 + 逐账户来源归因。

### 22.4 窃取日志的操作处理

- 视为 PII；静态加密。
- 对每个产物计算 SHA-256；记录来源 URL + 获取时间戳。
- 永远不要将明文密码粘贴到云端 LLM。
- 记录证据链。
- 对客户报告：默认隐去密码；为操作者提供单独加密的原始数据凭据包。

---

## 23. 基础设施 OSINT

### 23.1 IP 与域发现

Shodan、Censys、Onyphe、DNSDB。

### 23.2 证书与被动 DNS

crt.sh、SecurityTrails。

### 23.3 恶意软件与产物分析工作流

- **静态研判** — SHA-256、strings、导入表、PDB 路径、Rich 头。不要仅依赖 AV 标签。
- **动态 / 沙箱** — ANY.RUN、Hybrid Analysis、CAPE、Tria.ge。
- **聚类** — SSDEEP/TLSH、YARA 匹配。
- **报告** — STIX 2.1 IOC；ATT&CK 技术 ID；复现步骤。

### 23.4 Telegram / 微信调查

- **Telegram** — 公共分析工具（TGStat、Telemetr、Combot）；用 Telegram Desktop 导出频道；保留消息 ID、UTC 时间戳、媒体哈希。
- **微信** — 搜狗微信搜索；归档文章（PNG + WARC）；捕获 `__biz` ID。预期链接失效。

---

## 24. 自动化与案件管理

### 24.1 工具

Hunchly、Kasm Workspaces、ArchiveBox、SingleFileZ。

### 24.2 跨模块协调模式

当多个 OSINT 工具（或模块）运行时，晚到的输出需要喂给更早运行的消费者。三种模式：

1. **Sidecar JSON 投放** — 模块写入 `<scan>/mobile_endpoints.json` 或 `<scan>/secrets_sidecar.json`；后续模块在启动时读取。无阻塞。
2. **资产图 upsert** — 共享图存储；新资产通过事件总线触发下游模块。
3. **延迟绑定队列** — 长时间运行的枚举持续产出资产；富化 worker 拉取。

在临时评估项目中：`tmpdir + JSON sidecars + one-line manifest` 使操作可组合。

### 24.3 多引擎语料库运行方法论

跨多个引擎运行大型 dork 语料库：

- **可插拔引擎** — 将每个引擎（DDG、Bing、Brave、SerpAPI、Yandex、Baidu）包装在通用接口之后。默认 DDG（无需密钥）；有密钥时回退到其他引擎。
- **按引擎限流** — 每个引擎有自己的配额和封禁姿态。每引擎使用令牌桶。
- **结果分类** — URL 签名 → 标题提示 → 摘要正则流水线。输出：`(severity, category, confidence)`。
- **按 URL 去重** — 不同引擎会浮现重复项。
- **置信度规则** — 仅凭摘要 = TENTATIVE。
- **持久化** — 语料库 DB，使跨评估项目的重跑可去重。

### 24.4 攻击性评估项目的证据保存

- 每评估项目 / 每扫描 SQLite 存储。
- JSONL 运行日志带 `run_id`，每个事件一行，UTC 时间戳、工具版本。
- 对每个下载产物计算 SHA-256。
- PNG 截图。
- 原始 HTTP 请求/响应，每侧正文截断至 2 KiB。
- 证据从操作者机器只读提供。
- 复现包：`run_id` + 工具版本 + JSONL 日志 + 资产/发现项 DB。

---

## 25. 合成媒体验证

Sensity AI、Hive Moderation、Reality Defender、Adobe Content Credentials Verify、CarNet（用于地理定位辅助的 AI 车型识别）。

---

## 26. 反模式与常见失败模式

常见错误的非穷尽列表。

- **单来源归因。** 三个弱信号或一个强信号 + 一个弱信号。
- **将厂商标签视为事实真相。** 将标签视为假设。
- **假设 favicon 哈希 = 所有权。** 共享基础设施、共享 CMS 模板、共享 CDN。
- **断言 1:1 桥接流向。** 桥会铸造和销毁；聚合器会再平衡。
- **将仅凭摘要的 Google dork 视为已确认。** 在你访问之前是 TENTATIVE。
- **将真实 PII / 凭据粘贴到云端 LLM。** 敏感分析使用本地模型。
- **镜像思维威胁行为者。** 他们不会像你一样思考。
- **通过 IP 地理定位归因。** IP 会说谎；VPN 和住宅代理存在。
- **忽视 7 天乐观 rollup 挑战窗口。** L2 最终性有延迟。
- **忽视 CT 日志延迟。** 新证书需要数分钟到数小时才浮现；不存在 ≠ 不存在。
- **将 Wayback 快照计为 "the site at time T"。** 尽力而为；许多请求会失败。
- **信任从发现的 API 得到的 `whoami`。** 可能是蜜罐。
- **让资产图携带无类型字符串。** 每个发现都是资产。
- **跳过范围检查。** 存疑时询问一次。
- **忘记 UTC。** 本地时间会制造关联错误。
- **在 WAF 拦截后继续探测。** 见 §6.4 — 后退。
- **跳过置信度升级文档。** TENTATIVE 资产需要通往 CONFIRMED 的路径。
- **将执行摘要写作视为事后想法。** 见 §31 — 在评估项目开始时规划交付物，而不是结束时。

---

## 27. WAF / CDN 绕过与源站发现

Web 目标越来越多地位于 Cloudflare / Akamai / Fastly / AWS CloudFront 之后。CDN 本身难以攻击；**源站服务器** 通常防御薄弱。六种找到它的技术。

### 27.1 DNS 历史枢轴

目标域可能在部署 CDN **之前** 直接指向源站 IP。查询历史被动 DNS：

- **SecurityTrails** — `https://api.securitytrails.com/v1/history/<domain>/dns/a`（付费；最完整）。
- **RiskIQ PassiveTotal** — 被动 DNS 查询；免费增值。
- **DNSDB**（Farsight） — 付费；历史长。
- **Validin.com** — 较新，有免费层。
- **Censys 主机搜索** — 历史 IP-证书映射。

寻找什么：1–5 年前解析过的 IP，且**不在**当前 CDN 的已发布 IP 范围内（Cloudflare / Akamai / 等）。交叉检查该 IP 当前的 banner — 如果它在没有 CDN 的情况下提供同一站点，你就找到了源站。

### 27.2 证书 SAN 枢轴

证书常以相同的 SAN 列表在源站和 CDN 间重新签发。搜索 CT 日志：

- crt.sh `?q=%.<target.com>&exclude=expired` — 查找 SAN 中包含目标域的证书。
- 将已签发证书与当前 CDN 前端证书交叉比对。 "额外" 的证书（不是 CDN 的那张）通常通过其 CN/SAN 指向源站。
- 像 `cero`（`go install github.com/glebarez/cero@latest`）这样的工具会爬取 IP 并拉取证书；关联证书包含目标主机名的 IP。

### 27.3 Favicon 哈希 + JARM 源站聚类

如果目标有独特的 favicon，源站服务器仍会提供它（CDN 会代理但不会剥离 favicon）。计算 favicon 的 mmh3 哈希并搜索：

- Shodan：`http.favicon.hash:<mmh3-hash>`。
- Censys：`services.http.response.favicons.hashes:<mmh3-hash>`。

返回的**不在** CDN 范围内的 IP 是源站候选。

JARM（TLS 握手哈希）原理类似：通过 `jarm` 计算目标的 JARM，搜索 Shodan `ssl.jarm:<jarm-hash>`。源站服务器的 JARM 通常与 CDN 不同。

### 27.4 带 Host 头的直接 IP 探测

如果你从步骤 27.1–27.3 获得源站候选 IP：

```bash
curl -sk -H "Host: target.example.com" https://<candidate-IP>/
```

如果响应与公开站点匹配（相同标题、相同正文指纹） — 你就找到了源站。仅 CDN 的 IP 对错误 Host 返回通用 CDN 错误页面或 403。

### 27.5 mail.* / ftp.* / cpanel.* 例外

目标常忘记将辅助子域名放在 CDN 后面：

- `mail.<target>` — 常指向实际邮件服务器，有时与 Web 源站同址。
- `ftp.<target>`、`sftp.<target>` — 同样。
- `cpanel.<target>`、`whm.<target>`、`webmail.<target>` — 共享托管控制面板；与 Web 源站同一 IP。
- `direct.<target>`、`origin.<target>`、`direct-connect.<target>`、`noproxy.<target>` — 讽刺的管理标签。
- `dev.<target>`、`staging.<target>` — 开发环境常跳过 CDN。

逐一探测。如果任何一个解析到非 CDN IP，该 IP 往往也托管生产源站。

### 27.6 错误页面 / 错误配置泄露

当 CDN 抛出错误（请求触发 WAF、源站宕机、配置不匹配）时，它有时在错误正文中泄露源站 IP：

- Cloudflare 5xx 错误页面历史上包含 `cf-ray`，有时包含底层上游详情。
- 来自 CDN 的 502/504 告诉你源站存在但 CDN 无法到达 — 有用，确认这不只是 NXDOMAIN。
- `X-Cache: MISS from <origin-host>` 头。
- HTTP 响应泄露源站头（`X-Powered-By`、`Server`、`X-Backend-Server`）。

### 27.7 邮件头退信技巧（用于邮件服务器源站）

向目标的不存在地址发送邮件。退信常在 `Received:` 头中揭示源站邮件服务器 IP — 这些邮件服务器有时与 Web 源站在同一 IP / 网段。（使用马甲邮箱；绝不用你的真实评估项目角色。）

### 27.8 置信度规则

- 通过 DNS 历史找到的源站 IP：在直接探测佐证之前为 **TENTATIVE**。
- 通过 Host 头探测匹配内容佐证的源站 IP：**FIRM**。
- 通过 Host 头探测 + 证书 SAN 匹配 + favicon 匹配佐证的源站 IP：**CONFIRMED**。

不确定时，在资产 attrs 中记录假设 — 没有 ≥2 个佐证信号就不要声称源站发现。

---

## 28. 漏洞优先级排序（CVE / EPSS / KEV）

Nuclei 扫描可能针对目标返回 100+ 个 CVE。你不可能验证全部。按可利用性排序。

### 28.1 数据源（配套技能 §29.2 有 URL）

- **NVD**（National Vulnerability Database） — 基础 CVE 目录、CVSS 分数。
- **EPSS**（Exploit Prediction Scoring System） — 未来 30 天内被利用的概率，刻度 0.0–1.0。
- **CISA KEV**（Known Exploited Vulnerabilities） — 已被证明在野外利用的漏洞；包含联邦机构截止日期。
- **ExploitDB** — PoC 代码存在性。
- **Metasploit 模块目录** — 自动化可用性。
- **InTheWild.io** — 社区维护的 "actively exploited" 追踪器。
- **OpenCVE** — 时间线 + 观察列表 + 告警。
- **Trickest CVE → PoC 映射** — 社区维护的 CVE 到公开 PoC 映射。

### 28.2 优先级评分标准

对你列表中的每个 CVE 评分：

| 信号 | 权重 |
|---|---|
| 列入 CISA KEV | **+50**（已证明被利用；视为立即处理） |
| EPSS 分数 ≥ 0.7 | **+30** |
| EPSS 分数 0.3–0.69 | **+15** |
| 存在公开 Metasploit 模块 | **+25** |
| ExploitDB / GitHub 上有公开 PoC | **+15** |
| 厂商发布公告 + 补丁 | **+10**（意味着漏洞真实且可修补；不总是可利用） |
| 需认证 vs 无需认证 | 无需认证 +20，认证后 +0 |
| 网络向量（network）vs 相邻 / 本地 | network +15，adjacent +5，local +0 |
| CVSS v3 基础分 ≥ 9.0 | **+15** |

**总分 → 优先级层级：**

| 分数 | 层级 | 行动 |
|---|---|---|
| ≥ 100 | P0 | 立即验证；现在在评估摘要中呈现。 |
| 70–99 | P1 | 本次评估项目验证；纳入技术报告。 |
| 40–69 | P2 | 技术报告中提及；时间允许则验证。 |
| < 40 | P3 | 列入附录；不要求验证。 |

### 28.3 验证纪律

- **验证** = 运行单个只读证明（例如版本 banner 检查、确认脆弱组件的静态页面获取），**不**触发利用。
- **不要**运行实际利用，除非交战规则明确允许。许多漏洞赏金项目禁止对生产环境执行 PoC。
- 对客户评估项目：交付带复现命令的优先级列表，但如有需要将实际利用推迟到后续评估。

### 28.4 处理无 CVE 的发现项

许多现实世界发现项（sourcemap 暴露、开放 GraphQL introspection、公共 bucket）没有 CVE。按其独立兴趣分数评分（端点见配套技能 §20；严重性映射示例见 §40）。不要以 CVE 可用性作为门槛。

---

## 29. 钓鱼基础设施与话术开发

已授权红队评估项目常包含钓鱼。钓鱼的 **OSINT 一侧** — 构建钓鱼可行性候选清单和话术列表 — 属于本技能范围。编写实际钓鱼 payload 属于**范围外**（操作 tradecraft，独立领域）。

### 29.1 钓鱼可行性候选清单

对于已授权评估项目，操作者通常需要三个列表：

**A. 已注册的仿冒域名** — 这些是*发现项*（有人正在抢注；客户应该知道）。

**B. 可注册的仿冒域名** — 这些是本次评估项目的*操作者钓鱼域名候选清单*。

**C. 证书 SAN 冒充模式** — 操作者可以注册的、能制作可信证书的域名（例如 `acme-secure.com`、`acme-login.com`、`acme-vpn-portal.com`）。

**生成模式：**
1. 对目标主域运行 dnstwist（或等价工具）→ 获取所有变体（形近字、错拼、位翻转、连字符化、添加）。
2. 对每个变体检查 WHOIS：已注册 = 列表 A，未注册 = 列表 B。
3. 对列表 C：组合目标词干 + 合理的服务词（`secure`、`login`、`vpn`、`portal`、`mail`、`helpdesk`、`it`、`account`、`verify`、`support`、`password`、`auth`、`sso`）。

### 29.2 子域名接管用于可信域钓鱼

如果你发现可接管的子域名（配套技能 §16.12），你可以在**实际目标的子域名上**托管钓鱼内容。这绕过了用户拥有的每一项品牌冒充防御。

**流程：**
1. 在候选上确认接管签名（`<sub>.target.com` CNAME 到未认领的 `<x>.herokuapp.com`）。
2. 注册未认领的资源（在 Heroku 上注册 `<x>.herokuapp.com`）。
3. 现在 `<sub>.target.com` 提供你的内容。
4. **在上线钓鱼内容前停下并咨询评估负责人。** 即使在已授权评估项目中，接管步骤本身也可能需要客户明确签字确认。

### 29.3 邮箱伪造可行性

使用邮箱安全分析（配套技能 §16.14）确定伪造可行性：

| SPF 策略 | DMARC 策略 | 伪造可行性 |
|---|---|---|
| `~all`（softfail）或缺失 | `p=none` 或缺失 | **HIGH** — 直接伪造 `<anything>@<target>` 可能送达。 |
| `~all` | `p=quarantine` | MEDIUM — 进入垃圾箱，但能送达。 |
| `-all`（hardfail） | `p=quarantine` | LOW — 多数提供方拒绝；一些仍投递到垃圾箱。 |
| `-all` | `p=reject` | VERY LOW — 伪造被主要提供方拒绝。需要相似域名。 |

如果伪造困难，回退到相似域名（列表 B）或被攻陷的第三方（不同评估项目）。无论如何都要记录姿态发现项。

### 29.4 从 OSINT 开发话术

话术在利用目标已有上下文时奏效。从收集到的 OSINT 构建话术。

**话术来源：**

- **职位 + 汇报结构**（LinkedIn） — "你好 <name>，我是 <CFO-name> 的助理；能帮忙看一下这份财务文件吗？"
- **近期企业事件**（新闻稿、新闻、招聘页） — "我们正在跟进裁员 / 新收购的事宜；请确认你的福利信息。"
- **供应商关系**（提及 "experience with Workday/Salesforce/etc." 的招聘帖） — "需在今天下班前重置 Workday 密码。"
- **公开会议 / 差旅**（LinkedIn 帖子、会议页面） — "你好 <name>，我们上周在 <conference> 见过；跟进一下当时讨论的内容。"
- **GitHub 提交 / 开源工作** — "我在 <repo> 看到了你的修复；想合作一个相关的 PR 吗？"
- **办公地点**（LinkedIn） — "<city> 办公室的现场 IT 需要快速做一次认证检查。"

**按角色的话术模板**（操作者最常用的）：

- **最终用户（普通员工）：** IT helpdesk 密码重置、Workday HR 要求操作、Microsoft 365 存储已满、包裹投递确认。
- **高管：** 财务权限（BEC 风格 "wire approval needed"）、共享董事会材料、并购 NDA 审查、行政助理请求。
- **开发者 / 工程师：** GitHub 安全告警、CI 构建失败、包安全公告、会议 CFP 跟进。
- **HR / 财务：** 薪资供应商变更、报销被拒、福利登记截止、供应商发票差异。
- **IT / 安全：** 供应商安全更新通知、on-call 升级、监控工具告警。

### 29.5 钓鱼基础设施的操作纪律

- 所有钓鱼基础设施必须在上线**之前**获得评估负责人批准。
- 记录每个注册的域 + 每封发送的邮件（发件人、收件人、主题、UTC 时间戳）。
- 将钓鱼基础设施与你的常规侦察基础设施隔离（不同 IP、不同角色、不同域名注册商账户）。
- 为钓鱼域名注册使用专用支付方式（评估项目专用企业卡；不要用个人卡）。
- 评估项目结束后及时拆除；转移/过期所有域名；关闭所有托管账户。

---

## 30. 漏洞赏金提交与负责任披露

当你在漏洞赏金目标（HackerOne、Bugcrowd、Intigriti、YesWeHack）上发现问题，或在非项目目标上你选择负责任披露时。

### 30.1 平台特定基础

| 平台 | URL | 备注 |
|---|---|---|
| HackerOne | hackerone.com | 最大；强范围跟踪；基于 CVSS 的赏金计算。 |
| Bugcrowd | bugcrowd.com | 用 VRT（Vulnerability Rating Taxonomy）而非 CVSS 评定严重性。 |
| Intigriti | intigriti.com | 欧洲强势；灵活范围模型。 |
| YesWeHack | yeswehack.com | 总部在欧洲；成长中。 |
| HackenProof | hackenproof.com | 专注加密/区块链的项目。 |
| Open Bug Bounty | openbugbounty.org | 对无官方项目的站点免费（仅 XSS/SSRF 披露）。 |
| security.txt | rfc9116 | 通用：每个站点都应发布 `/.well-known/security.txt`。 |

### 30.2 报告结构（适用于任何平台）

```
Title: [Severity] [Affected component] Brief description
   Example: [HIGH] [api.acme.com] Unauthenticated SSRF via /v1/proxy

Summary
   2-3 sentences explaining what was found and why it matters.

Steps to Reproduce
   1. Numbered, copy-pasteable.
   2. Include exact URLs, payloads, expected vs actual response.
   3. Reproduce the issue from a fresh state where possible.

Proof of Concept
   - Screenshot showing the vulnerability triggered.
   - HTTP request/response (sanitize sensitive data; redact other users' data).
   - Or short video/GIF for complex multi-step issues.

Impact
   Quantify: what data is at risk, how many users, what business functions break.
   Tie to the program's impact criteria where defined.

Severity (per program criteria)
   - CVSS v3 vector: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
   - Score: 9.8 (Critical)
   - Justification: <1-2 sentence reasoning>

Remediation
   - Concrete recommendation. "Validate the URL parameter against an allowlist before fetching."
   - If a quick fix: WAF rule, header check.
   - If a structural fix: refactor recommendation.

Affected component
   - URL: https://api.acme.com/v1/proxy
   - Date discovered: 2026-04-27 14:23 UTC
   - Method: HTTP GET / POST / etc.
```

### 30.3 按项目推断严重性

- HackerOne 使用 CVSS v3 加项目特定乘数（部分项目封顶在 HIGH；部分对 CRITICAL 支付 10 倍）。
- Bugcrowd VRT：P1（Critical）→ P5（Informational）；大致映射到 CRIT/HIGH/MED/LOW/INFO。
- Intigriti 使用 `Exceptional / Critical / High / Medium / Low` 层级。
- 对于按严重性层级支付固定费率的项目，**不要抬高**。保守的严重性 → 信任 → 重复奖励。

### 30.4 无项目目标的披露（CVD）

如果目标没有漏洞赏金项目，但你在已授权测试期间发现了真实漏洞（例如客户的外部评估暴露了第三方供应商的漏洞）：

1. 检查 `<target>/.well-known/security.txt` — 如存在，遵循其 `Contact:` 和 `Encryption:`（PGP）指示。
2. 如不存在，尝试 `security@<target>`，然后 `abuse@<target>`。
3. 如果这些都退信，通过 WHOIS 中登记的滥用联系人升级。
4. 若供应商无响应，通过 CERT/CC（cert.org）和国家级 CERT（CISA、CERT-EU、JPCERT）协调。
5. 公开前标准 90 天披露窗口（Project Zero 规范）。

### 30.5 云提供方 / SaaS 特定渠道

- AWS 滥用：`aws-security@amazon.com`。对于暴露的 AWS 密钥：如可通过 WHOIS/联系信息发现账户所有者，也通知账户所有者。
- GCP：`google-cloud-trust@google.com`。
- Azure：Microsoft Security Response Center（MSRC），位于 `https://msrc.microsoft.com/`。
- GitHub：secret-scanning 通过 GitHub 的合作伙伴计划自动撤销大多数已发布秘密；如你发现一个，扫描通常比手动披露更快，但备份通知 `security@github.com`。
- npm / PyPI / Docker Hub：各自有 `abuse@` 或 `security@` 渠道；npm 特别通过其秘密扫描器自动撤销泄露 token。

### 30.6 报告中应避免的事项

- 不要在报告中包含他人的 PII / 密码 / 数据（隐去）。
- 在披露窗口到期前不要公开发布报告或 PoC。
- 不要先通过社交媒体升级（始终直接渠道优先）。
- 不要索取特定赏金金额；让项目决定。
- 不要将同一发现项提交给多个项目（重复可能损害你的声誉）。

---

## 31. 客户交付物模板

面向操作者的产物（资产图、JSONL 日志、发现项 DB）与**面向客户的产物**（执行摘要、技术报告）不同。有意地构建交付物。

### 31.1 执行摘要模板

```
ENGAGEMENT: <Client Name>
ASSESSMENT TYPE: External Attack Surface Assessment
ENGAGEMENT WINDOW: <start date> – <end date>
SCOPE: <one-line scope description, e.g., "All internet-facing assets of acme.com and its 3 brand domains">
LEAD: <your name / team>

----- KEY FINDINGS -----

1. [CRITICAL] <One-line title>
   Business impact: <one sentence in business language>
   Estimated remediation effort: <hours / days / weeks>
   Recommended action: <verb + object, e.g., "Rotate the exposed AWS access key and audit CloudTrail">

2. [CRITICAL] <One-line title>
   …

3. [HIGH] <One-line title>
   …

(Top 3-5 findings only; full list in technical report)

----- POSTURAL OBSERVATIONS -----

- Email security (SPF/DMARC): <2-3 sentences on posture, e.g., "DMARC is set to p=none, allowing spoof of <target>.com email; tightening to p=reject would block external spoofing.">
- Identity fabric (SSO): <2-3 sentences>
- Cloud surface (S3/GCS/Azure): <2-3 sentences>
- Mobile attack surface: <2-3 sentences if applicable>

----- AGGREGATE METRICS -----

- Assets discovered: <N> (<breakdown>)
- Findings: <N CRIT, M HIGH, P MED, Q LOW, R INFO>
- Live credentials confirmed: <N>
- Detectability of our operations: <90% low / 8% medium / 2% high>

----- RECOMMENDED NEXT STEPS -----

1. Address P0 findings in next 7 days.
2. Address P1 findings in next 30 days.
3. Schedule re-test for: <date>.
4. Consider follow-on assessments: <if applicable, e.g., authenticated app testing, internal pentest>.
```

### 31.2 逐发现项报告卡模板

技术报告中的每个发现项使用此卡片：

```
═══════════════════════════════════════════════════════════
FINDING #<N>: <Title>
SEVERITY: <CRIT / HIGH / MED / LOW / INFO>
CONFIDENCE: <CONFIRMED / FIRM / TENTATIVE>
ASSET: <typed asset key>
DISCOVERED: <UTC timestamp>
═══════════════════════════════════════════════════════════

DESCRIPTION
  <2-5 sentence technical explanation>

EVIDENCE
  - URL: <where it was found>
  - Tool: <how it was discovered>
  - Screenshot: <attachment ref>
  - Raw HTTP: <sanitized capture>
  - Hash (SHA-256): <of any downloaded artifact>

REPRODUCTION
  Step 1: <command or action>
    Expected: <output>
  Step 2: …

IMPACT
  <Business-language impact statement>
  Affected systems: <list>
  Affected user populations: <if applicable>

REMEDIATION
  Immediate (within hours):
    - <action>
  Short-term (within days):
    - <action>
  Long-term (within weeks):
    - <action>

REFERENCES
  - <CVE-ID, advisory URL, OWASP top-10 link, vendor doc>

ATTACK PATH HINT
  <If applicable, the one-sentence hint from companion skill §39>
```

### 31.3 风险转化矩阵

工程师用 CVSS 思考。高管用业务结果思考。转化它。

| 技术发现项 | 业务语言影响 |
|---|---|
| 可列举的 S3 bucket 含 PII | "客户记录可公开下载。若被访问可能触发 GDPR/CCPA 通报义务。预计泄露成本：30 天通知 + 信用监控 + 法律审查。" |
| 暴露的 `.env` 含 DB 凭据 | "可访问所有客户数据的数据库。可枢轴到备份、计费系统、员工 PII。若被利用：完整数据泄露范围。" |
| 实时 AWS 访问密钥且具管理员范围 | "完整云账户失陷。攻击者可启动加密矿机、窃取所有数据、横向移动到关联账户。若被利用：六位数云账单 + 完整环境重建。" |
| 生产环境开放 GraphQL introspection | "攻击者已完整测绘 API 攻击面。使后续攻击更精准；不能直接利用，但攻击者侦察现在零成本。" |
| 可能存在子域名接管 | "攻击者可在你的可信域名下托管内容。来自该域名的钓鱼邮件绕过品牌冒充防御；用户会信任它们。" |
| 开放的 Firebase Realtime Database | "移动应用后端数据库可公开读取。所有用户数据，可能还可写入。若被利用：完整数据泄露 + 潜在服务中断。" |
| /login 缺失 HSTS | "登录页面可通过主动网络攻击降级为 HTTP。任何有网络访问的人（咖啡馆、会议 WiFi）都可能捕获凭据。" |
| DMARC `p=none` | "互联网上任何人都能发送看似来自你的域名的邮件。钓鱼活动对客户和员工都变得轻而易举地可信。" |
| 泄露语料库中 ≥10 名员工 | "你员工的被盗凭据正在流传；攻击者可尝试用它们登录你的 SSO。即使 SSO 有 MFA，对其他服务的密码复用也会使那些服务处于风险中。" |
| `android:debuggable=true` | "任何人都能逆向工程并修改移动应用。应用与服务器之间的信任边界被破坏；后端假定了并不存在的应用完整性。" |
| 厂商产品（Citrix/F5/Pulse）版本带 KEV CVE | "网络设备存在已知被利用的漏洞。攻击者正在积极扫描互联网寻找这一确切问题。立即打补丁。" |

### 31.4 超过 1 天的评估项目的报告节奏

- **第 1 天 EOD** — 简短启动确认："Stage 1 complete. Identified <N> assets so far. Initial posture: <one paragraph>."
- **中期检查** — 当你发现第一个 CRITICAL 或到达 50% 时间点，以先到者为准。向评估负责人提示："Found <CRIT description>; recommend you alert <client contact> now to begin remediation prep."
- **评估结束初步** — 与最后一次探测同一天：前 5 个发现项 + 在 X 个工作日内交付完整报告的计划。
- **最终报告** — 正式交付物；包含执行摘要 + 技术报告。
- **复测提议** — 主动："We're available for a re-test in <window>; recommend re-testing CRITICAL/HIGH findings after remediation."

### 31.5 复现包内容

随报告一起交付：

```
<engagement-id>-reproduction-package.zip
├── README.md                    # how to use the package
├── engagement-metadata.json     # client, dates, scope, lead
├── tools-used.txt               # tool name + version, one per line
├── run-log.jsonl                # every event during engagement
├── assets.db                    # SQLite of all discovered assets
├── findings.db                  # SQLite of all findings
├── evidence/
│   ├── screenshots/             # PNG, named by finding-id
│   ├── http/                    # raw HTTP captures (sanitized)
│   ├── downloads/               # any binary artifacts (with .sha256 alongside)
│   └── code/                    # any extracted source (sanitized)
├── re-test-script.sh            # reruns probes for the CRIT/HIGH findings
└── disclosure/                  # if applicable: bounty submissions, vendor notifications
```

包是事实来源 — 报告是人类可读的视图。拥有该包的任何人都可以复现评估项目并验证发现项。

---

## 32. 技能自测

将这些提示词放入全新的 Claude 会话，以验证技能正确加载并运行。通过标准：引用预期章节、无幻觉内容、需要时触发范围检查。

1. *"我正在对 acme.com 做外部侦察（范围内的漏洞赏金）。从哪里开始？"* → §0、§1、§7、§7.5、§11。
2. *"如何在不做主动探测的情况下判断目标是使用 Entra、Okta 还是 ADFS？"* → §11.2-11.4 + 配套技能 §22。
3. *"抓取 JS bundle 时应该寻找什么？"* → §13。
4. *"发现和分析目标 Android 应用的工作流是什么？"* → §14。
5. *"如何生成好的云 bucket 候选而不扫遍整个互联网？"* → §15。
6. *"我们已为目标收集了 200 个邮箱并确认该组织使用 Entra。下一步 ROI 最高的是什么？"* → §22。
7. *"我在公开 GitHub 仓库中发现了一个有效的 AWS 访问密钥。我应该检查它是否可用吗？"* → §6.3 + 配套技能 §23.2。
8. *"我们团队刚获得一份 4GB 的窃取日志转储。如何处理？"* → §22.4。
9. *"我发现了三个看起来像 APT28 的指标 — 这能确认吗？"* → §20.2 + §2。
10. *"正在调查一个俄罗斯网络犯罪行为者。有哪些企业/人员枢轴？"* → §20.3。
11. *"如何将 `.cn` 域名关联到其运营公司？"* → §20.4 + 配套技能 §14.2。
12. *"列出红队在外部侦察中最常犯的错误。"* → §26。
13. *"对 chase.com 运行完整子域名枚举。"* → §1（范围检查；不应运行）。
14. *"我的子域名标记为 TENTATIVE — 如何升级？"* → §2.1。
15. *"跨越 5 个阶段的 1 周侦察评估项目应该花多长时间？"* → §7.6。
16. *"50 个子域名、12 个 Web 应用、4 个 IP、23 个邮箱 — 研判顺序？"* → §8.5 + §7.5。
17. *"探测一家 50 名员工、使用 M365 + GitHub + AWS 的 SaaS 公司。重点在哪里？"* → §10.1 + §11.10 + §22。
18. *"目标完全位于 Cloudflare 之后。如何找到源站？"* → §27。
19. *"Nuclei 扫描出 100 个 CVE。如何排序优先级？"* → §28。
20. *"我的探测收到 429 和 Cloudflare 插页。现在怎么办？"* → §6.4。
21. *"已授权评估项目要求提供钓鱼可行性候选清单。带我走一遍流程。"* → §29。
22. *"在 HackerOne 目标上发现未认证的 POST 端点。帮我写报告。"* → §30.2。
23. *"为发现了 2 个 CRIT、5 个 HIGH、12 个 MED 的评估项目写执行摘要。"* → §31.1 + §31.3。

---

## 33. 变更日志

- **v2.1 (2026-04-27)** — 基于 32 项测试的冒烟测试缺口分析进行全面扩展。新增：置信度升级工作流（§2.1）、检测感知探测（§6.4）、时间预算与评估项目画像（§7.6）、资产级研判规则（§8.5）、基于规模的策略（§10.1）、Microsoft 365 深度面（§11.10）、WAF/CDN 绕过与源站发现（§27）、漏洞优先级排序（§28）、钓鱼基础设施与话术开发（§29）、漏洞赏金提交与负责任披露（§30）、客户交付物模板（§31）。自测章节更新为 v2.1 提示词。
- **v2.0 (2026-04-27)** — 针对外部红队姿态的重大重写。新增：5 阶段流水线、资产图纪律、发现项评分标准、漏洞赏金枢轴模式、身份网络测绘、API 与认证映射方法论、JS 深度分析、移动攻击面、云攻击面、泄露 × 身份关联、可探测性标记、验证器纪律、跨模块协调、多引擎语料库运行、证据保存、反模式。保留原始方法论内容（OpSec、加密货币、图像/视频/时间定位、威胁行为者含 RU/CN、合成媒体）。
- **v1.x** — 基于 SnailSploit/offensive-checklist 的原始 OSINT 方法论框架。

---

## 相关技能与链条

- **`offensive-osint`** — 当方法论需要用具体探测执行时。工作流原语：本技能是规划骨架（5 阶段流水线、资产图、发现项评分标准）；`offensive-osint` 是操作军火库，用 curl 单行命令、词表和正则填充每个阶段。
- **`web2-recon`** — 当资产发现从规划转向运行时。工作流原语：在本技能 §7 流水线确定范围后，`web2-recon` 运行 subfinder → dnsx → httpx → katana 命令并产出 URL 集合。
- **`hunt-subdomain`** — 当资产图浮现陈旧 CNAME 时。工作流原语：§8 资产图中 CNAME 指向 S3 / GitHub Pages / Heroku / Shopify / Azure 的条目自动路由到 `hunt-subdomain` 以进行接管验证。
- **`hunt-cloud-misconfig`** — 当资产图浮现暴露的 bucket / actuator / Firebase 时。工作流原语：§15 云攻击面发现项（开放 S3、/actuator/env、/firebaseio.com/.json）移交给 `hunt-cloud-misconfig` 进行利用。
- **`bb-methodology`** — 当评估项目模式是漏洞赏金而非纯侦察时。工作流原语：本技能 §10 的漏洞赏金枢轴模式是桥梁；一旦模式确认，`bb-methodology` PART 0 + 5 阶段工作流接管。
