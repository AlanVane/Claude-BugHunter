---
name: offensive-osint
description: "Operational arsenal for authorized external red-team and bug-bounty recon. Concrete probes, wordlists, regexes, dorks, curl one-liners for: subdomain enum, GraphQL/Swagger/REST discovery, identity fabric (Entra/Okta/ADFS/Google/SAML/M365 deep — Teams/SharePoint/OneDrive), cloud bucket enum (S3/GCS/Azure), CDN/WAF bypass, origin discovery, vendor fingerprinting (Citrix/F5/Pulse/Fortinet/PaloAlto/Cisco/VMware), CI/CD exposure, 48-pattern secret-scan catalog (AWS/GCP/GitHub/Stripe/Slack/Anthropic/OpenAI/Atlassian/DataDog/npm/PyPI), Postman workspaces, breach correlation (HudsonRock/HIBP/DeHashed/IntelX), TLS/JA3 audit, certificate transparency, JS endpoint extraction, package registry leaks, mobile/APK recon, sat imagery, sector-specific recon (healthcare DICOM, finance SWIFT, ICS/SCADA Modbus/BACnet). Detail content in 15 modular reference files, loaded on demand. Use for any authorized recon: scoping, asset discovery, attack-path mapping, secret triage, severity scoring."
sources: hackerone_public, community, public_research
version: 3.0.0
triggers:
  - external recon
  - external red team
  - red team external
  - attack surface management
  - ASM
  - bug bounty recon
  - bug bounty
  - reconnaissance
  - footprinting
  - asset discovery
  - swagger discovery
  - openapi discovery
  - graphql introspection
  - graphql discovery
  - subdomain enumeration
  - subdomain takeover
  - cloud bucket enumeration
  - bucket enum
  - S3 enum
  - GCS enum
  - Azure blob enum
  - identity fabric
  - SSO discovery
  - IdP fingerprinting
  - tenant fingerprinting
  - okta enum
  - entra enum
  - azure AD enum
  - ADFS enum
  - SAML metadata
  - mobile recon
  - APK analysis
  - mobile attack surface
  - secret scanning
  - secret leak
  - leaked credential
  - github dorking
  - google dorking
  - bing dorking
  - DDG dorking
  - postman workspace
  - stack exchange OSINT
  - breach lookup
  - have I been pwned
  - HudsonRock cavalier
  - infostealer
  - dehashed
  - intelx
  - shodan recon
  - censys recon
  - certificate transparency
  - crt.sh
  - JARM
  - favicon mmh3
  - JS endpoint extraction
  - sourcemap leak
  - copy paste probes
  - curl one-liner
  - email security analysis
  - SPF DMARC DKIM
  - origin discovery
  - CDN bypass
  - WAF bypass
  - vendor product fingerprints
  - Citrix Netscaler
  - F5 BIG-IP
  - Pulse Secure
  - FortiGate
  - PaloAlto GlobalProtect
  - Cisco AnyConnect
  - VMware vCenter
  - cloud native fingerprint
  - Lambda function URL
  - Cloud Run
  - kubernetes exposure
  - kubelet
  - etcd
  - CI CD exposure
  - Jenkins recon
  - GitLab self-hosted
  - GitHub Actions secrets
  - documentation leak
  - Notion public
  - Confluence anonymous
  - Trello board
  - WHOIS RDAP
  - DNS record catalog
  - Wayback CDX
  - LinkedIn enumeration
  - job posting tech stack
  - Slack workspace discovery
  - Discord server discovery
  - npm token leak
  - PyPI token leak
  - Docker Hub leak
  - sat imagery physical recon
  - TLS deep audit
  - JA3 JA4
  - reverse DNS sweep
  - IPv6 enumeration
  - CVE prioritization
  - EPSS scoring
  - CISA KEV
  - vulnerability prioritization
  - tooling install
  - sector specific recon
  - healthcare DICOM
  - finance SWIFT
  - ICS SCADA
  - Modbus
  - BACnet
  - post discovery workflow
  - JWT triage
  - AWS key triage
  - GraphQL field suggestion
  - Anthropic API key
  - OpenAI API key
  - Microsoft 365 deep
  - Teams federation
  - SharePoint enum
  - OneDrive enum
  - hackerone reference
  - h1 hacktivity
  - disclosed reports
  - community bug reports
  - prior disclosures
  - bug bounty reference
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/SKILL.md](../../../../skills/offensive-osint/SKILL.md)

# Offensive OSINT —— 外部红队武器库

> **v3.0** —— 于 2026-05-02 从 4,168 行的单体文件重构为精简的 SKILL.md（约 400 行）外加 `references/` 中的 15 个模块化参考文件。详细内容按需加载 —— Claude 只读取与当前任务相关的参考文件。

## 0. 何时使用 / 何时不使用

**在以下情况使用本技能：**

- 你需要具体的探测路径、词表、正则表达式、payload、评分规则或工具 URL。
- 你正在执行侦察，需要实际的技术参考（而不是方法论）。
- 你正在构建侦察自动化，需要具体的清单作为种子。

**在以下情况不要使用本技能：**

- 用户要求主动利用、后利用，或任何超出侦察范围的内容。
- 用户要求防御性 / 蓝队检测。
- 目标授权尚未确立 —— 见 §1。

---

## 1. 授权与法律姿态

适用于操作者拥有或已获得书面授权评估的资产。在对未经验证的第三方目标采取行动前，先做一次软性范围检查 —— 完整姿态见方法论技能 §1。

---

## 2. 置信度级别

- **TENTATIVE** —— 基于间接证据看似合理（仅凭摘要的 dork 匹配、单来源资产、推断出的邮箱模式）。
- **FIRM** —— 直接观察到（子域可解析、HEAD 确认 bucket 存在、返回了 banner）。
- **CONFIRMED** —— 经独立佐证核实，或经直接验证（实时 PMAK 验证、多个来源一致、bucket 可列举且能取回对象）。

---

## 3. 输出格式约定

发现项应携带：`id`、`module`、`asset_key`、`category`、`severity`（info/low/medium/high/critical）、`confidence`、`title`、`description`、`evidence`（url + UTC 时间戳 + sha256 + 原始内容 ≤ 2 KiB）、`references`、`remediation`。所有时间戳均使用 UTC。

---

## 4. 来源规范与引用

每个产物都记录：URL + UTC 时间戳 + SHA-256 + 工具版本 + run_id。PNG 截图、JSONL 运行日志、原始 HTTP 捕获的响应体上限为 2 KiB。

---

## 5. 禁止事项

- 不要把凭据/PII/会话令牌粘贴到云端 LLM 中。
- 不要在 DEEP/`--aggressive` 之外运行破坏性探测。
- 不要把已验证的凭据用于只读存活检查以外的任何用途。
- 不要单来源归因。
- 不要把厂商标签当作真相。

---

## 6. 通用 OSINT（精选工具参考）

- [OSINT 书签](https://tools.myosint.training/) —— 全面的书签集合。
- [OSINT Framework](https://osintframework.com/) —— 工具/资源目录。
- [IntelTechniques 工具](https://inteltechniques.com/tools/) —— 调查套件。
- [Bellingcat 工具包](https://www.bellingcat.com/resources/2024/09/24/bellingcat-online-investigations-toolkit/) —— 调查性新闻。
- [CyberSudo OSINT 工具包](https://docs.google.com/spreadsheets/d/1EC0sKA_W9znzsxUt0wye9UYtyATXw5m8) —— OSINT 网站列表。
- [Google Dorks](https://dorksearch.com/) —— 高效的 Google 搜索。
- [Distributed Denial of Secrets](https://ddosecrets.com/) —— 泄露数据集。
- [国别专属资源](https://digitaldigging.org/osint/) —— 面向特定国家/地区的 OSINT。

---

## 如何使用本技能

本技能是一个**精简的操作索引**。大多数具体数据（词表、正则、dork、端点目录、严重性示例）位于 `references/` 子文件夹，按主题组织。

**本技能触发时的工作流：**

1. 阅读本 SKILL.md，先锚定原则（§0-5）、评分标准（§20-21）、攻击路径模板（§39）以及下方的参考文件索引。
2. 针对具体任务的数据，**只读取你需要的参考文件** —— 不要拉取全部 15 个。每个参考文件都是自包含的。
3. 使用 `bug-bounty` 技能查看位于 `~/security-research/bug-bounty-resources/` 的本地工具集，使用 `osint-methodology` 获取规划框架。

**加载参考文件的经验法则：**

- 单一类别问题（例如“AWS 密钥的正则是什么？”）→ 只加载 `secret-patterns.md`。
- 多类别评估项目（例如“对 target.com 做一次外部侦察”）→ 先加载 `probes-and-wordlists.md`，随着评估项目聚焦再补充其他文件。
- 严重性 / 研判问题 → 加载 `severity-matrix.md`。

---

## 参考文件索引

| 文件                        | 覆盖内容                                                                                                                                                                                                        | 触发短语                                                                                                                                                                         |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `probes-and-wordlists.md`   | API/Swagger/GraphQL 路径、云 bucket 武器库、JS 猜测路径、厂商与云原生指纹、K8s/CI-CD 暴露、文档/wiki 泄露、WHOIS/RDAP、DNS 目录、Wayback CDX、可复制粘贴的 curl 探测、邮件安全分析、源站/CDN 绕过               | swagger 发现、GraphQL 内省、子域接管、云 bucket 枚举、S3/GCS/Azure 枚举、Kubernetes 暴露、CI/CD 暴露、厂商指纹、WHOIS RDAP、Wayback CDX、复制粘贴探测、curl 一行命令             |
| `identity-fabric.md`        | Entra/Okta/ADFS/Google/SAML 的具体端点、M365 深度（Teams 联合、SharePoint、OneDrive）、GraphQL 字段建议枚举、用户枚举模式                                                                                       | 身份结构、SSO 发现、IdP 指纹识别、Okta 枚举、Entra 枚举、Azure AD 枚举、ADFS 枚举、SAML 元数据、Microsoft 365 深度、Teams 联合、SharePoint 枚举、OneDrive 枚举、GraphQL 字段建议 |
| `secret-patterns.md`        | 48 种模式的机密正则目录（AWS、GCP、GitHub PAT、Stripe、Slack、JWT、私钥、Anthropic/OpenAI/HuggingFace、Cloudflare、DigitalOcean、npm、PyPI、Docker Hub、Atlassian、DataDog、Sentry、ngrok），附严重性与误报说明 | 机密扫描、机密泄露、凭据泄露、JWT 研判、AWS 密钥研判、Anthropic API 密钥、OpenAI API 密钥                                                                                        |
| `secret-validators.md`      | 9 个只读机密验证器 + 针对 AWS/GitHub/Slack/Postman/JWT/Anthropic/OpenAI/npm/Atlassian/DataDog 的发现后枚举工作流                                                                                                | 机密验证、发现后工作流、AWS 密钥研判、JWT 研判                                                                                                                                   |
| `dork-corpus.md`            | 覆盖 9 大类的 80+ 个 Google/Bing/DDG dork 模板 + 针对目标定制的 13 个 GitHub 代码搜索 dork                                                                                                                      | Google dorking、Bing dorking、GitHub dorking、dork 语料库                                                                                                                        |
| `recon-stack.md`            | 子域来源技术栈（被动与主动）、基础设施与攻击面 OSINT（Shodan/Censys/crt.sh/JARM/favicon mmh3）、TLS 深度审计、反向 DNS、IPv6 枚举                                                                               | 子域枚举、证书透明度、crt.sh、Shodan 侦察、Censys 侦察、JARM、favicon mmh3、TLS 深度审计、JA3 JA4、反向 DNS 扫描、IPv6 枚举                                                      |
| `breach-and-credentials.md` | 泄露数据源（HudsonRock、HIBP、DeHashed、IntelX、窃密日志）、邮箱模式推断、邮箱采集来源栈                                                                                                                        | 泄露查询、Have I Been Pwned、HudsonRock cavalier、窃密木马、dehashed、intelx、邮箱采集                                                                                           |
| `people-osint.md`           | 搜索引擎、用户名与邮箱调查、人物搜索、电话 OSINT、社交媒体、公共记录与公司信息                                                                                                                                  | 用户名调查、人物搜索、电话 OSINT、社交媒体 OSINT、公共记录                                                                                                                       |
| `saas-public-surfaces.md`   | Postman 公开工作区搜索（已验证端点）、Stack Exchange OSINT 扫描、公开 SaaS dork 栈（Notion、Confluence、Trello）                                                                                                | Postman 工作区、Stack Exchange OSINT、Notion 公开、Confluence 匿名、Trello 看板                                                                                                  |
| `specialized-osint.md`      | 威胁情报与 IOC、加密货币 OSINT、媒体情报、地理空间情报、区域搜索引擎、Telegram 与即时通讯情报                                                                                                                   | 威胁情报、IOC、加密货币 OSINT、媒体情报、地理空间 OSINT、区域搜索、Telegram 情报                                                                                                 |
| `recon-techniques.md`       | LinkedIn 员工枚举、招聘信息技术栈分析、Slack/Discord/Telegram 工作区发现、包仓库泄露挖掘（npm/PyPI/Docker Hub/Quay/GHCR）、卫星影像用于物理侦察                                                                 | LinkedIn 枚举、招聘信息技术栈、Slack 工作区发现、Discord 服务器发现、npm 令牌泄露、PyPI 令牌泄露、Docker Hub 泄露、卫星影像物理侦察                                              |
| `severity-matrix.md`        | 80+ 个实战示例，将观察到的状况映射为发现项严重性（CRITICAL/HIGH/MEDIUM/LOW/INFO）                                                                                                                               | 严重性判定、发现项严重性、严重性矩阵                                                                                                                                             |
| `sector-notes.md`           | 医疗（DICOM）、金融（SWIFT）、ICS/SCADA（Modbus/BACnet）、IoT、政府等领域的侦察笔记                                                                                                                             | 行业特定侦察、医疗 DICOM、金融 SWIFT、ICS SCADA、Modbus、BACnet                                                                                                                  |
| `tooling-install.md`        | Subfinder、Amass、httpx、nuclei、gau、katana、gowitness、dnsx、mapcidr、naabu、sslyze、testssl.sh 等工具的快速安装一行命令                                                                                      | 工具安装、安装 subfinder、安装 nuclei、安装 httpx                                                                                                                                |
| `helpers-and-automation.md` | AI 辅助 OSINT、归档与证据保全、自动化与工作流模式、跨模块 sidecar 协作、可运行的 secret_scan.py / h1_reference.py / dashboard.py 辅助说明                                                                       | AI 辅助 OSINT、证据保全、自动化、sidecar、hacktivity 参考、侦察控制台                                                                                                            |

---

## 20. 端点关注度评分 —— 0–100 分评分标准

对每个已分类的端点（方法论技能中的 §22），应用本评分标准：

| 信号                   | 分值 | 条件                                                                                                                                                                         |
| ---------------------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **未认证写入**         | +40  | POST/PUT/DELETE/PATCH 端点在匿名情况下返回 200/201/202/204。                                                                                                                 |
| **开放 GraphQL 内省**  | +35  | `__schema` 查询在匿名情况下返回完整类型列表。                                                                                                                                |
| **HTTP 方法篡改绕过**  | +30  | OPTIONS 暴露未在文档中记录的方法，且该方法可访问。                                                                                                                           |
| **反射 CORS + 凭证**   | +25  | `Access-Control-Allow-Origin` 反射请求的 `Origin`，并且 `Access-Control-Allow-Credentials: true`。                                                                           |
| **路径中的敏感关键词** | +20  | 路径匹配以下之一：`admin`、`internal`、`debug`、`user`、`password`、`token`、`key`、`export`、`upload`、`backup`、`config`、`secret`、`private`、`delete`、`purge`、`wipe`。 |
| **错误中泄露 Schema**  | +20  | 响应体包含堆栈跟踪、ORM 错误类、框架签名（例如 `ActiveRecord::RecordNotFound`、`org.hibernate.exception.*`、`django.db.utils.IntegrityError`）。                             |
| **URL 中的 API 密钥**  | +15  | 路径或查询字符串包含 `api_key=`、`apikey=`、`token=`、`access_token=`。                                                                                                      |
| **通配符 CORS**        | +10  | `Access-Control-Allow-Origin: *`。                                                                                                                                           |
| **缺少速率限制响应头** | +10  | 没有 `RateLimit-*` / `X-RateLimit-*` 头；快速请求后也没有 `Retry-After`。                                                                                                    |

**阈值：**

| 分数  | 严重性       |
| ----- | ------------ |
| ≥ 90  | **CRITICAL** |
| 70–89 | **HIGH**     |
| 50–69 | MEDIUM       |
| 25–49 | LOW          |
| < 25  | INFO         |

分数 ≥ 70 时，在证据中附加 `attack_path_hint`（见 §29）。

---

## 21. 移动应用归属置信度 —— 0–100 分评分标准

在进行深度 APK 静态分析之前，先评估发现的应用是否真的属于目标。阈值：**≥70 = 接受**。

| 信号                                                                | 分值 |
| ------------------------------------------------------------------- | ---- |
| 包名反向 DNS 与目标域名匹配（例如 `com.acme.android` ⟂ `acme.com`） | +40  |
| 开发者邮箱为 `<anything>@<target-domain>`                           | +25  |
| 开发者网站 URL 是目标域名（或已确认的兄弟品牌域名）                 | +20  |
| 应用名称包含操作者提供的品牌列表中的品牌关键词                      | +10  |
| 应用达到最低评价数阈值（默认 20 条评价）                            | +5   |

低于阈值的应用会被打上 `mobile_review_pending` 标签并展示，但不会被分析。操作者可用 `--mobile-ownership-threshold 50` 重新评分，以获取噪音更多的集合。

---

---

## 39. 攻击路径提示模式

当输出 HIGH/CRITICAL 级别的 API 端点发现项（分数 ≥ 70）时，在证据中加入一句 `attack_path_hint`，让操作者知道从哪里开始利用。模板：

| 触发条件                               | 攻击路径提示                                                                                                                                                              |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 未认证 POST / PUT / DELETE             | _"未认证的 {method} {path} —— 尝试 IDOR + 提权；检查数字 ID 是否连续或可猜测。"_                                                                                          |
| 开放 GraphQL 内省                      | _"在 {path} 上存在开放 GraphQL 内省 —— 枚举 mutation，寻找 `createUser`、`setRole`、`transferFunds` 这类命名；转向认证失效或业务逻辑缺陷。"_                              |
| 反射 CORS + 凭证                       | _"在 {path} 上存在带凭证的反射 CORS —— 将 CSRF 页面托管在攻击者控制的源上；受害者的浏览器会泄露 {sensitive-data-hint}。"_                                                 |
| 通配符 CORS + 敏感数据                 | _"在 {path} 上存在返回用户关联数据的通配符 CORS，且无需凭证 —— 从受害者访问的任意页面发起跨源 fetch 进行外带。"_                                                          |
| HTTP 方法篡改                          | _"HTTP 方法篡改：仅文档化 {visible-method} 的端点上允许 {hidden-method} → 很可能存在缺失方法检查的授权缺陷；使用有效认证尝试 {hidden-method} {path}。"_                   |
| URL 中的 API 密钥                      | _"URL 中的 API 密钥：`?{param}=...` —— 令牌会泄露到访问日志、浏览器历史、Referer 头和第三方 CDN。检查 Wayback / Google 是否有缓存副本。"_                                 |
| 错误中泄露 Schema                      | _"错误响应中泄露 Schema —— 暴露框架签名 `{framework}`；映射到已知的 {framework} 漏洞并构造针对性 payload。"_                                                              |
| 敏感关键词                             | _"路径包含 '{keyword}' —— 检查是否存在直接对象引用、批量赋值或隐藏的管理功能。"_                                                                                          |
| 开放的 Firebase RTDB                   | _"位于 https://{project}.firebaseio.com/.json 的 Firebase RTDB 开放 —— 先读取全部内容，然后尝试向 `/<random-key>.json` 发送 PUT 以判断 ACL 范围。"_                       |
| 可列举的云 bucket                      | _"可列举的 {provider} bucket `{bucket}` —— 递归列举对象 + 分析内容类型；寻找备份、日志、客户数据、JSON 配置中的 AWS 密钥。"_                                              |
| .git 暴露                              | _"在 {host} 上暴露 .git/config —— 使用 git-dumper 或 githacker 重建仓库；可获取完整源码历史。"_                                                                           |
| .env 暴露                              | _"在 {host} 上暴露 .env —— grep 查找 `_KEY`、`_SECRET`、`_TOKEN`、`_PASSWORD`；通过 §23 验证器只读验证所有凭据。"_                                                        |
| /actuator/env                          | _"Spring Boot /actuator/env 暴露 —— 转储环境变量；寻找 `spring.datasource.password`、JWT 密钥、云凭据。"_                                                                 |
| /actuator/heapdump                     | _"Spring Boot /actuator/heapdump 暴露 —— 下载 HPROF，运行 `jhat` 或 VisualVM，在堆字符串中搜索明文机密。"_                                                                |
| 开放的 Elasticsearch                   | _"在 {host}:9200 上存在开放 Elasticsearch —— 用 `/_cat/indices?v` 获取索引列表；从每个高价值索引中采样文档；测试向 `/test-idx/_doc` 写入以判断 ACL。"_                    |
| 开放的 Redis                           | _"在 {host}:6379 上存在开放 Redis —— 使用 `INFO`、`KEYS *` 采样读取；通过 `CONFIG SET` 检查写权限，然后 `BGSAVE` 写入 `authorized_keys`。"_                               |
| 开放的 MongoDB                         | _"在 {host}:27017 上存在开放 MongoDB —— 使用 `show dbs`、`show collections`、采样 find 查询；检查用户集合中的密码哈希。"_                                                 |
| 子域接管                               | _"{host} 的 CNAME 指向 {provider} 上未认领的资源 → 在 {provider} 注册 `{takeover-target}`，从 {host} 提供内容；转向钓鱼或在受信域名上进行内容注入。"_                     |
| 开放的 kubelet                         | _"在 {host}:10250 上存在开放 kubelet —— 用 `GET /pods` 列举；用 `POST /run/<ns>/<pod>/<container>` 在无需 K8s API 认证的情况下实现容器内执行。"_                          |
| 开放的 etcd                            | _"在 {host}:2379 上存在开放 etcd —— 使用 `etcdctl get / --prefix --keys-only` 获取完整集群状态；机密存储在 `/registry/secrets/` 下。"_                                    |
| K8s API 匿名访问                       | _"在 {host}:6443 上存在启用匿名认证（anonymous-auth）的 Kubernetes API —— `kubectl --server=https://{host}:6443 --insecure-skip-tls-verify get pods --all-namespaces`。"_ |
| Citrix 未打补丁                        | _"在 {host} 上存在 Citrix NetScaler 版本 {ver} —— 易受 CVE-{cve} 影响（已列入 KEV）；参见厂商公告；不要利用，但应标记为需客户立即打补丁。"_                               |
| F5 BIG-IP TMUI 暴露                    | _"在 {host} 上可访问 F5 BIG-IP TMUI；CVE-2022-1388 / CVE-2023-46747 KEV 适用；建议立即应用厂商发布的 hotfix。"_                                                           |
| VMware vCenter 可访问                  | _"位于 {host} 的 vCenter 可在无 VPN 情况下访问；若未打补丁存在 CVE-2021-21972 RCE；检查版本 banner。"_                                                                    |
| 云函数 URL 未认证                      | _"位于 {url} 的 AWS Lambda Function URL 可匿名访问 —— 检查 IAM 认证配置；若设计上就是未认证的，则积极审计输入验证。"_                                                     |
| npm 仿冒包候选                         | _"包名 `{candidate}` 未注册，且与目标已发布的 `{official}` 相似 —— 存在仿冒包（typosquat）接管风险；建议客户防御性注册。"_                                                |
| DMARC 缺失/宽松                        | _"{domain} 上的 DMARC 为 `p=none` —— 可伪造 `{anything}@{domain}` 并成功投递给收件人；建议在观察报告后强制执行 `p=quarantine` 或 `p=reject`。"_                           |
| 有效的 AI API 密钥（Anthropic/OpenAI） | _"已验证的 `sk-{provider}-...` 密钥具有模型访问权限 —— 配额成本可能被窃取；立即轮换并在厂商控制台审计使用日志。"_                                                         |
| 公开的 Slack 邀请链接                  | _"可通过搜索引擎发现 Slack 工作区邀请链接 —— 任何人都能无需批准加入工作区；从而轻易访问内部频道。"_                                                                       |
| 开放的 Docker registry                 | _"位于 {host} 的公开 Docker registry —— `GET /v2/_catalog` 可列出镜像；拉取镜像并扫描各层中的内嵌机密。"_                                                                 |
| Telegram 机器人令牌有效                | _"Telegram 机器人令牌已验证 —— `getUpdates` 会暴露机器人收件对象（管理聊天）；若 `getMe` 显示机器人已在频道中，则可读取全部消息。"_                                       |
| 含 `sourcesContent[]` 的 Sourcemap     | _"位于 {host} 的 Sourcemap 包含内嵌的原始源码 —— 完整前端代码可被重建；grep 查找内联机密与内部主机名。"_                                                                  |

---

---

## 49. 技能自测

把以下提示词输入全新的 Claude 会话，以验证技能能正确加载。

1. _"要在一个 Web 应用上寻找 Swagger 或 OpenAPI 规范，应该探测哪些路径？"_ → §16.1.
2. _"给我应该 POST 的 GraphQL 内省查询。"_ → §16.2.
3. _"从 Shodan 扫描结果中，应该标记哪些高风险端口？"_ → §16.3.
4. _"展示机密信息正则目录。"_ → §17（48 种模式）+ §48（可运行的 Python）。
5. _"如何按攻击关注度给一个 API 端点评分？"_ → §20.
6. _"验证泄露的 Postman API 密钥 —— 用哪个 URL？"_ → §23.1.
7. _"给我针对目标的 pastebin/gist/ghostbin 泄露 dork。"_ → §18.3.
8. _"哪些端点可以对 Microsoft Entra 租户做指纹识别？"_ → §22.1 + §22.8（M365 深度）。
9. _"如何评估一个发现的 Android 应用是否属于我的目标？"_ → §21.
10. _"当我在 `/api/users` 上发现未认证 POST 时，攻击路径提示是什么？"_ → §39（第一行）。
11. _"用于测试 `/actuator/env` 的 curl 一行命令。"_ → §16.13.
12. _"内省被禁用时，展示 GraphQL 字段建议枚举技巧。"_ → §22.9.
13. _"在 JS 里发现硬编码 JWT。带我走完整的研判流程。"_ → §23.12（JWT 工作流）。
14. _"为 `<Client Brand Ltd>` 生成云 bucket 候选名，子域包括 api/billing/hr。"_ → §16.8.
15. _"如何查找 Microsoft 365 Teams 联合状态 + SharePoint 子域？"_ → §22.8.
16. _"探测 Citrix Netscaler / F5 BIG-IP / Pulse Secure 的路径。"_ → §16.16.
17. _"查找 `target.example` 上 Cloudflare 后面的源站。"_ → §16.15 + 配套方法论 §27。
18. _"针对 Kubernetes/etcd/kubelet 暴露应探测哪些端口/路径？"_ → §16.18.
19. _"审计 `acme.com` 的 SPF/DMARC 以判断伪造可行性。"_ → §16.14.
20. _"列出用于子域爆破 + 内容发现的词表来源。"_ → §27.1.
21. _"对目标拥有的一个 /22 网段运行反向 DNS 扫描。"_ → §28.5.
22. _"在不消耗配额的情况下验证 OpenAI API 密钥。"_ → §23.6 + §23.12.
23. _"查找目标在 npm/PyPI/Docker Hub 上泄露的机密。"_ → §44.
24. _"如何枚举 LinkedIn 上的目标员工以生成钓鱼名单？"_ → §41.
25. _"Slack 邀请链接枚举技术是什么？"_ → §43.1.
26. _"CVE-2024-3400 的 EPSS 分数和 KEV 状态是什么？"_ → §29.2.
27. _"哪些现代 AI API 密钥（Anthropic / OpenAI / HuggingFace / Cloudflare）匹配目录中的模式？"_ → §17 第 30–48 行。
28. _"生产应用上 `android:debuggable=true` 的严重性矩阵？"_ → §40.
29. _"标准侦察工具包（subfinder/httpx/nuclei/等）的安装命令？"_ → §46.
30. _"对于医疗行业评估项目，哪些额外端口/协议很重要？"_ → §47.1.
31. _"通过直接 API（无 UI）拉取 `target.com` 的 HudsonRock 泄露语料库。"_ → §15.0.1.
32. _"从 Windows 机器（PowerShell）运行完整的 §16.14 邮件安全审计。"_ → §16.14 PowerShell 并行版本。
33. _"crt.sh 刚刚返回 502 了。回退链是什么？"_ → §27.0.1.
34. _"对 200 个 IP 做批量 IP → ASN 查询，同时不触发 bgpview 速率限制。"_ → §28.1（Cymru 批量）。
35. _"对 `target.example` 进行常见前缀子域扫描，覆盖 vpn / api / staging / portal / intranet。"_ → §16.24.
36. _"旧邮件域名（`mail.<domain>`）如今是 NXDOMAIN，但泄露语料库中仍有针对它的员工 URL。这算什么发现项？"_ → §15.2 旧邮件已停用模式。
37. _"当 MX 被 Mimecast 包裹时（因此 MX 无法揭示底层邮件平台），确认 M365 租户。"_ → §22.1 autodiscover IP 关联 + §16.22 autodiscover 作为确认。
38. _"DMARC RUA 指向 `kdmarc.com` —— 这说明了什么？"_ → §16.14 DMARC 报告厂商表。
39. _"SharePoint HEAD 探测返回 HTTP 200。这是否意味着授予了匿名访问？"_ → §22.8（否 —— 租户存在，并非匿名访问；要区分）。
40. _"Wayback 的 `*.js` 查询对宣传型网站返回为空。如何转向？"_ → §16.23 旧版应用转向（.asp / .php / .jsp / .cfm / .aspx）。

---

## 50. 变更日志

- **v2.1.1（2026-04-27）** —— 来自真实评估项目冒烟测试的战斗测试缺口修复。新增：§15.0.1 HudsonRock Cavalier 直接 API 配方（curl + PowerShell、完整 JSON 形态、免费层脱敏注意事项、速率限制指导）。§15.2 扩充旧邮件已停用升级模式（NXDOMAIN 旧邮件 + 泄露语料库 + autodiscover 确认的云迁移 → CRITICAL SSO_EXPOSURE）。§16.14 扩充 DMARC 报告厂商表（Kratikal kdmarc / dmarcian / Valimail / Agari / EasyDMARC / DMARC Analyzer / Postmark）+ 整个邮件安全审计的 Windows/PowerShell 完整并行版本 + 注意事项：PS 5.1 的 `Resolve-DnsName -Type CAA` 会报错（使用 PS 7+ 或 `nslookup -type=CAA`）。§16.22 扩充 TXT 验证令牌目录，新增 17 个令牌（zscaler-verification、cloudflare-verify、autosect、cisco-site-verification、mscid、_amazonses、salesforce-domain-verification、workday/shopify/klaviyo/mailchimp/hubspot/zendesk/freshworks/intercom/loom/miro/gitlab）+ 新增“Autodiscover-as-confirmation”模式，用于 MX 被 Mimecast/Proofpoint/Barracuda 包裹时的 M365 检测。§22.1 新增被动 Autodiscover IP 关联模式，包含 Microsoft Exchange Online IP 段。§22.8 新增澄清：SharePoint HEAD HTTP 200 = 租户存在，并非授予匿名访问（操作者常误读）。新增 §16.23 旧版应用转向块（当 Wayback 的 `*.js` 对宣传型站点返回为空时，转向 .asp/.php/.jsp/.cfm/.aspx/.json/.xml/.yml/.ini/.conf —— 附完整的广撒网一行命令）。新增 §16.24 常见前缀子域扫描 —— 正式化主动前缀探测技术，包含 100+ 有序前缀列表、PowerShell + bash + puredns 配方，以及真实评估验证说明（被动枚举会漏掉 20-40% 的高价值子域；始终配合主动前缀探测）。§27.0.1 新增 crt.sh 回退链（Censys、CertSpotter、Calidog、Subfinder、OTX、ThreatMiner、URLScan、Anubis-DB），附 PowerShell 包装器：重试 crt.sh 3 次后回退到 Subfinder。§28.1 新增批量 IP→ASN 配方（Cymru 批量 WHOIS、RIPEstat、bgp.tools、IPinfo Lite）+ 注意事项：bgpview.io API 的速率限制很激进，不适合批量。§40 严重性矩阵新增 8 行：厂商采购门户暴露 + 泄露语料库命中（HIGH）、明文 HTTP 下的 PII 收集门户（HIGH）、已停用的旧邮件 + 泄露 + 云迁移（CRITICAL）、无 VPN 的公网可访问内网（MEDIUM）、staging/preprod 可公开解析（MEDIUM）、vpn.<domain> 可解析但厂商未知（INFO，若匹配 KEV 则升级为 HIGH-CRITICAL）、DMARC RUA → 第三方厂商（INFO）。§49 自测从 30 个提示词扩展到 40 个，覆盖所有新内容。
- **v2.1（2026-04-27）** —— 基于 32 项测试的冒烟测试缺口分析进行的全面扩充。新增：每个检查项的可复制粘贴 curl 探测（§16.13）、包含 SPF/DMARC/DKIM/BIMI/MTA-STS/DNSSEC 解析 + SaaS 租户推断的邮件安全分析（§16.14）、通过 DNS 历史 + 证书 SAN + favicon 哈希 + JARM + Host 头探测进行的源站发现 / CDN 绕过（§16.15）、Citrix/F5/Pulse/Fortinet/PaloAlto/Cisco/VMware/Exchange 的厂商产品指纹 + KEV CVE 关联（§16.16）、云原生服务 URL 指纹 —— Lambda Function URL、Cloud Run、Cloud Functions、Azure Functions、Vercel、Netlify、Cloudflare Workers 等（§16.17）、容器与 Kubernetes 暴露（kubelet、etcd、K8s API、dashboard、Helm Tiller、容器镜像仓库）（§16.18）、CI/CD 平台暴露（Jenkins 深入、GitLab、GitHub Actions、CircleCI、TeamCity、Argo CD、Spinnaker）（§16.19）、文档/wiki 泄露路径（Notion、Confluence、Trello、Miro、Lucidchart、Figma、ReadTheDocs、GitBook、Slab、Coda 等）（§16.20）、WHOIS/RDAP/历史 WHOIS 配方 + 反向 WHOIS 转向（§16.21）、DNS 记录目录含 TXT 验证令牌表 → SaaS 租户推断（§16.22）、Wayback CDX 深度用法及所有过滤参数（§16.23）。扩充：§17 机密目录从 29 种模式扩展到 48 种，新增现代 AI API 密钥（Anthropic、OpenAI 旧版 + 项目密钥、HuggingFace）、基础设施（Cloudflare、DigitalOcean）、包仓库（npm、PyPI、Docker Hub）、SaaS（Atlassian、Linear）、可观测性（New Relic、DataDog、Sentry DSN）、机器人令牌（Discord、Telegram）以及 ngrok。§18 dork 语料库从 50+ 扩展到 80+，加入内部工具暴露（Splunk/Grafana/Kibana/Argo CD/Sonarqube/Confluence/Jira/GitLab/Gitea）、备份文件扩展名，以及行业特定 dork（医疗/金融/政府）。新增 §22.8 Microsoft 365 深度枚举（Teams 联合、SharePoint 子域探测、OneDrive 个人站点探测、OAuth client_id 发现、设备码钓鱼目标检查、Power Platform）。新增 §22.9 GraphQL 字段建议枚举配方 + 别名批处理、查询深度绕过、订阅枚举、批量查询绕过。新增 §23.5–23.9 针对 Anthropic、OpenAI、npm、Atlassian、DataDog 的只读验证器（5 个新增）。新增 §23.12 发现后枚举工作流（AWS IAM 枚举、GitHub PAT 范围/仓库枚举、Slack 工作区枚举、JWT 完整研判含算法混淆 + 暴力破解 + none 绕过、Postman PMAK 工作区枚举、Anthropic + OpenAI 用量枚举、通用密钥来源枚举）。固定 §24 Postman 搜索端点，附已验证的响应形态 + DevTools 回退配方。新增 §27.1 词表来源（Assetnote、SecLists、jhaddix、OneListForAll、raft-large-words、fuzzdb 等）+ 规模指引。新增 §28.4 TLS 深度审计（sslyze + testssl.sh + nmap + JA3/JA4 + 密码套件/协议/证书检查）。新增 §28.5 反向 DNS 扫描 + IPv6 枚举 + BGP 路由观察。新增 §29.2 漏洞优先级排序数据源（NVD/EPSS/CISA KEV/ExploitDB/Metasploit/InTheWild/OpenCVE/Trickest CVE+POC 映射/OSV.dev/VulnCheck KEV）+ 批量优先级排序工作流。扩充 §39 攻击路径提示，新增 15 个模板（开放 kubelet/etcd、K8s API 匿名访问、Citrix/F5/vCenter/云函数未认证、npm 仿冒包、DMARC 缺失、有效 AI 密钥、Slack 邀请、含 sourcesContent 的 sourcemap）。扩充 §40 严重性矩阵，新增 30 个实战示例，覆盖 Kubernetes/容器、含 KEV CVE 的厂商产品、M365/云原生、CI/CD 配置错误、文档泄露、邮件安全缺口、AI/包仓库凭据、TLS 问题。新增 §41 LinkedIn 员工枚举技巧（搜索技术 + 角色推断 + 邮箱模式推导 + 小号（sock-puppet）考虑）。新增 §42 招聘信息技术栈分析（来源 + 提取 + 工具）。新增 §43 Slack/Discord/Telegram/Mattermost 工作区发现。新增 §44 包仓库泄露挖掘（npm/PyPI/RubyGems/Cargo/Packagist/NuGet/Maven Central + 工作流 + 仿冒包监控）。新增 §45 用于物理侦察的卫星影像（来源 + 提取 + LinkedIn/Glassdoor/Instagram/会议情报 + 车辆/车队情报）。新增 §46 工具快速安装（子域、HTTP 探测、漏洞扫描、内容发现、JS 提取、Wayback、云、身份、移动端、TLS、实用工具、框架）。新增 §47 行业特定侦察笔记（医疗 DICOM/HL7/FHIR/EHR + 金融 SWIFT/FIX/Bloomberg/银行中间件 + ICS-SCADA Modbus/BACnet/S7/DNP3 + IoT MQTT/CoAP/UPnP + 政府 FedRAMP/FISMA + 海事/航空/汽车）。重新编号：可运行辅助 → §48、自测 → §49（为 v2.1 刷新）、变更日志 → §50。
- **v2.0（2026-04-27）** —— 针对外部红队姿态的大幅重写。新增：预构建词表（§16）、29 种模式机密目录（§17）、50+ dork 语料库（§18）、GitHub 代码搜索 dork（§19）、端点关注度评分（§20）、移动应用归属置信度（§21）、身份结构具体端点（§22）、只读机密验证器（§23）、Postman 工作区搜索（§24）、Stack Exchange 扫描（§25）、公开 SaaS dork（§26）、子域来源技术栈（§27）、域名级泄露严重性（§15.1）、L2 探测器表（§30.2）、USCC + ICP 工作流（§14.2）、跨模块 sidecar 协作（§36）、攻击路径提示模式（§39）、严重性判定矩阵（§40）、可运行的机密扫描辅助工具（§41）。强化：置信度级别（§2）、输出格式（§3）、禁止事项规则（§5）。原有工具表保留并做了轻度重组。

---

## 相关技能与利用链

- **`web2-recon`** —— 当需要将这套武器库对一组实时主机执行时。工作流原语：本技能提供探测路径与词表；`web2-recon` 运行真正消费它们的 subfinder → dnsx → httpx → katana 流水线。
- **`osint-methodology`** —— 当本技能的具体探测需要规划框架时。工作流原语：`osint-methodology` 是规划骨架（5 阶段流水线、资产图谱、发现项评分标准）；本技能是操作武器库，用 curl 一行命令和正则填充每个阶段。
- **`hunt-subdomain`** —— 当本技能的子域枚举发现陈旧的 CNAME 时。工作流原语：通过 §27 / `references/recon-stack.md` 发现的子域会被自动路由到 `hunt-subdomain` 进行接管验证。
- **`hunt-cloud-misconfig`** —— 当本技能的云 bucket 枚举暴露出可列举 bucket / Firebase / actuator 端点时。工作流原语：§39 攻击路径提示（可列举 bucket、/actuator/env、开放 Elasticsearch）移交给 `hunt-cloud-misconfig` 进行利用。
- **`m365-entra-attack`** / **`okta-attack`** —— 当身份结构指纹识别发现 Entra/Okta 时。工作流原语：`references/identity-fabric.md` 对 IdP 做指纹识别；匹配到的平台技能（由 `hunt-dispatch` 加载）接管主动枚举。
