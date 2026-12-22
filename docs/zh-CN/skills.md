> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/skills.md](../skills.md)

# 技能目录

技能包中的全部 **87 个技能**，按领域分组。当你的提示词匹配到技能的触发关键词时，每个技能都会自动加载，无需按名称手动调用。可使用浏览器的页内查找（⌘/Ctrl-F）或文档搜索框。

> 由 `scripts/gen_skill_catalog.py` 生成，请勿手动编辑。

## Hunt：Web 应用漏洞类别（58）

| 技能                          | 功能说明                                                                                                                                                                                                               | 报告数 |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `hunt-api-misconfig`          | 挖掘 API 安全配置错误：批量赋值（mass assignment）、原型污染、HTTP 方法篡改。                                                                                                                                          | 0      |
| `hunt-aspnet`                 | 挖掘 ASP.NET 特有的攻击面：ViewState 反序列化（仅签名与加密之别）、machineKey 恢复、双解析器 MAC 绕过反模式、请求验证器绕过、trace.axd/elmah.axd 信息泄露、负载均衡环境下的 ViewState 跨节点…                          | 5      |
| `hunt-ato`                    | 挖掘账户接管（ATO）分类体系：9 种不同的 ATO 路径，以及组合利用链。                                                                                                                                                     | 7      |
| `hunt-auth-bypass`            | 用于认证绕过漏洞的挖掘技能。                                                                                                                                                                                           | 5      |
| `hunt-brute-force`            | 挖掘缺失/薄弱速率限制：登录暴力破解、OTP/2FA 暴力破解（10^6 密钥空间）、密码重置令牌暴力破解、凭据填充（credential stuffing）、通过错误字符串/状态码/时间差异枚举用户名/邮箱、弱密码…                                  | 6      |
| `hunt-business-logic`         | 用于业务逻辑漏洞的挖掘技能。                                                                                                                                                                                           | 25     |
| `hunt-cache-poison`           | 用于缓存投毒漏洞的挖掘技能。                                                                                                                                                                                           | 8      |
| `hunt-captcha-bypass`         | 挖掘 CAPTCHA 绕过：6 种不同的模式：(1) 请求中直接省略 CAPTCHA 字段（缺少服务端校验）、(2) 重放已解验证码的 CAPTCHA 令牌（未强制单次使用）、(3) CAPTCHA 响应在…仍被接受…                                                | 6      |
| `hunt-cicd`                   | 挖掘 CI/CD 流水线漏洞：GitHub Actions 工作流注入（pull_request_target Pwnrequest + ${{ }} 注入 shell）、自托管 runner 投毒、OIDC 信任策略滥用、Jenkins 脚本控制台 RCE 与 CVE-2024-23897 文件读取、…                    | 2      |
| `hunt-clickjacking`           | 挖掘点击劫持（Clickjacking）：缺失 X-Frame-Options / CSP frame-ancestors 使攻击者能够将目标页面嵌入不可见的 iframe，并诱骗受害者点击他们看不到的按钮（UI 伪装，UI redressing）。                                       | 6      |
| `hunt-cloud-misconfig`        | 挖掘云/基础设施配置错误。                                                                                                                                                                                              | 6      |
| `hunt-cors`                   | 挖掘 CORS 配置错误：携带凭据的 origin 反射、null-origin 信任、子域名正则绕过（未锚定 vs 未转义点号 vs 仅前缀匹配）、预检（OPTIONS）闸门绕过、postMessage origin 校验。                                                 | 7      |
| `hunt-csrf`                   | 用于 CSRF 漏洞的挖掘技能。                                                                                                                                                                                             | 18     |
| `hunt-deserialization`        | 挖掘不安全反序列化：Java gadget 链（ysoserial）、PHP 对象注入（phpggc）、Python pickle RCE、.NET BinaryFormatter、Ruby Marshal.load、JNDI/Log4Shell。                                                                  | 20     |
| `hunt-dispatch`               | /hunt 编排器的技能集加载器。                                                                                                                                                                                           | 0      |
| `hunt-dom`                    | 挖掘客户端 DOM 漏洞：DOM Clobbering（通过 HTML 注入覆盖 JS 全局变量）、PostMessage 劫持（缺少 origin 校验）、Service Worker 滥用（劫持同源脚本的请求）、CSS 注入/数据外带…                                             | 14     |
| `hunt-exceptional-conditions` | 挖掘异常条件处理不当：向端点（endpoint）提供畸形/意外输入（错误类型、损坏的 JSON、超大字段、空字节），使其失败开放（fail OPEN）或泄露内部信息：冗长的堆栈跟踪/框架错误页面，其中…                                      | 0      |
| `hunt-file-upload`            | 挖掘文件上传漏洞：通过 webshell 实现 RCE、通过 SVG/HTML 实现 XSS、通过 DOCX 中的 XXE 实现 SSRF、通过文件名实现路径遍历。                                                                                               | 5      |
| `hunt-fintech-graphql`        | 挖掘金融科技特有的 GraphQL 漏洞：资金流转 mutation（转账、赎回、提现、充值卡）、账本/余额/投资组合查询 IDOR、小数精度与舍入滥用、幂等键绕过导致…                                                                       | 0      |
| `hunt-forgot-password`        | 挖掘忘记密码/账户恢复认证缺陷：5 种不同的模式：(1) 通过有效与无效邮箱的不同响应枚举用户名、(2) 重置令牌直接暴露在 API 响应体中、(3) 重置令牌未…                                                                        | 6      |
| `hunt-graphql`                | 用于 GraphQL 漏洞的挖掘技能。                                                                                                                                                                                          | 26     |
| `hunt-grpc`                   | 挖掘 gRPC 漏洞：启用服务器反射（枚举所有服务/方法）、内部端点缺少认证/剥离元数据、HTTP/2 上的明文 gRPC、内部端点泄露、proto 文件泄露、…                                                                                | 1      |
| `hunt-host-header`            | 挖掘 Host 头注入：密码重置投毒 → ATO、通过未纳入缓存键的 Host/X-Forwarded-Host 进行 Web 缓存投毒、基于路由的 SSRF（Host 决定上游 → 云元数据/内部服务）、路径覆盖 SSRF/ACL 绕过…                                        | 2      |
| `hunt-html-injection`         | 挖掘 HTML 注入：用户提供的输入未经净化就直接作为原始 HTML 渲染到响应中，使攻击者能够注入任意 HTML 标签（但不一定能注入 JavaScript）。                                                                                  | 6      |
| `hunt-http-smuggling`         | 挖掘 HTTP 请求走私（CL.TE、TE.CL、H2.CL、H2.TE）。                                                                                                                                                                     | 12     |
| `hunt-idor`                   | 用于 IDOR 漏洞的挖掘技能。                                                                                                                                                                                             | 39     |
| `hunt-jwt-crypto`             | 挖掘 JWT 密码学缺陷：alg:none 签名剥离与 RS256→HS256 密钥混淆，使攻击者能为任意身份伪造令牌（例如                                                                                                                      | 6      |
| `hunt-k8s`                    | 挖掘 Kubernetes 与 Docker：API 匿名访问、kubelet 10250 exec（SPDY/WebSocket，而非普通 POST）及更简单的 /run 原语、etcd 2379 未认证、dashboard 跳过登录、RBAC 配置错误、secret/SA 令牌滥用、docker.sock 逃逸到宿主机、… | 18     |
| `hunt-laravel`                | 挖掘 Laravel 特有漏洞：调试模式泄露（APP_DEBUG=true 暴露完整堆栈跟踪 + 环境变量）、Laravel Telescope/Horizon 仪表板未授权访问、Ignition RCE（CVE-2021-3129）、签名 URL 篡改、队列 Worker…                              | 3      |
| `hunt-ldap`                   | 挖掘 LDAP 注入与 XPath 注入：认证绕过、逐字符盲注属性外带、AD 用户/组枚举、XML 存储 XPath 绕过。                                                                                                                       | 0      |
| `hunt-lfi`                    | 挖掘本地文件包含（LFI）、远程文件包含（RFI）与路径遍历：读取 /etc/passwd、日志投毒 → RCE、PHP filter 链 RCE（无需上传）、php:// / data:// / zip:// / phar:// 封装器、通过 allow_url_include 实现 RFI、…                | 24     |
| `hunt-llm-ai`                 | 挖掘 LLM/AI 功能漏洞：提示词注入、间接注入、通过工具调用/markdown 外带数据、ASCII 走私、智能体 AI 安全（OWASP Agentic Apps 2026、ASI01-ASI10）。                                                                       | 21     |
| `hunt-mfa-bypass`             | 挖掘 MFA/2FA 绕过：7 种不同的模式。                                                                                                                                                                                    | 5      |
| `hunt-misc`                   | 用于杂项漏洞的挖掘技能。                                                                                                                                                                                               | —      |
| `hunt-nextjs`                 | 挖掘 Next.js 特有漏洞：Server Actions 任意函数执行、经由静态资源路径的中间件认证绕过、ISR 缓存投毒、图片优化 SSRF（/_next/image）、RSC payload 泄露、getServerSideProps…                                               | 0      |
| `hunt-nodejs`                 | 挖掘 Node.js 特有漏洞：原型污染 → RCE 利用链（lodash/merge/assign）、Express trust proxy 配置错误、child_process/eval 注入、模板引擎 SSTI（EJS/Pug/Handlebars）、文件服务器中的路径遍历、…                             | 28     |
| `hunt-nosqli`                 | 挖掘 NoSQL 注入：MongoDB 操作符注入（$where、$regex、$gt、$ne）、CouchDB、Redis 命令注入、通过 NoSQLi 实现认证绕过、数据转储。                                                                                         | 5      |
| `hunt-ntlm-info`              | 挖掘可从互联网访问的 IIS/SharePoint/Exchange 上的 NTLM/Negotiate 信息泄露。                                                                                                                                            | —      |
| `hunt-oauth`                  | 用于 OAuth 漏洞的挖掘技能。                                                                                                                                                                                            | 22     |
| `hunt-open-redirect`          | 挖掘开放重定向：涵盖包括低影响在内的所有类型，以及串联 OAuth 令牌窃取 → ATO、钓鱼链。                                                                                                                                  | 7      |
| `hunt-race-condition`         | 用于竞态条件漏洞的挖掘技能。                                                                                                                                                                                           | 10     |
| `hunt-rag-vector`             | 挖掘 RAG 流水线中向量存储/嵌入层的弱点（OWASP LLM08 向量与嵌入弱点）：可跨会话和用户存续的持久化语料库投毒（区别于一次性的间接提示词注入，后者…                                                                        | 0      |
| `hunt-rce`                    | 用于 RCE 漏洞的挖掘技能。                                                                                                                                                                                              | 87     |
| `hunt-saml`                   | 挖掘 SAML / SSO 攻击。                                                                                                                                                                                                 | 6      |
| `hunt-session`                | 挖掘会话管理漏洞：会话固定（登录时不重新生成）、登出/修改密码/修改邮箱时未充分失效、可预测或低熵会话 ID、无 exp/吊销机制的 JWT 作为会话、…                                                                             | 2      |
| `hunt-shadow-api`             | 挖掘影子/僵尸/未文档化的 API 攻击面（OWASP API9 不当的清单管理）：枚举完整的 API 版本历史（v1/v2/beta/legacy 路径、基于请求头和子域名的版本控制）、拉取并比对每个可访问的…                                             | 0      |
| `hunt-sharepoint`             | 挖掘本地部署的 Microsoft SharePoint Server（2013/2016/2019/Subscription Edition）服务器群：匿名端点枚举、版本泄露、旧版 SOAP 登录绕过（Authentication.asmx）、ToolShell 前置条件链（CVE-2025-53770）、…                | 5      |
| `hunt-source-leak`            | 挖掘源代码与构建产物泄露：JavaScript source map（.js.map）还原 TypeScript/ES6 源码、Swagger/OpenAPI JSON 端点发现、.env/.git 暴露、含硬编码密钥的 webpack chunk、…                                                     | 7      |
| `hunt-spa-api`                | 从单页应用的公开 JS 打包文件中发现其隐藏的后端 API，然后测试该 API 是否存在访问控制失效/缺少认证。                                                                                                                     | —      |
| `hunt-springboot`             | 挖掘 Spring Boot 特有漏洞：Actuator 端点（heapdump、env、loggers、mappings、shutdown）、Spring Expression Language（SpEL）注入 → RCE、H2 控制台 RCE、Jolokia JMX 暴露、Spring4Shell（CVE-2022-22965）、Spring…         | 9      |
| `hunt-sqli`                   | 用于 SQL 注入漏洞的挖掘技能。                                                                                                                                                                                          | 29     |
| `hunt-ssrf`                   | 用于 SSRF 漏洞的挖掘技能。                                                                                                                                                                                             | 34     |
| `hunt-ssti`                   | 挖掘服务端模板注入（SSTI），覆盖 Jinja2（Flask/Django）、Twig（Symfony）、Freemarker（Java）、ERB（Rails）、Spring、Velocity、Mako、Thymeleaf、Smarty。                                                                | 6      |
| `hunt-subdomain`              | 用于子域名接管漏洞的挖掘技能。                                                                                                                                                                                         | 9      |
| `hunt-tls-network`            | 挖掘 TLS/SSL 与 DNS 配置错误：缺少 HSTS（降级攻击）、弱密码套件、过期/无效证书、mTLS 绕过、缺少 SPF/DKIM/DMARC（邮件伪造）、DNS 区域传送（AXFR）、悬空 CNAME 子域名接管、…                                             | 6      |
| `hunt-websocket`              | 挖掘 WebSocket 漏洞：跨站 WebSocket 劫持（CSWSH）、WS 握手时缺少/薄弱的 Origin 校验、无逐消息认证、消息篡改、socket.io 命名空间/房间授权绕过，以及…                                                                    | 8      |
| `hunt-xss`                    | 用于 XSS 漏洞的挖掘技能。                                                                                                                                                                                              | 29     |
| `hunt-xxe`                    | 用于 XXE 漏洞的挖掘技能。                                                                                                                                                                                              | 21     |

## 企业平台攻击（10）

| 技能                        | 功能说明                                                                                                                                                                                                 | 报告数 |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `apk-redteam-pipeline`      | 端到端 Android APK 红队流水线：自动化 APK 获取（Play Store + apkpure + apkmirror 回退）、jadx 反编译、密钥/URL/JWT/Firebase grep、固定证书提取、导出组件枚举、Frida 运行时…                              | 1      |
| `cloud-iam-deep`            | 跨 AWS、Azure、GCP 的云 IAM 红队攻击链：聚焦外部（EXTERNAL）利用路径与发现凭据后的权限分析。                                                                                                             | 6      |
| `enterprise-vpn-attack`     | 外部 SSL VPN/远程访问设备攻击矩阵：Cisco ASA/AnyConnect、Fortinet FortiGate/FortiOS、Citrix NetScaler/ADC、Palo Alto GlobalProtect、Pulse Secure / Ivanti Connect Secure、SonicWall、F5 Big-IP。         | 1      |
| `ios-redteam-pipeline`      | 端到端 iOS 红队流水线：IPA 获取（App Store 提取、TestFlight、企业/ad-hoc 侧载）、class-dump/Hopper/Ghidra 静态分析、Info.plist + entitlements + Keychain 密钥提取、App Transport Security…               | 0      |
| `m365-entra-attack`         | Microsoft 365 / Entra ID 红队攻击链：立足 2026 年的当前现实。                                                                                                                                            | 1      |
| `meme-coin-audit`           | Meme 币与代币安全审计：跑路检测（蜜罐、隐藏增发、手续费操纵、LP 锁仓绕过）、Solana SPL 代币分析（冻结权限、增发权限、元数据可变性）、Token-2022 扩展风险（transfer…                                      | —      |
| `okta-attack`               | Okta 作为 IdP 的红队攻击链：租户发现、用户枚举（多种向量）、认证流程分析（因子枚举、推送通知轰炸、SMS 绕过）、遵循锁定纪律的密码喷洒、Okta 特有…                                                         | 8      |
| `supply-chain-attack-recon` | 针对软件供应链攻击面的外部侦察：包命名空间抢注候选目标、依赖混淆（dependency confusion）漏洞、GitHub Actions 注入切入点、容器镜像仓库暴露、SBOM 挖掘、…                                                  | 12     |
| `vmware-vcenter-attack`     | VMware vSphere / vCenter Server 外部攻击矩阵：版本指纹识别、高影响 CVE 链（CVE-2021-21972 vRealize 未认证文件上传、CVE-2021-21985 vSAN 插件 RCE、CVE-2022-22954 Workspace ONE SSTI、CVE-2023-20887 Aria… | 10     |
| `web3-audit`                | 智能合约安全审计：10 类 DeFi 漏洞（账目不同步、访问控制、路径不完整、差一错误、预言机、ERC4626、重入、闪电贷、签名重放、代理），介入前终止信号（TVL < $500K 等）、Foundry PoC…                           | —      |

## 侦察与 OSINT（5）

| 技能                 | 功能说明                                                                                                                                                                                              | 报告数 |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `offensive-osint`    | 用于授权的对外红队与漏洞赏金侦察的实战军火库。                                                                                                                                                        | —      |
| `osint-methodology`  | 为授权的红队侦察与外部攻击面评估规划并执行 OSINT。                                                                                                                                                    | —      |
| `recon-scope-triage` | 测试前对 ASM/侦察输出进行归属研判（triage）：将目标的真实资产与命名空间冲突噪声区分开。                                                                                                               | 1      |
| `security-arsenal`   | 安全 payload、绕过表、词表（wordlist）、gf 模式名称、始终被拒漏洞清单，以及“需配合利用链才有效”的条件表。                                                                                             | —      |
| `web2-recon`         | Web2 侦察流水线：子域名枚举（subfinder、Chaos API、assetfinder）、存活主机发现（dnsx、httpx）、URL 爬取（katana、waybackurls、gau）、目录模糊测试（ffuf）、JS 分析（LinkFinder、SecretFinder）、持续… | —      |

## 方法论与思维模式（7）

| 技能                 | 功能说明                                                                                                                                                                  | 报告数 |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `bb-local-toolkit`   | 当你还需要工具、词表或克隆仓库（SecLists、jhaddix、ffuf、dalfox、ghauri、trufflehog）的本地路径时，使用完整的漏洞赏金工作流。                                             | —      |
| `bb-methodology`     | 在任何漏洞赏金挖掘会话开始时、切换目标时，或对下一步该做什么感到迷茫时使用。                                                                                              | —      |
| `bug-bounty`         | 引导一个漏洞赏金任务，从侦察与 HackerOne 范围开始，贯穿研究、漏洞测试、发现项（finding）验证与报告。                                                                      | —      |
| `exploit-research`   | 将有范围的漏洞扫描器与 CVE 输出转化为可用的 PoC：连接“扫描器报告了 CVE-XXXX”与“漏洞利用真正生效”之间的桥梁。当你拥有 Nessus 或 OpenVAS 结果、服务标语与 CVE 的匹配结果、… | —      |
| `grill-me`           | 评估项目接入盘问：在发射任何探测之前，逐个问题地盘问操作者，直到工作被完整明确。                                                                                          | —      |
| `redteam-mindset`    | 红队操作者纪律：区分进攻性测试与防御性 WAPT 的思维校正。                                                                                                                  | 1      |
| `regression-hunting` | 在重新测试曾挖掘过的目标、参与长期/持续范围项目，或任何问题在于“上次之后有什么变化？”而非“这里有什么？”时使用。                                                           | —      |

## 报告与验证（7）

| 技能                          | 功能说明                                                                                                                                                                         | 报告数 |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `bugcrowd-reporting`          | 补充报告撰写技能的 Bugcrowd 专属报告策略：没有精确匹配时的 VRT 类别搜索与回退策略、VRT 默认低估影响时的手动严重性覆盖、作为正文第一段的严重性请求段落…                           | —      |
| `evidence-hygiene`            | 漏洞赏金提交的证据捕获与 PoC 脱敏纪律：Cookie 脱敏协议（应遮盖哪些字段、Preview 标注 / Burp 面板隐藏 / DevTools 工作流）、PII 黑条纪律（在其他用户…                              | —      |
| `exploit-completion`          | 推动单次漏洞利用尝试一路走到证明，而不是提前一步放弃：针对已经发现漏洞并写出正确 payload 却从未确认其生效的失败情形。                                                            | —      |
| `mid-engagement-ir-detection` | 检测红队评估项目期间发生的客户 SOC 补丁、攻击者活动与安全状态变化的方法论，并将这些观察转化为可交付的发现项。                                                                    | 1      |
| `redteam-report-template`     | 面向客户的红队交付物格式：将用于外部红队评估项目的 Subject / Observations / Description / Impact / Recommendation / PoC 结构编纂成规范（不用于漏洞赏金平台报告）。               | 1      |
| `report-writing`              | 面向 H1/Bugcrowd/Intigriti/Immunefi 的漏洞赏金报告撰写：报告模板、人类语气的行文规范、影响优先的写作方式、CVSS 3.1 评分、标题公式、影响声明公式、严重性决策指南、降级反驳要点、… | —      |
| `triage-validation`           | 撰写任何报告之前的发现项验证：7-Question Gate（全部 7 个问题）、4 道提交前闸门、始终被拒清单、附带利用链才有效的条件表、CVSS 3.1 速查、严重性决策指南、报告标题公式、…           | —      |
