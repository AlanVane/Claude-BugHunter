> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/severity-matrix.md](../../../../../skills/offensive-osint/references/severity-matrix.md)

# 严重性决策矩阵

> `offensive-osint` 技能的参考内容。原为单块 SKILL.md 的 §40（为体积/加载效率于 2026-05-02 重构）。

## 40. 严重性决策矩阵——实例说明

拿不准时，锚定这些实例（取自真实评估项目）：

| 发现项                                                                                                   | 严重性              | 原因                                                                          |
| -------------------------------------------------------------------------------------------------------- | ------------------- | ----------------------------------------------------------------------------- |
| 生产 Web 应用上可访问 `/.git/config`                                                                     | **CRITICAL**        | 完整源码泄露；密钥历史可重建。                                                |
| 生产 Web 应用上可访问 `/.env`                                                                            | **CRITICAL**        | 明文凭据（数据库、云、API）。                                                 |
| 开放的 Firebase RTDB 返回数据                                                                            | **CRITICAL**        | 所有应用数据可读；通常可写。                                                  |
| 含 PII 的可列举 S3 存储桶                                                                                | **CRITICAL**        | 直接数据外带。                                                                |
| 仅含日志的可列举 S3 存储桶                                                                               | HIGH                | 日志中的内部主机名 + 路径；转向数据。                                         |
| Spring Boot `/actuator/env` 暴露                                                                         | **CRITICAL**        | 环境中的数据库凭据、JWT 密钥、云密钥。                                        |
| Spring Boot `/actuator/heapdump` 暴露                                                                    | **CRITICAL**        | 堆内存包含字符串形式的实时密钥。                                              |
| 开放的 Elasticsearch（`/_cat/indices` 有返回）                                                           | **CRITICAL**        | 全量数据读取；通常可写。                                                      |
| 开放的 MongoDB（无认证）                                                                                 | **CRITICAL**        | 全量数据 + 密码哈希集合。                                                     |
| 开放的 Redis（无 AUTH）                                                                                  | **CRITICAL**        | 写入 `authorized_keys` → SSH 立足点。                                         |
| 开放的 Docker API（端口 2375）                                                                           | **CRITICAL**        | 容器/主机接管。                                                               |
| 公开的 PMAK 经实测有效且范围广泛                                                                         | **CRITICAL**        | 完整 Postman 账户 + 所有团队工作区。                                          |
| 公开的 AWS root 访问密钥经实测有效                                                                       | **CRITICAL**        | 完整账户沦陷。                                                                |
| GitHub 上发现有效的 AWS IAM 用户密钥                                                                     | HIGH                | 范围有限（取决于 IAM 策略）；通常可提权。                                     |
| JS bundle 中发现有效的 GitHub PAT                                                                        | HIGH                | 仓库写权限（取决于范围）。                                                    |
| pastebin 中的有效 Slack token                                                                            | HIGH                | 工作区数据 + 历史；有时可向频道发帖。                                         |
| 生产环境可访问的 sourcemap（`.js.map`）                                                                  | HIGH                | 前端源码泄露。                                                                |
| 生产环境开放的 GraphQL introspection                                                                     | HIGH                | 完整 schema → mutation + 业务逻辑发现。                                       |
| 可能被接管的子域名（Heroku / GitHub Pages / 等）                                                         | HIGH                | 接管 → 在受信域名上钓鱼。                                                     |
| `/api/billing` 上带凭据的反射型 CORS                                                                     | HIGH                | 针对计费数据的 CSRF-via-CORS。                                                |
| 动词篡改：仅文档化为 GET 的端点允许 DELETE                                                               | HIGH                | 授权绕过；可能具破坏性。                                                      |
| 生产环境可访问的 `phpinfo.php`                                                                           | HIGH                | 泄露路径、环境变量、模块 → 漏洞版本转向。                                     |
| Tomcat `/manager/html` 可访问                                                                            | HIGH                | 常见默认凭据；WAR 上传 = RCE。                                                |
| Jenkins 脚本控制台可访问                                                                                 | HIGH                | Groovy 脚本执行 = RCE。                                                       |
| `/login` 缺少 HSTS                                                                                       | HIGH（由 MED 升级） | 登录页面必须强制 HSTS。                                                       |
| 标准页面缺少 HSTS                                                                                        | MEDIUM              | 加固缺口。                                                                    |
| 缺少 CSP                                                                                                 | MEDIUM              | XSS 影响缓解消失。                                                            |
| JS 中的内部 IP / K8s 服务 DNS                                                                            | MEDIUM              | 内部拓扑泄露。                                                                |
| Apache `/server-status` 可访问                                                                           | MEDIUM              | 实时请求可见性。                                                              |
| 生产应用 `android:debuggable=true`                                                                       | **CRITICAL**        | 生产调试构建 → 完整客户端沦陷。                                               |
| `android:allowBackup=true`（无白名单）                                                                   | MEDIUM              | 通过 `adb backup` 外带应用数据。                                              |
| `android:usesCleartextTraffic=true`                                                                      | MEDIUM              | 在恶意网络上可被 MITM。                                                       |
| 敏感的深链接处理程序（`myapp://reset-password`）                                                         | HIGH                | 其他应用可触发敏感流程。                                                      |
| 无权限保护的导出 Android 组件                                                                            | MEDIUM              | IPC 攻击面。                                                                  |
| Slack webhook URL 泄露                                                                                   | MEDIUM              | 向频道发送消息；可用于社会工程。                                              |
| Twilio Account SID 泄露（无 auth token）                                                                 | MEDIUM              | 一半凭据对；外加账户枚举。                                                    |
| 返回数据的 API 上的通配符 CORS                                                                           | MEDIUM              | 低于反射+凭据，但仍可外带。                                                   |
| 缺少 `X-Frame-Options`                                                                                   | LOW                 | 点击劫持。                                                                    |
| `.DS_Store` 暴露                                                                                         | LOW                 | 开发者机器的目录列表。                                                        |
| Stripe **test** 密钥泄露                                                                                 | LOW                 | 无真实资金风险。                                                              |
| Firebase URL 暴露（无开放 RTDB）                                                                         | LOW                 | 仅项目 ID 泄露。                                                              |
| 移动应用缺少证书固定                                                                                     | LOW                 | 在恶意网络上可被 MITM。                                                       |
| 检测到过时的 WordPress 安装                                                                              | LOW                 | 待 CVE 确认。                                                                 |
| 缺少 `Referrer-Policy` / `Permissions-Policy`                                                            | INFO                | 加固，而非暴露。                                                              |
| 发现 `/.well-known/security.txt`                                                                         | INFO                | 仅有用联系信息。                                                              |
| 域名出现在泄露中但无具名账户                                                                             | INFO                | 仅作文脉。                                                                    |
| 私有存储桶存在（HEAD 403）                                                                               | INFO                | 仅资产，不构成发现项。                                                        |
| 10250 上的开放 kubelet                                                                                   | **CRITICAL**        | 无需 K8s API 认证即可 exec Pod。                                              |
| 2379 上的开放 etcd                                                                                       | **CRITICAL**        | 集群状态 + 密钥。                                                             |
| 6443 上启用 anonymous-auth 的 K8s API                                                                    | HIGH                | 集群侦察；有时可 exec Pod。                                                   |
| 无认证暴露的 K8s dashboard                                                                               | HIGH                | 集群管理 UI。                                                                 |
| 44134 上的 Helm Tiller（Helm 2）                                                                         | HIGH                | 集群管理员范围。                                                              |
| 含 KEV CVE 的 Citrix Netscaler                                                                           | **CRITICAL**        | 立即打补丁；正被主动利用。                                                    |
| 可访问的 F5 BIG-IP TMUI                                                                                  | HIGH                | TMUI = 管理面板；未打补丁则 CVE-2022-1388 = CRIT。                            |
| 含 CVE-2024-21887 的 Pulse Secure                                                                        | **CRITICAL**        | KEV；链式命令注入。                                                           |
| 含 CVE-2024-21762 的 FortiGate                                                                           | **CRITICAL**        | KEV；认证绕过 + RCE。                                                         |
| 含 CVE-2024-3400 的 PaloAlto GlobalProtect                                                               | **CRITICAL**        | KEV；预认证 RCE。                                                             |
| 含 CVE-2021-21972 的 VMware vCenter                                                                      | **CRITICAL**        | KEV；预认证 RCE。                                                             |
| 无 VPN 暴露的 VMware ESXi                                                                                | HIGH                | 多个 CVE（ESXiArgs 勒索软件向量）。                                           |
| 未打补丁 ProxyShell/Logon/NotShell 的 MS Exchange                                                        | **CRITICAL**        | KEV 链；RCE + 邮箱转储。                                                      |
| 可匿名访问的 AWS Lambda Function URL                                                                     | HIGH                | 直接调用；检查 IAM 认证态势。                                                 |
| 未认证的公开 Cloud Run / Cloud Function                                                                  | HIGH                | 同上。                                                                        |
| 公开 Docker registry（匿名 catalog）                                                                     | MEDIUM              | 镜像枚举 + 层内密钥搜寻。                                                     |
| GitHub Actions 密钥在 workflow 日志中被回显                                                              | HIGH                | 日志中的密钥 = 完整密钥泄露。                                                 |
| GitHub Actions `pull_request_target` 检出 fork 代码                                                      | HIGH                | 一类漏洞；攻击者 PR 可访问密钥。                                              |
| 含 CVE-2021-22205 的自托管 GitLab                                                                        | **CRITICAL**        | KEV；ExifTool RCE。                                                           |
| 含 `pull_request_target` 等价错误配置的 Jenkins                                                          | HIGH                | PR 可访问构建密钥。                                                           |
| 含内部 SOP 的公开 Notion 页面                                                                            | MEDIUM              | 运营情报；有时含凭据。                                                        |
| 卡片中含凭据的公开 Trello 看板                                                                           | HIGH                | 通常为明文 API 密钥。                                                         |
| 含入职文档的公开 Confluence 空间                                                                         | MEDIUM              | 初始凭据 + 技术栈暴露。                                                       |
| 含架构图的公开 Miro 看板                                                                                 | LOW                 | 内部主机泄露。                                                                |
| 生产发信域名的 DMARC 策略 `p=none`                                                                       | MEDIUM              | 欺骗可行（因风险面由 LOW 升级）。                                             |
| 无严格 DMARC 的 SPF `~all`（softfail）                                                                   | MEDIUM              | 伪造邮件进垃圾箱，但确实能送达。                                              |
| MX 服务器允许开放中继（用 250 OK to RCPT TO foreign domain 测试）                                        | HIGH                | 垃圾邮件 + 欺骗可行性。                                                       |
| 范围广泛的有效 Anthropic / OpenAI API 密钥                                                               | **CRITICAL**        | 配额费用 + 历史响应中潜在 PII。                                               |
| 含 `publish` 范围的有效 npm token                                                                        | **CRITICAL**        | 所有维护包的供应链沦陷。                                                      |
| 含 publish 范围的有效 PyPI / Docker Hub / GHCR token                                                     | **CRITICAL**        | 供应链沦陷。                                                                  |
| 含 admin 范围的 Atlassian token                                                                          | HIGH                | 工作区范围读取；有时可写。                                                    |
| 已确认的子域名接管候选                                                                                   | HIGH                | 受信域名钓鱼表面。                                                            |
| 敏感 CI/CD 词表命中（公开仓库中的 Jenkinsfile、.gitlab-ci.yml）                                          | MEDIUM              | 构建脚本情报；常引用密钥名称。                                                |
| 含内部 API 端点的公开 Postman 工作区                                                                     | MEDIUM              | API 攻击面已映射。                                                            |
| WAF/CDN 可被轻易绕过（源站可通过 §16.15 发现）                                                           | HIGH                | 所有 WAF 防护失效。                                                           |
| 生产环境支持 TLS 1.0/1.1                                                                                 | MEDIUM              | 合规缺口；PCI-DSS 禁止 TLS 1.0。                                              |
| 接受 RC4 / 3DES 密码套件                                                                                 | MEDIUM              | NOMORE / SWEET32 攻击。                                                       |
| 证书即将过期（<30 天）                                                                                   | LOW                 | 运营风险；不可利用。                                                          |
| 生产环境自签名证书                                                                                       | MEDIUM              | 用户信任失败。                                                                |
| 检测到 Heartbleed（CVE-2014-0160）                                                                       | **CRITICAL**        | 内存泄露，包括会话 token + 密钥。                                             |
| 可发现公开的 Slack 邀请链接                                                                              | HIGH                | 任何人都可加入工作区；完整 DM/频道访问。                                      |
| 供应商 / 供方 / 电子采购门户公开暴露 + 泄露语料库显示供应商账户已泄露                                    | **HIGH**            | 供应商冒充 + 采购欺诈（BEC 向量）；若 PII/支付数据流动则产生监管风险。        |
| 职位申请 / 招聘门户通过明文 HTTP 收集 PII（无 TLS）                                                      | **HIGH**            | 大规模明文 PII；GDPR / CCPA / India DPDP Act / LGPD 下的监管风险。            |
| 已下线的旧邮件（今天 NXDOMAIN）+ 泄露语料库有针对它的历史员工 URL + 通过 autodiscover IP 确认云 SSO 迁移 | **CRITICAL**        | 被盗密码几乎肯定通过重用存活了迁移；无论旧主机是否已死，SSO_EXPOSURE 都升级。 |
| 面向公众的内网（`intranet.<domain>` 可解析并无需 VPN 返回内容）                                          | MEDIUM              | 内部员工门户暴露；常泄露组织结构、员工目录、内部应用。                        |
| Staging / preprod / UAT / sandbox 子域名可公网解析                                                       | MEDIUM              | 常认证更弱、有调试端点、测试凭据；有时镜像生产数据。                          |
| `vpn.<domain>` 可解析但厂商 + 版本未知（仅被动）                                                         | INFO                | 仅为攻击面标记；主动指纹匹配 KEV CVE 后升级为 HIGH-CRITICAL（§16.16）。       |
| DMARC RUA 指向第三方报告供应商（kdmarc / dmarcian / Valimail / Agari / EasyDMARC）                       | INFO                | 仅租户信号；供应商沦陷 = 对*其所有*客户的 DMARC 绕过。                        |

---
