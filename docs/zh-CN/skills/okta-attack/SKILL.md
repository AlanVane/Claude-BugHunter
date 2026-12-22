---
name: okta-attack
description: Okta-as-IdP red-team attack chain — tenant discovery, user enumeration (multiple vectors), authentication flow analysis (factors enumeration, push-notification fatigue, SMS bypass), password spray with lockout discipline, Okta-specific phishing primitives (kits, FastPass abuse, OIDC redirect_uri tampering), MFA enumeration, post-compromise admin API surface. Many enterprise orgs use Okta instead of (or alongside) Entra ID. Distinct endpoints, distinct rate-limiting, distinct factor flows. Use when recon shows `<tenant>.okta.com`, `<tenant>.okta-emea.com`, `<tenant>.oktapreview.com`, or autodiscover-style records pointing at Okta IdP.
sources: public-okta-docs, idp-redteam-knowledge, disclosed-incidents
report_count: 8
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/okta-attack/SKILL.md](../../../../skills/okta-attack/SKILL.md)

## 何时使用本技能

触发条件：

- DNS 显示 `<tenant>.okta.com` 或 `<tenant>.okta-emea.com`（EMEA 区域）
- 登录流程重定向到 `<tenant>.okta.com/login` 或 `/app/<app_id>/sso/saml`
- 网页引用 `/signin/customize`、`oktapreview.com` 或 `auth-js-sdk`
- 侦察笔记提到“使用 Okta 作为 SSO”
- 目标的 TLS 证书 SAN 中包含 `*.okta.com`
- 身份结构映射返回 Okta 是某个企业应用的 IdP

不要用于：

- Entra ID（改用 `m365-entra-attack`）
- Google Workspace（使用 `google-workspace-attack` —— 尚未构建）
- ADFS（协议不同，且为本地部署）

---

## 租户发现

### 直接猜测

```bash
# Tenant subdomains often match the brand
# Replace these with your target's actual tenant slug candidates:
for tenant in target-brand target-brand-ltd target-sister-brand target-brand-short target-other-variant; do
  for region in okta okta-emea oktapreview; do
    host="$tenant.$region.com"
    code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 8 "https://$host/")
    [ "$code" != "404" ] && [ "$code" != "000" ] && echo "  $host  $code"
  done
done
```

### 从 DNS 交叉比对

```bash
# Look for CNAME records pointing to Okta
# Replace with your target's actual domains:
for domain in client.example client-ltd.example; do
  dig +short "sso.$domain" CNAME
  dig +short "login.$domain" CNAME
  dig +short "auth.$domain" CNAME
  dig +short "okta.$domain" CNAME
done
```

### 从应用 HTTP 流程交叉比对

```bash
# Visit corporate-app login, follow redirects
curl -skL -o /dev/null -w "%{redirect_url}\n" "https://app.target.com/login"
# If redirects to <something>.okta.com → confirmed Okta tenant
```

---

## 用户枚举

### 方法 1 —— `/api/v1/authn` 差异响应

认证 API 对无效用户与无效密码返回不同的错误。差异很细微。

```bash
# Probe single user — DON'T spray, this counts as auth attempt!
curl -sk -X POST "https://<tenant>.okta.com/api/v1/authn" \
  -H "Content-Type: application/json" \
  -d '{"username":"<email>","password":"_test_invalid_pw"}'

# Response codes:
#   401 + "errorCode":"E0000004" → invalid credentials (user exists OR doesn't — Okta unifies these)
#   401 + "errorCode":"E0000119" → account locked
#   200 → MFA prompt (cred VALID, MFA needed)
#   200 + "status":"SUCCESS" → full auth (rare in modern setups)
```

⚠ Okta 已针对通过 `/api/v1/authn` 直接枚举用户是否存在做了加固 —— 错误消息通常是统一的“Authentication failed”。2024 年及以后，通过该端点的用户枚举并不可靠。

### 方法 2 —— `/api/v1/users/me/factors` 时间差异

某些流程会通过响应时间差异暴露用户是否存在。可靠性低于 M365 OneDrive 技术。

### 方法 3 —— 登录组件 JS 端点

```bash
curl -sk "https://<tenant>.okta.com/api/v1/sessions/me" \
  -H "Accept: application/json"
# Response varies by tenant config
```

### 方法 4 —— 组织特定标识符探测

有些 Okta 组织使用邮箱作为用户名；另一些使用 `firstname.lastname` 或工号。测试猜测的模式：
```
firstname.lastname@target.com
firstname_lastname@target.com  
flastname@target.com
employeeID@target.com
```

### 方法 5 —— 带 login_hint 的 OIDC `/v1/authorize`

```bash
# Tampering with login_hint param can reveal user existence on some configs
curl -skI "https://<tenant>.okta.com/oauth2/v1/authorize?client_id=<id>&response_type=code&scope=openid&redirect_uri=https://example.com&login_hint=<email>"
# Different redirect → user exists vs doesn't
```

---

## 认证流程分析（务必最先执行）

```bash
# Initial auth — observe what factors come back
curl -sk -X POST "https://<tenant>.okta.com/api/v1/authn" \
  -H "Content-Type: application/json" \
  -d '{"username":"<valid_user>","password":"_test_invalid_pw"}' | python3 -m json.tool
```

响应结构会揭示因子配置：
```json
{
  "stateToken": "00ABC...",
  "factorResult": "WAITING",
  "status": "MFA_REQUIRED",
  "_embedded": {
    "factors": [
      {"factorType": "push", "provider": "OKTA"},
      {"factorType": "token:software:totp", "provider": "OKTA"},
      {"factorType": "sms", "provider": "OKTA"},
      {"factorType": "call", "provider": "OKTA"},
      {"factorType": "email", "provider": "OKTA"},
      {"factorType": "question", "provider": "OKTA"},
      {"factorType": "webauthn", "provider": "FIDO"}
    ]
  }
}
```

**关键洞察：**因子列表揭示了可用的认证因子 —— 它们的抗钓鱼能力差异巨大：

- `webauthn`（FIDO2）—— 抗钓鱼
- `question`（安全问题）—— 极弱；存在 KBA 攻击
- `sms` / `call` —— 可被钓鱼（推送通知疲劳、SIM 卡交换）
- `push` —— 可通过 MFA 疲劳实施钓鱼
- `email` —— 攻击者若能读取邮箱即可钓鱼
- `totp` —— 可通过 AiTM 钓鱼

---

## 密码喷洒（结合 Okta 特有的锁定纪律）

### 锁定策略

Okta 默认：**10 次登录失败 → 锁定**（可按组织配置）。部分组织配置得更严格（3 次失败）。

纪律：

- 每个用户在每次评估项目中一生最多尝试 ≤2 次（比 Entra 中的 1 次更保守，因为 Okta 的锁定有时只有 3 次失败）
- 在原子状态文件中按用户记录
- 一旦出现首个有效命中，或 LOCKED 比例超过阈值，就立即停止

### 喷洒端点

```bash
# Same /api/v1/authn — see authentication flow above
```

### 需要关注的状态码

| 响应                                | 含义                                              |
| ----------------------------------- | ------------------------------------------------- |
| `200 status=MFA_REQUIRED`           | **密码有效** —— MFA 质询等待中                    |
| `200 status=SUCCESS + sessionToken` | 完整认证（仅当该用户不要求 MFA 时）               |
| `200 status=PASSWORD_EXPIRED`       | **密码有效**，但用户必须修改密码                  |
| `200 status=LOCKED_OUT`             | 账号已锁定（原本就锁定，或由我们造成）            |
| `401 E0000004`                      | 认证失败（用户不存在或密码错误 —— Okta 统一处理） |
| `401 E0000119`                      | 用户已锁定                                        |
| `429`                               | 触发速率限制                                      |

---

## 推送通知疲劳（MFA 轰炸）

如果已获得有效密码且 `push` 因子可用，经典攻击是：不断轰炸推送因子，直到用户因疲劳而点击接受。

⚠ **在大多数红队评估项目中属于范围外**（这算社会工程 / 钓鱼 —— 例如某次已授权评估明确把钓鱼列为 OOS）。记录该攻击向量的存在即可，没有明确书面同意不要执行。

### 仅检测检查（目标是否允许？）

```bash
# Initiate factor verification
curl -sk -X POST "https://<tenant>.okta.com/api/v1/authn/factors/<factor_id>/verify" \
  -H "Content-Type: application/json" \
  -d '{"stateToken":"<from_authn>"}'

# A real test would loop this — DON'T do that without explicit OK
```

---

## OIDC redirect_uri 篡改

Okta OIDC 应用通常有一份允许的 `redirect_uri` 值列表。常见配置错误：

```bash
# Get the app's authorize endpoint
curl -sk "https://<tenant>.okta.com/.well-known/openid-configuration" | python3 -m json.tool

# Test redirect_uri injection
for ruri in \
    "https://attacker.example.com/" \
    "https://target.com.attacker.com/" \
    "https://target.com@attacker.com/" \
    "https://target.com#@attacker.com/" \
    "https://target.com\\@attacker.com/" \
    "//attacker.com/" \
    "https://target.com/cb?next=https://attacker.com/"; do
  code=$(curl -sk -o /dev/null -w "%{http_code}" \
    "https://<tenant>.okta.com/oauth2/v1/authorize?client_id=<client>&response_type=code&scope=openid&redirect_uri=$(python3 -c "import urllib.parse;print(urllib.parse.quote('$ruri'))")")
  echo "  $ruri → $code"
done
# Any 302 with the attacker URL in Location header = open redirect → auth-code theft chain
```

---

## SAML SP 配置错误检查（按应用）

每个 Okta SAML 应用都有自己的 SP 元数据：

```bash
# Iterate known app IDs (find via the org's app list — usually in JS bundles or initial login redirects)
curl -sk "https://<tenant>.okta.com/app/<app_id>/sso/saml/metadata"

# Look for:
#   AuthnRequestsSigned="false"  ← see hunt-saml for XSW
#   WantAssertionsSigned="false" ← assertion-replay possible
#   <NameIDFormat>...emailAddress</NameIDFormat>
```

---

## Okta 管理 API（凭据失陷后）

如果已获得有效凭据 + 完成 MFA 的令牌：

```bash
# Get session token
curl -sk -X POST "https://<tenant>.okta.com/api/v1/authn" \
  -d '{"username":"...","password":"..."}'
# → if SUCCESS, response has sessionToken

# Exchange for API token (admin only)
# Test admin endpoints (all require valid SSWS token):
curl -sk -H "Authorization: SSWS <token>" "https://<tenant>.okta.com/api/v1/users"
curl -sk -H "Authorization: SSWS <token>" "https://<tenant>.okta.com/api/v1/groups"
curl -sk -H "Authorization: SSWS <token>" "https://<tenant>.okta.com/api/v1/apps"
curl -sk -H "Authorization: SSWS <token>" "https://<tenant>.okta.com/api/v1/logs"      # audit log
```

---

## Okta 专用钓鱼套件（仅供参考 —— 非钓鱼评估项目属于 OOS）

- **EvilProxy** —— 能识别 Okta 的 AiTM 套件
- **Modlishka** —— 通用 AiTM
- **Evilginx2** —— 内置 Okta phishlet

记录其存在；没有明确的钓鱼授权范围不要部署。

---

## FastPass / Okta Verify 滥用

Okta FastPass 基于推送且绑定设备。绕过方式：

- 设备信任伪造（需要套件 + 端点失陷 —— 仅限内部）
- 推送疲劳（见上文）
- 钓鱼重定向到伪造的 FastPass 提示

---

## 常见 Okta 租户配置模式

| 指标                                                       | 配置                                 |
| ---------------------------------------------------------- | ------------------------------------ |
| `<tenant>.okta.com/api/v1/iam/orgs` 返回 401（而不是 404） | API IAM 端点已启用 —— 管理接口攻击面 |
| `customize/sign-in` 页面可匿名访问                         | 租户品牌定制是公开的 —— 有用情报     |
| 多个 `*.okta.com` SAN 证书                                 | 多租户组织（较少见）                 |
| `oktapreview.com` 子域                                     | 预览/沙箱租户 —— 安全性通常更弱      |

---

## 工具

- **`OktaTerrify`**（github.com/silverhack/OktaTerrify）—— 失陷后的 Okta 设备信任 / FastPass 枚举。唯一可验证的公开 Okta 专用攻击工具；没有其他命名且仍在维护的 "okta-attacker"/"okta-toolkit" 工具可供验证 —— 应针对 `/api/v1/*` 编写特定评估项目的脚本，而不是引用未经核实的工具名称。

---

## 反模式

- **不要在 Okta 上使用 Entra 式的喷洒节奏** —— Okta 的反自动化机制调校不同；速率限制触发得更快
- **不要跳过因子枚举** —— 在尝试喷洒前了解因子列表，才能建立现实的威胁模型
- **不要假定 MFA 疲劳在范围内** —— 它属于社会工程；需要明确同意
- **不要把 `*.oktapreview.com` 与生产环境混淆** —— preview 是非生产租户，发现项的严重性不同

---

## 与相邻技能的衔接

- `m365-entra-attack` —— 处理 M365 场景的兄弟技能；心智模型相同
- `hunt-oauth` —— OIDC redirect_uri 篡改、state 攻击、PKCE 绕过
- `hunt-saml` —— 针对各应用 SAML SP 的 XSW / 签名剥离
- `hunt-mfa-bypass` —— 推送疲劳、OTP 暴力破解、重放
- `mid-engagement-ir-detection` —— Okta SOC 仪表盘很敏感；测试期间预计会触发缓解措施

---

## 反模式：2024 年及以后的 Okta 用户枚举

若干在 2022 年之前公开记录的技术（例如 `/api/v1/authn` 差异错误）已被加固。不要依赖过时知识 —— 在每次评估项目中按以下方式确认枚举向量是否仍然有效：

1. 测试 1 个已知存在的用户名（例如可访问的 `info@<domain>`）
2. 测试 1 个已知不存在的用户名
3. 逐字节比较响应内容与耗时

如果响应完全一致，说明该向量已被加固 —— 转向 OneDrive 等价方法或其他路径。

---

## 已公开披露案例 / CVE / 协同披露文章

以下是为本技能各项技术提供依据的权威公开参考。适用时在报告中引用它们，并在为新型 Okta 攻击链划定范围时把它们当作类比案例。

### 1. Okta + Sitel/Sykes —— LAPSUS$ 供应链入侵（2022 年 1 月，2022 年 3 月披露）

- 参考：<https://sec.okta.com/articles/2022/03/official-okta-statement-lapsus-claims/>, <https://www.okta.com/blog/company-and-culture/oktas-investigation-of-the-january-2022-compromise/>, <https://thehackernews.com/2022/03/new-report-on-okta-hack-reveals-entire.html>, <https://www.itpro.com/security/cyber-security/367236/leaked-mandiant-report-okta-breach-lapsus-operation>
- 流程：LAPSUS$ 攻陷了 Sitel（第三方支持子处理商，已收购 Sykes Enterprises）一名支持工程师的工作站。借助 Mimikatz 和托管在 GitHub 上的工具，在一个瘦客户端跳板主机上，他们于 2022 年 1 月 21 日访问 Okta 内部 "SuperUser" 支持工具约 25 分钟。最终范围：最初担心的 366 个客户租户中，有 2 个被访问。
- 根本原因：第三方支持提供商对客户租户拥有持久特权访问、隔离薄弱、域凭据存储在电子表格中、入站 VPN 账号未启用 MFA、上报延迟（Mandiant 报告 3 月 17 日，直到 LAPSUS$ 在推文中放出截图后的 3 月 22 日才公开披露）。
- 年份：2022。严重性：Critical（震动行业 —— 重置了 IdP 供应链的信任模型）。

### 2. Okta 客户支持 HAR 文件泄露（2023 年 9–10 月）

- 参考：<https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/>, <https://blog.cloudflare.com/how-cloudflare-mitigated-yet-another-okta-compromise/>, <https://www.beyondtrust.com/blog/entry/okta-support-unit-breach>, <https://www.bleepingcomputer.com/news/security/okta-breach-134-customers-exposed-in-october-support-system-hack/>
- 流程：Okta 支持员工在公司笔记本上登录了个人 Google 账户；Chrome 同步将已保存的支持服务账号凭据外泄到了失陷的个人设备上。威胁行为者用这些凭据于 2023 年 9 月 28 日至 10 月 17 日登录支持工单管理门户，下载客户为排障上传的 HAR 文件。HAR 文件包含实时会话 cookie/令牌 → 可对客户的 Okta 租户进行会话重放。134 个客户暴露，5 个客户的会话被劫持（BeyondTrust、Cloudflare、1Password 已公开披露）。
- 根本原因：服务账号凭据通过 Chrome 配置同步流入未托管的个人设备 + HAR 文件含有未经清洗的会话令牌且可被接受重放（支持令牌没有 IP/设备绑定）。
- 年份：2023。严重性：Critical。BeyondTrust 于 2023 年 10 月 2 日检测到并向 Okta 报告；Okta 直到 2023 年 10 月 19 日才公开承认。

### 3. Scattered Spider / Octo Tempest / UNC3944 —— Okta 租户社会工程行动（2022-2024，持续中）

- 参考：<https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a>, <https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection/>, <https://www.darkreading.com/cyberattacks-data-breaches/how-the-okta-cross-tenant-impersonation-attacks-succeeded>, <https://attack.mitre.org/groups/G1015/>
- 流程：该组织冒用员工身份（身份信息来自 LinkedIn 资料）致电 IT 服务台，请求重置 MFA 和密码，获得 Okta 初始立足点。随后提升为 Okta Super-Admin，配置由攻击者控制的第二个 IdP，启用入站联合与账号关联，把攻击者 IdP 的 NameID 修改为匹配目标用户，从而在不知道凭据的情况下冒充租户内任意 Okta 用户。该手法用于 MGM 与 Caesars 攻击（2023 年 9 月，损失 $100M+），并在 2023 年 7–8 月的行动中确认影响 4 个以上 Okta 客户。
- 根本原因：服务台作为信任锚却没有任何带外验证 + Okta 入站联合功能允许攻击者控制的 IdP 签发任意 NameID 断言并被当作真实身份接受。
- 年份：2023 年起。严重性：Critical。CISA/FBI 联合公告 AA23-320A。

### 4. Okta 跨源认证凭据填充（2024 年 4–5 月）

- 参考：<https://sec.okta.com/articles/2024/05/detecting-cross-origin-authentication-credential-stuffing-attacks/>, <https://thehackernews.com/2024/05/okta-warns-of-credential-stuffing.html>, <https://arcticwolf.com/resources/blog/okta-cross-origin-authentication-feature-customer-identity-cloud-targeted-credential-stuffing-attacks/>
- 流程：Customer Identity Cloud（源自 Auth0）的跨源认证端点静默接受来自未注册源的凭据填充。观察期为 2024 年 4 月 15 日至 5 月。租户日志信号：`fcoa`（失败的跨源认证）、`scoa`（成功的跨源认证）、`pwd_leak`（命中已泄露密码）。
- 根本原因：跨源认证默认对所有租户开放，认证 API 边缘未强制执行源允许列表；凭据填充限流按端点而非按租户应用。
- 年份：2024。严重性：High（通过重用凭据造成大规模 ATO）。

### 5. CVE-2024-0981 —— Okta AD/LDAP DelAuth bcrypt 缓存键认证绕过（2024 年 10 月）

- 参考：<https://trust.okta.com/security-advisories/okta-ad-ldap-delegated-authentication-username/>, <https://www.theregister.com/2024/11/04/why_the_long_name_okta/>, <https://www.nodejs-security.com/blog/okta-bcrypt-security-incident-bun-nodejs>
- 流程：Okta 缓存的 AD/LDAP DelAuth 结果以 `bcrypt(userId + username + password)` 为键。Bcrypt 会静默截断 72 字节之后的输入。当用户名长度 ≥ 52 字符时，密码字节落到 72 字节边界之外 → 缓存键退化为与密码无关。若该用户此前成功登录过（缓存已填充）、AD/LDAP 代理不可达且 MFA 已禁用 → 任意密码都能通过认证。
- 根本原因：把 bcrypt 当作通用哈希使用却未考虑该算法 72 字节的输入限制 + 缓存回退路径反转了安全模型（信任缓存而非实时认证）。
- 年份：2024。严重性：High。该缺陷于 2024 年 7 月 23 日引入，2024 年 10 月 30 日内部发现并修复（暴露窗口约 3 个月）。

### 6. Okta Verify iOS 推送响应绕过（CVE-2024-10327，2024 年 10 月披露）

- 参考：<https://trust.okta.com/security-advisories/okta-verify-for-ios-cve-2024-10327/>
- 流程：Okta Verify iOS 9.25.1-beta / 9.27.0 的 iOS ContextExtension 推送操作处理器存在缺陷。在锁屏长按 / 下拉横幅 / Apple Watch 回复路径中，"Yes, it's me" 与 "No, it's not me" 两个按钮都会返回相同的接受认证响应。因推送疲劳而明确点击了 "No" 的用户，其认证仍然被批准。
- 根本原因：两个通知响应操作处理器连接到同一个后端确认路径 —— UX 层面的拒绝没有作为后端拒绝传播。
- 年份：2024。严重性：High（在用户不知情的情况下击败了针对推送疲劳 / Scattered-Spider 式推送轰炸的最后一道防线）。

### 7. Varonis 威胁实验室 —— "CrossTalk" + "Secret Agent" Okta 滥用（2023 年 1 月）

- 参考：<https://www.varonis.com/blog/okta-attack-vectors>
- 流程：(a) CrossTalk：任何 Okta 租户管理员（包括免费开发者租户）都可以签发 SMS / 邮件模板并投递到*任意*邮箱/手机号 —— 通过合法 Okta 邮件基础设施发送（能通过 okta.com 的 SPF/DKIM/DMARC）。用于发起源自可信发件人的跨租户钓鱼。(b) Secret Agent：本地部署的 Okta AD 代理同步服务器上存储的 SSWS 令牌可从磁盘解密；持有者可以注册流氓 AD 代理，从而拦截整个组织的 DelAuth 明文凭据。
- 根本原因：(a) 出站通知 API 未强制租户边界内的发件人身份。(b) 代理 SSWS 引导密钥以可恢复形式存于磁盘；新代理注册不要求管理员副签。
- 年份：2023。严重性：两项均为 High。由 Okta 披露并修复。

### 8. 通过窃密恶意软件窃取 Okta 管理控制台会话 cookie（2022-2024，持续类）

- 参考：<https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection/>, <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a>, <https://www.beyondtrust.com/blog/entry/okta-support-unit-breach>
- 流程：一类攻击 —— 公司端点上的窃密恶意软件（Lumma、RedLine、Raccoon、StealC）外带 `<tenant>.okta.com` 与 `<tenant>-admin.okta.com` 的 `sid` cookie。Okta 会话没有 IP 绑定或设备绑定，攻击者便可从住宅代理重放该 cookie，获得用户的完整会话（若受害者为管理员则包括管理权限）—— 完全绕过 MFA（因为该会话已完成 MFA）。这既是 2023 年 10 月 HAR 文件事件的基础，也是多数 Scattered Spider 入侵背后的关键。
- 根本原因：在强制 DPoP / Device Bound Session Cookies / 非对称会话密钥之前，Okta 会话 cookie 是持有者令牌（bearer token）—— 谁拿到 cookie 谁就是该用户。
- 年份：2022-2024（持续类）。严重性：管理员会话被窃取时评为 Critical。

### 给漏洞挖掘者的要点

- 2022 年的 LAPSUS$、2023 年的 HAR 文件以及 2023 年的 Scattered Spider 行动共享一个模式：**攻击很少命中 Okta 的产品代码 —— 它命中 Okta 周围的信任关系**（第三方支持、服务台验证、客户上传的产物、联邦 IdP）。侦察应优先测绘这些信任边。
- CVE-2024-0981（bcrypt 72 字节截断）是少见的纯产品级 Okta CVE —— 大多数已披露的 Okta 缺陷属于配置或运营层面。
- 推送疲劳不只是社会工程 —— Okta Verify iOS 缺陷表明平台本身也可能静默批准已拒绝的推送。2024 年及以后，把任何 Okta 推送因子都视为可绕过。
- 对红队划定范围而言：HAR 文件重放、入站联邦 IdP 注入和窃密 cookie 重放是野外观察到的收益最高的三种侦察后原语。

---

## 相关技能与利用链

- **`hunt-subdomain`** —— Okta 租户命名模式（`<org>.okta.com`、`<org>.oktapreview.com`、`<org>-admin.okta.com`）经常包含孤儿/开发租户。利用链原语：通过 `/.well-known/okta-organization` 发现 Okta 租户 → 枚举 `<org>-dev`、`<org>-uat`、`<org>-test` 子域 → `hunt-subdomain` 识别孤儿租户 → 认领被弃用的租户 → SSO 接管（合法 `<org>` 用户被重定向经过失陷 IdP，进而访问任何联邦到该开发租户的应用）。
- **`m365-entra-attack`** —— 混合组织中 M365 以 Okta 作为 IdP 很常见。利用链原语：`okta-attack` 的用户枚举 + 喷洒在 Okta 租户上成功 → Okta 联邦到 Entra → 由失陷的 Okta 用户签发 SAML 断言 → 无需直接接触 `login.microsoftonline.com` 即可获得完整 M365 访问权限（在许多配置下绕过 Entra 条件访问）。
- **`hunt-saml`** —— Okta 向每个联邦的下游应用签发 SAML 断言。利用链原语：捕获 Okta 管理员或开发者凭据 → 在 Okta 管理中铸造任意 SAML 断言 → 甚至不需要 `hunt-saml` 的 XSW 或签名操纵 —— 合法签名的断言即可在每个联邦应用（Salesforce、Workday、AWS、GitHub、M365）上任意冒充。
- **`hunt-mfa-bypass`** —— Okta 支持多种因子，强制执行程度各不相同。利用链原语：喷洒 Okta 密码 → MFA 质询 → `hunt-mfa-bypass` 因子降级（推送疲劳、SMS 回退、语音回退、安全问题回退）→ 绕过并取得已认证会话。
- **`triage-validation`** —— Okta 发现项可能影响很大，但需要通过 7-Question Gate 检验所捕获的产物（令牌、授权码、因子）是否真能带来有意义的访问权限。利用链原语：已验证的 Okta 原语 → `triage-validation` 确认访问平面 → `redteam-report-template`，并明确写出联邦应用的爆炸半径。
