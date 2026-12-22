---
name: hunt-auth-bypass
description: Hunting skill for auth bypass vulnerabilities. Built from 12 public disclosures (5 cited report URLs) across SAML XSW / parser-differential (GitHub Enterprise CVE-2025-25291/25292), SAML signature stripping (Uber, Rocket.Chat, samlify CVE-2025-47949), SAML domain enforcement bypass via control characters (HackerOne 2024), partner-portal cross-IdP assertion reuse (Slack), WordPress XMLRPC bypassing SSO (Uber), JWT alg-confusion HS256/RS256 (Jitsi), JWT signature-validation skip (Linktree, Newspack), and token-audience confusion (Argo CD CVE-2023-22482). For standalone JWT signature/crypto forging (alg:none, key confusion, kid/jku) see hunt-jwt-crypto; this skill covers JWT only inside SSO/SAML/token-trust bypass chains. SAML assertion-layer attacks (XSW, comment injection, signature stripping, XXE-in-assertion) are owned by hunt-saml; this skill owns the broader cross-protocol auth-bypass taxonomy. Use when hunting auth bypass — see the Legacy-Protocol Matrix for branded-UI vs legacy-endpoint patterns.
sources: github, hackerone_public, github_security_lab, projectdiscovery_research
report_count: 5
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-auth-bypass/SKILL.md](../../../../skills/hunt-auth-bypass/SKILL.md)

## 皇冠明珠目标

认证绕过始终是漏洞赏金中报酬最高的漏洞类别之一，因为它直接违反了最基础的安全控制。高价值目标包括：

- 企业 SaaS 公司的 **SSO/SAML 实现**（Slack、Okta、OneLogin 集成）：赏金经常在 $5K–$25K+ 区间
- **管理面板与合作伙伴/内部门户**：按子域划分的管理界面，如 `partners.shopify.com`、`admin.company.com`
- **第三方认证插件集成**：WordPress 插件（OneLogin、WP-SAML-Auth）、Drupal SSO 模块，以及任何使用可插拔认证的 CMS
- WordPress 上的 **XMLRPC 端点**：常被遗忘，可完全绕过标准 WP 认证流程
- **OAuth 回调流程**：state 参数处理不当、redirect_uri 不匹配
- **API 认证层**：尤其是事后才补上认证的地方

**资产优先级：** 与大量用户群体相连的联合身份（SAML、OAuth、OIDC）目标。合作伙伴/经销商门户尤其诱人，因为它们通常拥有更高权限，且受到的安全审查比主产品少。

---

### SSH 证书颁发机构信任伪造（Git 托管 / 企业平台）

当组织或实例注册了 SSH 证书颁发机构时，证书的 `principals` 可能未在服务端绑定到请求者身份——成员可以签发一张声称是其他用户 principal 的证书，并以该用户身份通过认证（例如仅凭 URL 就修改其他用户的资源）。在 Git 托管目标上把 SSH-CA 信任加入认证面列表；这类问题较冷门且特定于平台。已披露：reports/1901040。

## 攻击面信号

**要挖掘的 URL 模式：**

```
/xmlrpc.php
/wp-login.php
/saml/
/sso/
/auth/saml/callback
/oauth/callback
/partners.*
/admin.*
/?wc-api=
/api/v*/auth
/login?redirect=
/accounts/login
```

**表明 SSO 的响应头：**

```
X-Frame-Options: SAMEORIGIN (common on SSO portals)
Set-Cookie: SAMLResponse=
Location: https://idp.company.com/saml
WWW-Authenticate: Bearer realm="partners"
```

**表明联合认证的 JS 模式：**

```javascript
// Look for in page source
samlRequest
RelayState
SAMLResponse
onelogin
shibboleth
okta
passport.js authenticate
```

**技术栈信号：**

- WordPress + 任何 SSO 插件 → 单独检查 XMLRPC
- Shopify Partner API 暴露 → 跨租户权限提升风险
- 任何宣称“已启用 SSO”或“使用 [Enterprise IdP] 登录”的应用
- 管理/合作伙伴使用独立子域，却与主域共享会话 cookie
- 使用 `SimpleSAMLphp`、`ruby-saml`、`python-saml` 的应用

**Burp 被动扫描触发器：**

- 任何 POST 请求体中出现 `SAMLResponse`
- 响应中出现 `openid_connect` 或 `id_token`
- Cookie 域设置为 `.company.com`（通配符）

---

## 逐步漏洞挖掘方法论

1. **梳理所有认证入口**
   - 对目标进行爬取，找出每个登录面：主登录、管理登录、API 登录、合作伙伴门户、移动端 API 端点
   - 检查 `robots.txt`、JS 文件以及 Wayback Machine，寻找像 `/xmlrpc.php` 这样被遗忘的端点

2. **识别每个入口的认证机制**
   - 是基于表单、SAML、OAuth、API key 还是会话令牌？
   - 对于 WordPress：即使主登录受 SSO 保护，也始终探测 `/xmlrpc.php`

3. **独立于 SSO 测试 XMLRPC**
   - 如果站点使用 SSO（例如 OneLogin），手动向 `/xmlrpc.php` 发送 POST 请求
   - XMLRPC 使用 WordPress 原生凭据，而非 SSO——先用 `system.listMethods` 测试，再用 `wp.getUsersBlogs`

4. **枚举 SAML 实现**
   - 通过 Burp 捕获一个有效的 SAMLResponse
   - 解码 Base64 payload，检查 XML
   - 测试签名剥离、注释注入和 XML 包装攻击
   - 测试 SP 是否根本不校验签名（发送未签名的断言）

5. **测试跨门户的会话/令牌复用**
   - 登录类似 `partners.shopify.com` 的门户
   - 尝试将签发的令牌/cookie 用于主管理门户
   - 寻找共享的 cookie 域、共享的 JWT 密钥，或可跨上下文工作的 API 令牌

6. **Fuzz 认证参数**
   - 空/空密码、`password[]=array`、用户名字段中的 SQL
   - 在 staging 子域尝试 `admin`/`admin`、`test`/`test`
   - 修改 JWT 中的 `role`、`is_admin`、`user_type`（none 算法、弱密钥）

7. **检查 redirect 与 state 参数**
   - 从 OAuth 中移除 `state` 会不会破坏什么？
   - 能否把 `redirect_uri` 改为开放重定向目标？
   - SAML 中的 `RelayState` 是否被校验？

8. **通过提升权限验证影响**
   - 不要止步于登录——证明你能访问管理功能、其他用户的数据或敏感配置
   - 截图记录你能执行的最高权限操作

---

## 遗留协议矩阵（在任何自定义品牌登录上优先探测这些）

当目标拥有自定义品牌的登录界面（例如 `customlogin.aspx`、`/auth/signin`、`/account/login`）时，**始终用原生凭据并行探测平台的遗留协议端点**。这些端点常常比自定义界面的防护更长久，并且接受原生凭据却没有速率限制、没有 MFA 挑战、没有 CAPTCHA、没有反自动化。这是将 WordPress XMLRPC 模式推广到 CMS / 门户 / 框架技术栈的做法。

| 目标技术                           | 要探测的遗留端点                                                                        | 原生凭据绕过面                                                                                                           |
| ---------------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| **WordPress**                      | `/xmlrpc.php`（`system.listMethods`、`wp.getUsersBlogs`、`system.multicall`）           | 原生 WP 用户名/密码；绕过 `/wp-login.php` 上的 SSO、MFA、IP 允许规则                                                     |
| **WordPress（REST）**              | `/?rest_route=/wp/v2/users`、`/wp-json/wp/v2/users`                                     | 即使登录页已加固，仍可匿名枚举用户                                                                                       |
| **SharePoint（任意版本）**         | `/_vti_bin/Authentication.asmx`（`Mode` + `Login` SOAP 操作）                           | 原生 Forms-auth 凭据；返回 FedAuth cookie；在 SP2013 场中观察到此端点无速率限制——**这是 WP XMLRPC 绕过的典型 SP 等价物** |
| **SharePoint 遗留**                | `/_vti_bin/_vti_aut/author.dll`、`/_vti_bin/_vti_adm/admin.dll`、`/_vti_bin/owssvr.dll` | FrontPage RPC；有时仍然接在凭据校验器上                                                                                  |
| **SharePoint REST**                | `/_api/contextinfo`（POST）、`/_api/$metadata`                                          | 匿名签发 FormDigest；完整 API 面枚举                                                                                     |
| **Atlassian（Jira / Confluence）** | `/rest/auth/1/session`（basic-auth）、`/rest/api/2/myself`、遗留 `/rest/api/1.0/`       | 即使 UI 上强制 Atlassian Crowd / Atlassian Access SSO，`/rest/auth/1/session` 仍接受原生凭据                             |
| **Drupal**                         | `/jsonapi/`、`/user/login?_format=json`                                                 | 接受原生密码的 JSON POST 端点；独立于 SSO 中间件                                                                         |
| **Drupal（D7 遗留）**              | `/?q=user/login`、`/services/`、`/rest/`                                                | 具有独立认证的较旧 REST 模块                                                                                             |
| **Joomla**                         | `/administrator/index.php?option=com_login`、`/api/index.php/v1/users`                  | 独立于任何前台 SSO 的管理入口，接受原生 Joomla 凭据                                                                      |
| **Exchange / OWA**                 | `/EWS/Exchange.asmx`、`/Autodiscover/Autodiscover.xml`、`/Microsoft-Server-ActiveSync`  | NTLM / Basic；绕过 OWA UI 限制（MFA、IP 允许）。经典的 CVE-2020-0688 / CVE-2021-26855 攻击面                             |
| **Citrix NetScaler**               | `/vpn/index.html`、`/cgi/login`、`/nf/auth/doAuthentication.do`                         | 原生 AD 凭据；独立于 MFA 包装层                                                                                          |
| **F5 BIG-IP**                      | `/mgmt/tm/util/bash`、`/tmui/login.jsp`                                                 | 原生管理员凭据                                                                                                           |
| **通用 ASP.NET 应用**              | `*.asmx?WSDL`、`*.svc?WSDL`、`trace.axd`、`elmah.axd`、`.disco`                         | 找出每个 Web 服务；许多服务独立于 WebForms 登录接受凭据                                                                  |
| **Spring Boot**                    | `/actuator/*`、`/management/*`、`/api/v1/auth/login`、`/api/v1/swagger-ui`              | Actuator 端点有时可匿名枚举                                                                                              |
| **Jenkins**                        | `/jnlpJars/jenkins-cli.jar`、`/script`、`/manage`、`/computer/(master)/script`          | API 令牌 + 原生认证                                                                                                      |
| **GitLab**                         | `/api/v3/*`（已弃用但仍存在于旧安装中）、`/api/v4/users`、`/api/v4/projects`            | 作用域比 UI 会话更宽松的个人访问令牌                                                                                     |
| **TeamCity**                       | `/app/rest/users`、`/login.html?username=&password=`（GET 表单登录）                    | 原生管理员凭据                                                                                                           |
| **Apache Tomcat**                  | `/manager/html`、`/host-manager/html`、`/manager/text/list`                             | 独立于任何前端认证的原生 Tomcat realm 凭据                                                                               |
| **WebLogic**                       | `/console/login/LoginForm.jsp`、`/wls-wsat/*`                                           | 原生管理员                                                                                                               |
| **Oracle EBS / PeopleSoft**        | `/OA_HTML/AppsLogin`、`/psp/*/?cmd=login`                                               | 原生 ERP 凭据                                                                                                            |

**使用方法：**

1. 从响应头 + 路径识别技术栈（使用 `hunt-misc` 的攻击面信号）。
2. 找到上表中匹配的行。
3. 匿名探测遗留端点，确认其可达且不是 403/404。
4. 用合成凭据测试，确认它接受原生凭据格式并返回差异化响应（成功 vs 失败）。
5. 验证没有速率限制、没有锁定、没有 CAPTCHA——对同一用户突发发送 10 个请求，确认计时一致。
6. 根据到 ATO 的利用链，报告为 **Critical / High**：一个匿名 + 无限制的凭据暴力破解端点在漏洞赏金项目中始终是 Critical。

**来自一次授权评估项目的教训：** 某企业经销商门户运行在 SharePoint 2013 上，拥有自定义品牌的 `customlogin.aspx`。当时已加载 hunt-auth-bypass 技能，但本文档中还没有上面的矩阵——而且 WordPress XMLRPC 模式也没有关联到 SharePoint 的等价端点。`/_vti_bin/Authentication.asmx` 可被匿名访问，接受无限凭据尝试且没有速率限制和锁定，是该评估项目中影响最大的发现项。在第一遍就照此矩阵走一遍本可以立刻发现它。

---

## Payload 与检测模式

**XMLRPC 认证探测（绕过 SSO）：**

```bash
curl -s -X POST https://target.com/xmlrpc.php \
  -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?>
<methodCall>
  <methodName>system.listMethods</methodName>
  <params></params>
</methodCall>'

# If 200 with method list → XMLRPC is enabled, test auth:
curl -s -X POST https://target.com/xmlrpc.php \
  -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?>
<methodCall>
  <methodName>wp.getUsersBlogs</methodName>
  <params>
    <param><value><string>admin</string></value></param>
    <param><value><string>password</string></value></param>
  </params>
</methodCall>'
```

**SAML 签名剥离（发送未签名断言）：**

```python
import base64, re

# Decode captured SAMLResponse
saml_b64 = "BASE64_FROM_BURP"
saml_xml = base64.b64decode(saml_b64).decode()

# Strip the Signature element entirely
stripped = re.sub(r'<ds:Signature.*?</ds:Signature>', '', saml_xml, flags=re.DOTALL)

# Re-encode and submit
print(base64.b64encode(stripped.encode()).decode())
```

**SAML XML 注释注入（用户名混淆）：**

```xml
<!-- Original NameID -->
<NameID>attacker@evil.com</NameID>

<!-- Injected to confuse parser -->
<NameID>attacker@evil.com<!---->.victim@company.com</NameID>

<!-- Or namespace confusion -->
<NameID xmlns:evil="http://evil.com">victim@company.com</NameID>
```

**合作伙伴/跨门户令牌复用测试：**

```bash
# Get token from partner portal
TOKEN=$(curl -s -X POST https://partners.target.com/login \
  -d 'email=attacker@test.com&password=pass' \
  -c cookies.txt | grep -o 'token=[^;]*')

# Replay against admin portal
curl -s https://admin.target.com/dashboard \
  -H "Authorization: Bearer $TOKEN" \
  -H "Cookie: $TOKEN"
```

**JWT none 算法攻击：**

```python
import base64, json

header = base64.b64encode(json.dumps({"alg":"none","typ":"JWT"}).encode()).decode().rstrip('=')
payload = base64.b64encode(json.dumps({"user_id":1,"role":"admin","email":"victim@company.com"}).encode()).decode().rstrip('=')
token = f"{header}.{payload}."
print(token)
```

**用于认证绕过面的 Grep 模式：**

```bash
# Find XMLRPC in scope
grep -r "xmlrpc" scope_urls.txt

# Find SSO indicators in JS
grep -rE "(SAMLResponse|samlRequest|RelayState|onelogin|shibboleth)" *.js

# Find partner/admin subdomains
subfinder -d target.com | grep -E "(admin|partner|internal|sso|auth|login)"
```

---

## 常见根因

1. **SSO 在 UI 层完全绕过本地认证，但在 API 层没有**——开发者禁用了登录表单，却忘了 API 端点（`/xmlrpc.php`、REST API、移动端 API）拥有自己的认证处理器，仍然接受原生凭据。

2. **SAML 签名校验被跳过或设为可选**——库的默认设置通常不强制检查签名；开发者使用 `wantAssertionsSigned: false` 或未能正确配置 IdP 证书。

3. **不同信任级别之间共享会话基础设施**——合作伙伴门户和管理门户复用相同的会话 cookie 或 JWT 密钥，因为它们构建在同一个内部框架上，并假设应用层的访问控制已经足够。

4. **多租户架构中的信任继承**——在较低权限上下文（合作伙伴、经销商）中签发的令牌会在更高权限上下文中被接受，因为验证只检查签名有效性，而不检查签发上下文。

5. **插件/模块认证独立于应用认证**——每个处理认证的 WordPress 插件（联系表单、REST API 扩展、WooCommerce）都可能实现自己的认证处理器，与主站点的 SSO 不一致。

6. **XML 解析不一致**——不同的 XML 解析器（SP 与 IdP 使用的）对注释、命名空间和空白的处理不同，从而产生混淆攻击：签名内容与被解析评估的内容不一致。

---

## 绕过技术

| 防护                   | 绕过                                                                          |
| ---------------------- | ----------------------------------------------------------------------------- |
| 登录页强制 SSO         | 探测替代入口：XMLRPC、REST API、移动端 API、遗留端点                          |
| SAML 签名校验          | XML 注释注入、命名空间包装、签名包装（XSW）、完全移除签名                     |
| 管理门户的 IP 允许列表 | 如果合作伙伴门户共享认证后端，使用其令牌                                      |
| 登录速率限制           | XMLRPC 通过 `system.multicall` 允许凭据填充——单个请求中批量提交数百次认证尝试 |
| 登录表单上的 CSRF 令牌 | SAML 流程本来就是基于 POST 的跨源设计；`/saml/callback` 不需要 CSRF 令牌      |
| JWT 签名校验           | `alg: none`、密钥混淆（RS256 → HS256，把公钥当密钥）、暴力破解弱密钥          |
| 每个门户独立的会话存储 | 检查 cookie 域是否为 `.target.com`（通配符）——cookie 会在子域之间渗出         |
| 主登录上的 MFA         | 如果 SAML SP 不在断言层强制 MFA 并接受预认证断言，MFA 可以被跳过              |

**用于大规模认证绕过的 XMLRPC multicall：**

```xml
<methodCall>
  <methodName>system.multicall</methodName>
  <params><param><value><array><data>
    <value><struct>
      <member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>
      <member><name>params</name><value><array><data>
        <value><string>admin</string></value>
        <value><string>password1</string></value>
      </data></array></value></member>
    </struct></value>
    <!-- repeat for each credential pair -->
  </data></array></value></param></params>
</methodCall>
```

---

## Gate 0 验证

在编写任何报告之前，先回答这三个问题：

1. **攻击者现在能做什么？**
   必须是：以另一用户身份通过认证，或在没有有效凭据的情况下通过认证，或提升为管理员/特权角色。“部分信息泄露”不是认证绕过。

2. **受害者会失去什么？**
   必须指出具体资产：特定用户的账户接管、所有人管理功能的访问权、读取/修改其他租户数据的能力，或访问特权 API。没有影响的抽象“绕过安全控制”并不充分。

3. **能否从零开始 10 分钟内复现？**
   你必须能够：(a) 从全新的浏览器/会话开始，(b) 遵循你的精确步骤，并且 (c) 最终获得对受保护资源的已认证访问。如果复现需要你无法重现的特殊前提条件（特定受害者的活跃会话、特定时间窗口），报告还需要更多工作。

---

## 真实影响示例

**场景 1 —— 通过被遗忘的协议端点绕过 SSO 强制**
一家大型打车公司对所有基于 WordPress 的内部/公开资产强制使用 SSO（通过 OneLogin）。XMLRPC 端点（`/xmlrpc.php`）仍然活跃，并完全独立于 SSO 流程接受 WordPress 原生凭据。拥有任意有效 WP 原生凭据（通过凭据填充或先前泄露获得）的攻击者可以直接通过 XMLRPC 认证，绕过主登录表单上强制执行的 MFA、SSO 策略和 IP 限制。影响：完全以已认证身份访问该用户角色可用的所有 WordPress 功能，包括内容管理，可能还包括管理功能。

**场景 2 —— 因签名校验失败而伪造 SAML 断言**
某大型企业通信平台的 SAML SP 实现在特定边缘情况下未能正确校验断言签名。通过操纵捕获的 SAMLResponse 的 XML 结构（特别是通过注释注入或命名空间前缀攻击），攻击者可以修改 `NameID` 值，冒充组织中的任意用户——包括工作区管理员——而无需拥有该用户的凭据或私钥材料。影响：完全接管启用 SAML 的组织内任意用户账户；攻击者获得工作区中所有消息、文件和集成的访问权。

**场景 3 —— 通过共享认证后端实现跨门户权限提升**
某电商平台的合作伙伴/经销商门户签发的认证令牌，与商家管理门户由同一个后端服务校验。合作伙伴级别的账户（较低信任、面向外部）可以使用其签发的凭据或令牌直接对管理级 API 端点进行认证，绕过商家入职和权限分配流程。影响：恶意合作伙伴可以访问任意商家的管理面板、修改店铺配置、窃取客户 PII 和支付数据，或安装恶意脚本——波及数千个商家店面。

---

## 已公开披露报告引用（补充 +8 — 2016-2025）

以下真实且经过验证的漏洞赏金 / 协调披露案例扩展了本技能。涵盖 4 个 SAML 子类、4 个 JWT 子类、1 个遗留协议（XMLRPC）模式，以及 2 个合作伙伴门户跨域复用模式。

5. **GitHub Enterprise Server —— 通过解析器差异实现 SAML XSW（CVE-2025-25291/25292）**（[H1 #2579939](https://hackerone.com/reports/2579939) · [博客](https://github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials/)）
   - 子类：SAML 签名剥离 / XSW（解析器差异变体）
   - payload：已签名的 SAML 响应；注入同级 `<Assertion>`，使 REXML（签名检查器）和 Nokogiri（业务逻辑读取器）通过同一 XPath 解析到不同节点。签名对良性节点校验通过；SP 消费了攻击者控制的 `<NameID>admin@target</NameID>`
   - 根因：用于验证与消费的两个 XML 解析器对同一 XPath 返回不同元素
   - 年份：2025 —— GitHub Security Lab 赏金（项目最高类别，内部评为 Critical）

6. **GitHub Enterprise —— 加密断言上的 SAML 签名绕过（CVE-2024-4985）**（[H1 #2475347](https://hackerone.com/reports/2475347) · [ProjectDiscovery 公告](https://projectdiscovery.io/blog/github-enterprise-saml-authentication-bypass))
   - 子类：启用 encrypted-assertions 特性时的 SAML 签名剥离（XSW 家族）
   - payload：伪造带有攻击者控制断言的 SAML 响应；利用加密断言代码分支中不当的签名校验；配置任意用户，包括 `site_admin`
   - 根因：加密断言代码分支上的加密签名校验不当
   - 年份：2024 —— 赏金未披露，CVSS 10.0

7. **Uber —— `uchat.uberinternal.com` 上的 SAML 认证绕过**（[H1 #223014](https://hackerone.com/reports/223014)）
   - 子类：SAML 签名剥离 / 断言校验不当（OneLogin SP 侧）
   - payload：重放/修改带有伪造 `NameID` 的 SAML 断言；SP 未严格校验签名范围，因此接受攻击者控制的断言，授予内部聊天系统的 OneLogin SSO 会话
   - 根因：SP 实现上的 SAML 签名校验不当
   - 年份：2017 —— **$8,500**

8. **Uber —— 通过 WordPress XMLRPC 绕过 OneLogin SSO**（[H1 #138869](https://hackerone.com/reports/138869)）
   - 子类：WordPress XMLRPC 绕过 SSO（遗留认证路径未被闸控）——遗留协议矩阵的典型案例
   - payload：OneLogin 插件自动创建 WP 用户，密码为字面量 `@@@nopass@@@`。SSO 插件只拦截了 `wp-login.php`。用 `wp.getUsersBlogs` + 已知共享密码向 `xmlrpc.php` 发送 POST → 以任意此前经 SSO 认证的用户身份通过认证
   - 根因：SSO 强制只应用于一个认证面（wp-login），但遗留 XML-RPC 路径保留了密码认证且共享密码可猜测
   - 年份：2016 —— **$7,000**

9. **Slack —— SAML “confused-deputy” 断言复用**（[详细分析](http://blog.intothesymmetry.com/2017/10/slack-saml-authentication-bypass.html)）
   - 子类：合作伙伴门户 / 跨 IdP 断言复用（未校验 audience 限制）
   - payload：取一个旧的已过期、由 GitHub 签名的 SAML 断言（不同 audience、不同 subject）→ 提交给 Slack ACS → Slack 以断言中的用户名登录攻击者
   - 根因：没有 audience 限制也没有新鲜度检查；信任跨 IdP 延伸
   - 年份：2017 —— **$3,000**

10. **HackerOne —— 通过控制字符绕过 SAML 注册域强制**（[H1 #2101076](https://hackerone.com/reports/2101076)）
    - 子类：合作伙伴门户 / 通过 Unicode 控制字符绕过 SAML 域绑定
    - payload：在强制 SAML 的组织注册新用户；在邮箱末尾附加控制字符（例如 `\r`、`\x00`）→ 域比较被规范化掉，注册继续 → 未授权访问该组织
    - 根因：域检查与身份写入之间的 Unicode/控制字符规范化不一致
    - 年份：2024 —— 获得赏金（金额未披露）

11. **8x8 / Jitsi-Meet —— JWT 算法混淆（非对称验证器接受对称算法）**（[H1 #1210502](https://hackerone.com/reports/1210502)）
    - 子类：JWT 算法混淆（RS256 → HS256，把公钥当作 HMAC 密钥）
    - payload：服务器发布 RS256 验证公钥。发送一个 header 为 `{"alg":"HS256"}`、用该公钥作为 HMAC 密钥签名的令牌 → Prosody 模块校验通过，允许攻击者进入已认证/主持人房间
    - 根因：验证器未强制 `alg=RS256`；允许使用公钥作为共享密钥的对称算法
    - 年份：2021 —— 赏金未披露

12. **Argo CD（Internet Bug Bounty）—— 未校验 JWT audience 声明（CVE-2023-22482）**（[H1 #1889161](https://hackerone.com/reports/1889161)）
    - 子类：令牌作用域 / audience 检查只在签发时而非使用时进行（跨 audience 令牌混淆）
    - payload：获取任意由集群 OIDC 签发者签名、但签发用于不同 `aud`（例如 `kubernetes`）的 RS256 签名令牌 → 作为 bearer 提交给 Argo CD API → API 将其视为有效，因为它接受签发者的签名而跳过了 `aud` 强制
    - 根因：未强制 `aud` 声明；签名信任跨 audience 延伸
    - 年份：2023 —— 通过 IBB 获得 **$2,400**

---

## Duende BFF —— 令牌混淆与会话固定（2024-2026 攻击面）

Duende BFF 部署暴露了两类不同的认证绕过家族，超出 `hunt-csrf` 已覆盖的 CSRF 角度。两者都是有文档记载的架构现实，而非独角兽级 CVE。

### 攻击类别 1 —— YARP `UserOrClient` / `UserOrNone` 权限提升

`Duende.BFF.Yarp` 通过 `WithAccessToken(TokenType.X)` 元数据将访问令牌附加到代理路由上。**错误配置模式**：开发者把一条路由标记为 `UserOrClient`（如果已登录则使用用户令牌，否则回退到*客户端凭据*令牌），原本打算用于“公共目录”端点。客户端凭据（M2M）令牌往往拥有比任何用户令牌更宽的作用域（`api.admin`、`internal.read`）。**未认证**攻击者访问该路由时，请求会带着**附加的服务账户令牌**代理到下游 API——当下游信任 bearer 时，这本身就是设计层面的权限提升。

**payload 形态：** 找出标记为 `TokenType.UserOrClient` 的 BFF 路由（可通过无会话时 401-vs-200 差异或泄露的 OpenAPI/NSwag 规范发现）。不带 cookie 访问它 → BFF 带着授予下游管理员作用域的 M2M 令牌转发。（[docs.duendesoftware.com/bff/fundamentals/apis/yarp](https://docs.duendesoftware.com/bff/fundamentals/apis/yarp/)）

**相邻的已确认 CVE：** `Duende.AccessTokenManagement.OpenIdConnect` 中的 **CVE-2024-51987** —— _“HTTP 客户端在刷新后使用了错误的令牌”_ —— 实质上是代理层同一家族的令牌混淆。中等严重性，2024 年修复。（[GHSA-...51987](https://github.com/advisories?query=duende)）

### 攻击类别 2 —— Cookie 域通配符 + 滑动过期 = 持久 ATO

当 BFF 会话 cookie 的 `Domain=.example.com`（开发者这样做是为了在 `app.` 和 `admin.` 之间共享登录）时，`__Host-` 前缀保护就被放弃了。任何同级子域——包括一个**已被接管**的子域（`legacy.example.com` 被 CNAME 到已下线弃用的 Heroku/S3）——都可以写入 `Set-Cookie: .AspNetCore.Cookies=<attacker_session>; Domain=.example.com`。受害者访问 `app.example.com` 时会携带攻击者的会话 = **会话固定 ATO**。

如果 `SlidingExpiration=true`（默认）并且 `ExpireTimeSpan` 较大（例如 8h），被窃取的 cookie 会保持有效，并随着攻击者定期调用 `/bff/user` 不断向前滑动。对 cookie 本身没有服务端 refresh-token 轮换检查——只有 OIDC 令牌（服务端）轮换。每个被盗 cookie 都有持久的 ATO 窗口。

**payload 形态：** 子域接管 → 写入带有 `Domain=.example.com` 的 BFF 会话 cookie → 受害者下次访问 `app.example.com` 时采用攻击者的会话。每 6h 用 cron-curl `GET /bff/user -H 'X-CSRF: 1' -b '.AspNetCore.Cookies=...'` 无限期保持会话存活。

**加固参考：** [docs.duendesoftware.com/bff/fundamentals/session/handlers](https://docs.duendesoftware.com/bff/fundamentals/session/handlers/)、[nestenius.se BFF cookie 指南](https://nestenius.se/net/bff-in-asp-net-core-3-the-bff-pattern-explained/)、[Langkemper 关于 `__Host-` 前缀](https://www.sjoerdlangkemper.nl/2017/02/09/cookie-prefixes/)。

### 攻击类别 3 —— `/bff/user` 声明泄露

`GET /bff/user` 以 JSON 数组形式返回活跃会话的**完整声明集**——`sub`、`sid`、`email`、`bff:session_expires_in`、`bff:session_state`、`bff:logout_url`，以及 OP 签发的每个自定义声明（部门、角色、内部员工 ID、租户 ID）。该端点仅由会话 cookie + `X-CSRF: 1` 把守。如果设置了 `AnonymousSessionResponse=Response200`，该端点还可作为会话探测（200 + 声明 vs 200 + `null`），可用作认证状态预言机。单独看是 Low/Medium 信息泄露；作为上述 YARP 令牌混淆类别的侦察很有价值。（[docs.duendesoftware.com/bff/fundamentals/session/management/user](https://docs.duendesoftware.com/bff/fundamentals/session/management/user/)）

### 证据强度与报告提示

不存在直接针对 Duende.BFF 的 CVE。这三个类别可通过真实世界的错误配置利用；相邻的 `Duende.AccessTokenManagement` 包中的 CVE-2024-51987 和 CVE-2025-26620 使令牌混淆成为一个已确认家族。**按利用链影响报告**（例如“低权限会话通过 UserOrClient 路由到达管理员作用域的下游 API” → Critical），而不是按 CVE 引用报告，因为该问题是设计层面的。

利用链的交叉引用：

- `hunt-csrf` —— 角色划分的反伪造类别（同一 BFF 面上的 CSRF 角度）。
- `hunt-subdomain` —— cookie 域攻击所需的原语。

---

## 函数级访问控制（授权失效）

认证绕过让你*进入*系统；**函数级访问控制**失效让已经通过认证的低权限用户能够触及 UI 从未提供给他的特权*函数*。这是 `hunt-idor`（对象级访问）在授权上的兄弟——每当你持有任意已认证会话时，两者都要测试。

**兄弟函数规则：** 如果某路径下 9 个端点都强制执行 auth/role 中间件，那么第 10 个没有执行的就是你的漏洞。管理路由家族是收益最高的观察点：

```
/api/admin/users   → has auth middleware
/api/admin/export  → often MISSING it
/api/admin/delete  → often MISSING it
/api/admin/reset   → often MISSING it
```

**要 grep 的反模式：**

```javascript
// Missing middleware on a sibling route
router.get('/admin/users',  authenticate, authorize('admin'), getUsers);
router.get('/admin/export', getExport);            // No middleware!

// Client-side role check only — server never re-checks
if (user.role === 'admin') showAdminButton();      // frontend gate
app.post('/api/admin/delete', deleteUser);         // no server-side check
```

**如何挖掘：** 枚举每个特权端点（admin/export/delete/reset/impersonate、GraphQL 管理查询），然后从*普通*已认证会话重放每个端点——以及在没有会话时再重放一次。返回 200（或与其兄弟端点返回的 403 形成差异）就是函数级访问控制失效。

**真实付费案例 —— HackerOne TrustHub：** `POST /graphql` 的 `TrustHubQuery` 操作没有授权检查——普通用户可以读取所有供应商的数据（CVSS 8.7，High）。对象级变体（例如 WebSocket `get_history` 接受任意 UUID 且不检查所有权）属于 `hunt-idor`。

---

## 受信任请求头认证绕过（header-spray 类别）

这是一个独立的高频类别，与上述 SSO/SAML/JWT 分类法不同：边缘*本应*剥离的内部信任请求头却没有剥离，因此携带它的外部请求会被视为预认证。方法是向整个基础设施喷洒一组候选请求头，然后 fuzz 身份值。有两个轴——仅头部只是测试的一半。

**要喷洒的请求头目录**（作用于任何未认证时返回 401/403 的端点）：

```
X-Forwarded-User / X-Forwarded-Email / X-Forwarded-Preferred-Username
X-Remote-User / X-Authenticated-User / X-User / X-User-Id / X-Uid
X-Customer-Id / X-Account-Id / X-Tenant-Id
X-Admin / X-Is-Admin / X-Role / X-Auth-Request-User
X-Consumer-Username / X-Consumer-Custom-Id        (Kong gateway)
X-WEBAUTH-USER                                    (reverse-proxy SSO)
```

**身份值 fuzzing**（第二个轴）：

- 你在项目自己账户的 UID / 用户名 / 邮箱——作为基线，证明该头部至少被认可
- 另一用户的 UID / 用户名 / 邮箱——跨用户读取（→ IDOR/ATO）
- 连续数字 ID（`1`、`2`、…）以及 `admin` / `administrator` / `root` / `0`
- 空值和通配符值——有些后端把 `*` 或空值当作超级用户

**为什么值得：** 应用层信任该头部，并假定代理已经剥离它，而剥离规则常常是按路由配置的——一条未剥离的路由就能让你以任意人身份通过认证。向*每个*主机和路由家族喷洒，它就成为一次常驻、可重复的扫描，而不是一次性的尝试。

**验证：** 用差异验证——同一请求带与不带该头部，把 401/403 翻转为 200 并返回*该身份*的数据。用两个身份（你的加另一个）确认，使其可证明是跨用户，而不仅仅是“某个头部改变了响应”。当它触及另一用户的数据或管理功能时为 Critical；否则为 High。

---

## 相关技能与利用链

- **`hunt-idor`** —— 没有对象级访问的认证绕过只是半个发现项；把它们配对。利用链原语：遗留 `/v1/users/{id}` 路由同时缺少认证中间件和所有权检查 = 通过直接替换 ID 实现未认证跨租户数据读取 → 从“我什么都不是”的起点转储完整 PII。
- **`hunt-ato`** —— 认证绕过原语为 ATO 漏斗提供输入。利用链原语：XMLRPC 接受原生凭据 + `wp.getUsersBlogs` 无速率限制 → 用 `hunt-misc` 侦察得到的泄露语料库进行凭据填充 → `system.multicall` 每请求批量 1000 对凭据 → 一对有效凭据 = 绕过 UI 强制执行的 SSO + MFA 的 ATO。
- **`hunt-sharepoint`** —— WordPress XMLRPC 模式的 SP 等价物就在这里。利用链原语：`/_vti_bin/Authentication.asmx` 可匿名访问 + 接受原生 Forms-auth 凭据 + 零速率限制 = 无限制的凭据暴力破解端点，绕过自定义品牌 `customlogin.aspx` 的防护 → FedAuth cookie → 完整 SharePoint 场访问。
- **`security-arsenal`** —— 当 JWT 校验是认证墙时，取出 JWT 攻击 payload 章节（alg=none、kid 路径穿越、JWK 注入、RS256→HS256 密钥混淆）；当 SP 接受未签名断言时，取出 SAML 签名剥离章节。
- **`triage-validation`** —— 在仅枚举用户名或仅泄露 401-vs-403 差异的“认证绕过”上宣称 Critical 之前，先运行 Pre-Severity Gate。仅用户名枚举且没有锁定放大效应，在 H1 上始终是 N/A 或 Informational。
