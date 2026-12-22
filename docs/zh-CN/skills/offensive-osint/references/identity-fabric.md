> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/identity-fabric.md](../../../../../skills/offensive-osint/references/identity-fabric.md)

# Identity Fabric —— 具体端点

> `offensive-osint` 技能的参考资料。原为单体 SKILL.md 的 §22（2026-05-02 重构以优化体积/加载效率）。

## 22. Identity Fabric —— 具体端点

方法论见配套的 `osint-methodology` 技能 §11。本文是 URL/payload 参考。

### 22.1 Microsoft Entra（Azure AD）

**OIDC 元数据 + 租户 GUID 提取：**

```
GET https://login.microsoftonline.com/{tenant-or-domain}/.well-known/openid-configuration
```

响应字段 `issuer` 包含租户 GUID。GUID 正则：

```regex
\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b
```

可检测性：低。

**getuserrealm.srf —— 托管与联合探测：**

```
GET https://login.microsoftonline.com/getuserrealm.srf?login=<probe-user>@<domain>
```

响应：带 `NameSpaceType` 字段（`Managed` / `Federated` / `Unknown`）的 JSON。联合模式下还包含 `FederationBrandName` 和 `AuthURL`（上游 IdP URL）。可检测性：低。

**Autodiscover v2：**

```
POST https://autodiscover-s.outlook.com/autodiscover/metadata/json/1
Body: {"Email": "<probe-user>@<domain>"}
```

返回该用户的协议端点；若存在则表示属于该租户。可检测性：低。

**Autodiscover IP 关联（被动确认 M365）：**

解析 `autodiscover.<domain>`，检查它是否落入 Microsoft Exchange Online 的 IP 段。即使 MX 被 Mimecast/Proofpoint/Barracuda 的入站过滤包裹、仅凭 MX 无法揭示底层邮件平台，这一方法也能生效。

```bash
dig +short A autodiscover.target.example
```

```powershell
Resolve-DnsName "autodiscover.$D" -Type A | Select Name,IPAddress
```

Microsoft Exchange Online IP（截断后的常见网段）：`40.96.0.0/13`、`52.96.0.0/14`、`13.107.6.152/31`、`13.107.18.10/31`、`40.99.0.0/16`、`40.104.0.0/15`、`52.98.0.0/15`。完整列表：[Office 365 URL 与 IP 地址范围](https://learn.microsoft.com/en-us/microsoft-365/enterprise/urls-and-ip-address-ranges)。

如果 `autodiscover.<domain>` 落入该网段 → 即使其他信号都没有，也可得出 `M365_CONFIRMED`。可检测性：低（被动 DNS）。

**GetCredentialType —— 用户枚举（仅深度模式）：**

```
POST https://login.microsoftonline.com/common/GetCredentialType
Content-Type: application/json
Body:
{
  "username": "<email>",
  "isOtherIdpSupported": true,
  "checkPhones": false,
  "isRemoteNGCSupported": true,
  "isCookieBannerShown": false,
  "isFidoSupported": true,
  "originalRequest": "",
  "country": "US",
  "forceotclogin": false,
  "isExternalFederationDisallowed": false,
  "isRemoteConnectSupported": false,
  "federationFlags": 0
}
```

响应字段 `IfExistsResult` 指示用户是否存在：`0` = 存在，`1` = 不存在，`5` = 存在于联合租户中。可检测性：中等（会在租户审计日志中记录）。每个租户最多尝试 20 次。

### 22.2 Okta

**组织 slug 推导：**从已发现的子域中的词干和根域词干开始。探测 `<slug>.okta.com` 和 `<slug>.oktapreview.com`。Slug 正则：

```regex
[a-z0-9][a-z0-9-]{1,40}\.okta(?:preview)?\.com
```

**OIDC 指纹识别：**

```
GET https://<slug>.okta.com/.well-known/openid-configuration
```

**/api/v1/authn 用户枚举（深度模式）：**

```
POST https://<slug>.okta.com/api/v1/authn
Content-Type: application/json
Body: {"username": "<email>", "password": "invalid_password_for_enum"}
```

响应可区分用户是否存在：

- `400` 且 `errorCode: E0000004` → 用户不存在（某些配置下也用于通用的密码错误）。
- `401` 且 `status: PASSWORD_WARN` / `LOCKED_OUT` / `MFA_REQUIRED` → 用户存在。
  可检测性：中等（每次尝试都会写入审计日志）。每个租户最多尝试 20 次。

### 22.3 ADFS

**被动指纹识别：**

```
GET https://{domain}/adfs/idpinitiatedsignon.aspx
```

返回 `200 OK` 且 HTML 中包含 `urn:com:microsoft:ADFS:` 引用即表明为 ADFS。版本字符串可在 HTML 资源引用中用 grep 找到。

**Mex 端点（深度模式）：**

```
GET https://{domain}/adfs/Services/Trust/mex
```

返回 SOAP 联合元数据，包括端点 URL、签名证书和支持的 claim 类型。

### 22.4 Google Workspace

**OIDC 发现：**

```
GET https://{domain}/.well-known/openid-configuration
```

托管在 Google Workspace 上的客户域名会暴露发现端点，其特征为 `issuer` URI（`https://accounts.google.com`）和 JWKS URI。MX 记录指向 `aspmx.l.google.com` 是佐证信号。

### 22.5 通用 OIDC（Keycloak / Auth0 / Ping / OneLogin / Duo）

**发现：**对每个存活的子域探测 `/.well-known/openid-configuration`。`issuer` 和 `authorization_endpoint` 字段的 URL 可为产品做指纹识别：

| 产品     | `issuer` 中的 URL 模式                                |
| -------- | ----------------------------------------------------- |
| Auth0    | `https://*.auth0.com`                                 |
| OneLogin | `https://*.onelogin.com`                              |
| Ping     | `https://*.pingone.com`, `https://*.pingidentity.com` |
| Duo      | `https://*.duosecurity.com`                           |
| Keycloak | URL 包含 `/realms/<realm>`                            |
| OneLogin | `https://*.onelogin.com`                              |

### 22.6 SAML 元数据

见 §16.6。

### 22.7 AWS 账户 ID 提取

**S3 桶区域响应头（被动）：**

```
HEAD https://<known-bucket>.s3.amazonaws.com/
```

响应包含 `x-amz-bucket-region`。将其与桶名熵值和已知模式交叉比对，以界定账户范围。

**ARN 正则（任何 JSON / HTML / JS 响应中）：**

```regex
arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:([0-9]{12}):
```

捕获组：12 位 AWS 账户 ID。

**`AccountId` 属性模式：**

```regex
(?i)["']?account[_\-]?id["']?\s*[:=]\s*["']([0-9]{12})["']
```

**Google OAuth client_id：**

```regex
\b\d{8,}-[a-z0-9]{10,40}\.apps\.googleusercontent\.com\b
```

**MSAL / Microsoft client_id（GUID 属性）：**

```regex
(?i)["']?client[_\-]?id["']?\s*[:=]\s*["']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']
```

**OAuth scope 提取：**

```regex
(?i)["']?scope["']?\s*[:=]\s*["']([^"']+)["']
```

### 22.8 Microsoft 365 深度枚举（Teams / SharePoint / OneDrive / OAuth）

**Teams 联合状态：**

```bash
# Resolve tenant first
curl -sk -m 10 "https://login.microsoftonline.com/${TARGET_DOMAIN}/.well-known/openid-configuration" | jq -r '.issuer'
# Federation API requires authenticated request from a federated tenant; presence of error pattern reveals fed status
curl -sk -m 10 "https://teams.microsoft.com/api/mt/emea/beta/users/<email>/externalsearchv3"
```

**SharePoint 子域探测：**

```bash
STEM=$(echo $TARGET_DOMAIN | cut -d. -f1)
for sub in "" "-my" "-admin"; do
  echo "=== ${STEM}${sub}.sharepoint.com ==="
  curl -sk -m 10 -I "https://${STEM}${sub}.sharepoint.com/" -w '%{http_code}\n'
done
```

**正确解读结果：**这些探测返回 `HTTP 200` 意味着**租户存在**（Microsoft 会提供一个通用的跳转到认证页的页面）—— 这**不**意味着匿名访问被授予该租户的内容。区分以下情况：

- 200 → 租户已开通（INFO）。
- 200 + 通过 dorks 发现的重定向到自定义匿名共享 URL（`/sites/<x>/Lists/<y>/AllItems.aspx?guestaccesstoken=...`）→ HIGH（数据暴露）。
- 401/403 → 租户存在但需要认证（INFO）。
- 404 / NXDOMAIN → 该词干下未开通租户（或使用了自定义名称 —— 检查证书透明度日志中已知的词干）。

PowerShell：

```powershell
$STEM = ($D -split '\.')[0]
foreach ($s in @("","-my","-admin")) {
  try {
    $r = Invoke-WebRequest -Uri "https://${STEM}${s}.sharepoint.com/" -Method Head -UseBasicParsing -TimeoutSec 10
    "${STEM}${s}.sharepoint.com -> HTTP $($r.StatusCode) (tenant exists)"
  } catch {
    $code = $_.Exception.Response.StatusCode.value__
    if ($code) { "${STEM}${s}.sharepoint.com -> HTTP $code" } else { "${STEM}${s}.sharepoint.com -> no host" }
  }
}
```

**OneDrive 个人站点探测**（针对已知邮箱 `alice@acme.com`）：

```bash
USER_TOKEN=$(echo "alice@acme.com" | tr '@.' '__')
STEM="acme"
curl -sk -m 10 -I "https://${STEM}-my.sharepoint.com/personal/${USER_TOKEN}/Documents/" -w '%{http_code}\n'
# 401 = exists; 404 = not provisioned
```

**在 JS 中发现 M365 OAuth client_id：**

```bash
curl -sk -m 10 "https://app.target.example/main.js" | \
  grep -oE 'clientId["'\''[:=]+ ?["'\'']?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
```

**设备码钓鱼目标检查**（在 OIDC 元数据中查找 `device_authorization_endpoint`）：

```bash
curl -sk -m 10 "https://login.microsoftonline.com/${TARGET_DOMAIN}/v2.0/.well-known/openid-configuration" | \
  jq '.device_authorization_endpoint'
```

若非空且租户未限制设备码：MEDIUM 发现项（设备码钓鱼可行）。

**需要检查的 Power Platform / Dynamics URL：**

- `*.crm.dynamics.com`（按区域：`crm`、`crm2`-`crm15`、`crm.dynamics.com`）。
- `*.api.crm.dynamics.com`（Web API）。
- `make.powerapps.com` / `flow.microsoft.com`（需要认证的仪表盘）。

**严重等级：**

- 发现 SharePoint/OneDrive 租户 → INFO（仅资产）。
- 匿名 SharePoint 匿名共享链接 → HIGH（数据暴露）。
- 租户启用了 `device_authorization_endpoint` → MEDIUM（运营风险）。
- 目标发布的多租户 OAuth 应用且具有宽泛的 Graph 权限范围 → HIGH。

### 22.9 GraphQL 字段建议枚举（introspection 被禁用时）

当标准 introspection 查询（§16.2）返回 `"errors":[{"message":"GraphQL introspection is disabled"}]` 时，回退到字段建议枚举。Apollo 和大多数 GraphQL 库默认启用 "did you mean" 建议。

**检测探测：**

```bash
curl -sk -m 10 -X POST "$T/graphql" \
  -H 'Content-Type: application/json' \
  -d '{"query":"{ __schema { types { name } } }"}' | jq -r '.errors[0].message'
# If "introspection disabled" → proceed.
```

**字段建议探测**（故意拼错字段名以触发建议）：

```bash
curl -sk -m 10 -X POST "$T/graphql" \
  -H 'Content-Type: application/json' \
  -d '{"query":"{ usre { id } }"}' | jq -r '.errors[].message'
# Expected: "Cannot query field \"usre\" on type \"Query\". Did you mean \"user\", \"users\", \"userById\"?"
```

遍历候选字段词表（使用 SecLists 的 `Discovery/Web-Content/graphql.txt` 或 `clairvoyance` 库的种子列表）。每条建议都会揭示真实的字段名。持续迭代直到不再出现新的建议。

**工具：**

- **Clairvoyance**（`pip install clairvoyance`）—— 自动化字段建议枚举器。`clairvoyance -w wordlist.txt -o schema.json https://target.example/graphql`。
- **GraphQL-Cop** —— 探测 introspection、批处理、深度限制、建议配置的审计工具。从源码安装（作者从未将其发布到 PyPI；PyPI 上的 `graphql-cop` 名称属于第三方且已被隔离）：`git clone https://github.com/dolevf/graphql-cop && python3 -m pip install -r graphql-cop/requirements.txt`，然后 `python3 graphql-cop/graphql-cop.py -t https://target.example/graphql`。
- **InQL**（Burp 扩展）—— 用于 GraphQL 端点分析的 Burp Suite 扩展。
- **GraphQL Voyager** —— 在 schema 重建完成后进行可视化。

**introspection 被禁用时的其他 GraphQL 技巧：**

- **基于别名的查询批处理**（速率限制 / 认证绕过攻击面）：

  ```json
  {
    "query": "{ a:user(id:1){name} b:user(id:2){name} c:user(id:3){name} ... }"
  }
  ```

  许多 API 是按请求而不是按别名限流的。每个请求测试 100+ 个别名。

- **查询深度限制绕过**（DoS / introspection 绕过）：

  ```json
  {
    "query": "{ user { friends { friends { friends { friends { id } } } } } }"
  }
  ```

  如果服务器允许任意深度 → DoS 攻击面；如果有深度限制但未剥离嵌套的 `__type`/`__schema` → 通过深度进行 introspection。

- **通过 WebSocket 枚举订阅：**

  ```bash
  wscat -c "wss://target.example/graphql" -s graphql-ws
  > {"type":"connection_init"}
  > {"id":"1","type":"start","payload":{"query":"subscription { __schema { types { name } } }"}}
  ```

- **批量查询绕过**（有些服务器即使第一批失败也会处理批中的所有查询）：
  ```json
  [
    {"query":"{ __schema { types { name } } }"},
    {"query":"{ user(id:1) { name } }"}
  ]
  ```

**严重等级：**

- 字段建议枚举成功（可恢复 50+ 个字段）→ MEDIUM `MISCONFIG`。
- 别名批处理未被限流 → MEDIUM（速率限制绕过攻击面）。
- 订阅端点未认证即暴露 → MEDIUM（常用于实时数据外带）。

---
