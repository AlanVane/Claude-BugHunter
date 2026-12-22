> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/probes-and-wordlists.md](../../../../../skills/offensive-osint/references/probes-and-wordlists.md)

# 探测路径与词表

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §16（于 2026-05-02 为提升体积/加载效率而重构）。

## 16. 预置词表与探测路径

可直接复制粘贴的工具库，相关处标注了严重等级。

### 16.1 Swagger / OpenAPI 发现 — 28 条路径

在每个存活的 webapp 上探测每条路径。使用 GET（若被限速则用 HEAD）。

```
swagger.json
swagger.yaml
swagger/v1/swagger.json
swagger/v2/swagger.json
swagger-ui.html
swagger-ui/
swagger-resources
api-docs
api-docs.json
api/swagger
api/swagger.json
api/swagger-ui.html
api/v1/swagger.json
api/v2/swagger.json
api/v3/api-docs
v2/api-docs
v3/api-docs
openapi.json
openapi.yaml
openapi/v1
openapi/v3
docs
redoc
rapidoc
api/docs
api/documentation
.well-known/openapi
```

**严重性：**
- 未经认证即可访问 Swagger/OpenAPI 规范 → **HIGH** `LEAKY_API_SPEC`（泄露完整端点枚举；常暴露未文档化的内部 API）。
- 需要认证但任意已认证用户均可访问 → MEDIUM（仍会披露内部 API 攻击面）。

### 16.2 GraphQL 发现 — 13 条路径

```
graphql
graphiql
api/graphql
v1/graphql
v2/graphql
query
api/query
gql
altair
playground
subscriptions
graphql/console
api/v1/graphql
```

**标准 introspection POST 请求体：**
```json
{
  "operationName": "IntrospectionQuery",
  "query": "query IntrospectionQuery { __schema { types { name kind fields { name type { name kind } } } queryType { name } mutationType { name } subscriptionType { name } } }"
}
```

**严重性：**
- 未经认证时 introspection 返回 schema → **HIGH** `OPEN_GRAPHQL_API`。
- 可利用字段建议进行枚举（服务器会对拼写错误的字段名返回 "did you mean"）→ **MEDIUM**（即使禁用 introspection 也可重新推导出部分 schema）。
- `/graphql` 接受批量查询（请求体为 `[...]`）→ MEDIUM（限速绕过面；通过混合批次实现认证绕过）。

UI 特征（严重性较低但仍可被发现）：
- HTML 响应包含 `graphiql`、`playground`、`apollo studio`、`altair` → 暴露 GraphiQL UI（常在生产环境被意外发布）。

### 16.3 高风险端口 — 35 个服务

对每个开放端口，按以下严重性与“攻击者为何关注”生成一个发现项。开放端口观测的来源：推荐从 Shodan InternetDB（免费，1 req/sec）开始。

| 端口 | 服务 | 严重性 | 为何重要 |
|---|---|---|---|
| 21 | FTP | HIGH | 常启用匿名读取；明文凭据。 |
| 22 | SSH | LOW | Banner 暴露版本；可暴力破解。 |
| 23 | Telnet | HIGH | 明文协议；绝不应暴露。 |
| 25 | SMTP | LOW | 开放中继风险；版本 banner。 |
| 53 | DNS | LOW | 递归 = DDoS 放大器；可伺机进行 AXFR。 |
| 80 | HTTP | INFO | 标准。 |
| 110 | POP3 | LOW | 未启用 STARTTLS 时为明文。 |
| 111 | rpcbind | MEDIUM | NFS 导出枚举。 |
| 135 | MS RPC | HIGH | 可通过 Impacket 枚举。 |
| 139 | NetBIOS-SSN | HIGH | 文件/打印机枚举。 |
| 143 | IMAP | LOW | 未启用 STARTTLS 时为明文。 |
| 161 | SNMP | HIGH | Community string 常为 `public`/`private`；可完整枚举设备。 |
| 389 | LDAP | HIGH | 匿名 bind = 完整目录导出。 |
| 443 | HTTPS | INFO | 标准。 |
| 445 | SMB | **CRITICAL** | EternalBlue、SMB relay、匿名共享。 |
| 465 | SMTPS | LOW | Banner。 |
| 514 | rsyslog | MEDIUM | 日志注入 / DoS。 |
| 587 | SMTP-MSA | LOW | Banner。 |
| 631 | IPP/CUPS | MEDIUM | 打印服务器枚举 / 旧版 CUPS 存在 RCE。 |
| 873 | rsync | HIGH | 模块常可列出；备份数据暴露。 |
| 1433 | MSSQL | HIGH | 暴力破解；xp_cmdshell。 |
| 1521 | Oracle TNS | HIGH | 暴力破解；SID 枚举。 |
| 2049 | NFS | HIGH | 全局可读的导出。 |
| 2375 | Docker API（未加密） | **CRITICAL** | 未经认证即可接管容器/主机。 |
| 2376 | Docker API（TLS） | HIGH | 存在证书校验绕过风险。 |
| 3000 | 常见开发服务 / Grafana | MEDIUM | 常为使用默认凭据的 Grafana / Express 开发服务。 |
| 3306 | MySQL | HIGH | 暴力破解；默认 `root:""`。 |
| 3389 | RDP | **CRITICAL** | BlueKeep / DejaBlue / NLA 绕过。 |
| 5432 | PostgreSQL | HIGH | 暴力破解；默认 `postgres:postgres`。 |
| 5601 | Kibana | HIGH | 常无认证；可转向 Elasticsearch。 |
| 5900 | VNC | HIGH | 常无认证或弱密码。 |
| 5984 | CouchDB | HIGH | 默认无认证；admin party。 |
| 6379 | Redis | **CRITICAL** | 默认无认证；写入 `authorized_keys` 以获取 SSH。 |
| 7001 | WebLogic | HIGH | CVE 频发（CVE-2020-14882 等）。 |
| 8000 | 常见开发服务 | MEDIUM | Django、常见开发服务器。 |
| 8080 | HTTP-alt | MEDIUM | Tomcat、Jenkins、常见代理。 |
| 8443 | HTTPS-alt | MEDIUM | 同 8080。 |
| 8888 | 常见开发服务 / Jupyter | HIGH | Jupyter 常暴露交互式 shell。 |
| 9090 | Cockpit / Prometheus | HIGH | 服务器管理 UI / 指标抓取。 |
| 9200 | Elasticsearch | **CRITICAL** | 通常无认证。 |
| 9300 | Elasticsearch transport | HIGH | 集群加入 + RCE。 |
| 11211 | memcached | MEDIUM | UDP DDoS 放大器；数据导出。 |
| 27017 | MongoDB | **CRITICAL** | 默认无认证。 |
| 50070 | Hadoop NameNode | HIGH | HDFS 浏览。 |

当 Shodan InternetDB 针对某个端口返回 `vulns[]` 时，将发现项严重性提升一档，并在证据中包含 CVE 列表。

### 16.4 缺失的安全响应头 — 6 个发现项

对每个存活的 webapp 审计响应头。以下每个缺失的响应头 = 一个发现项。

| 响应头 | 严重性（默认） | 严重性（敏感路径） | 说明 |
|---|---|---|---|
| `Strict-Transport-Security` | MEDIUM | **HIGH** | 敏感路径：`/login`、`/signin`、`/sso`、`/admin`、`/auth`。 |
| `Content-Security-Policy` | MEDIUM | MEDIUM | 失去 XSS 影响缓解能力。 |
| `X-Frame-Options` | LOW | LOW | 点击劫持。（CSP 的 `frame-ancestors` 是现代替代方案。） |
| `X-Content-Type-Options` | LOW | LOW | MIME 嗅探 XSS。 |
| `Referrer-Policy` | INFO | INFO | 出站链接泄露。 |
| `Permissions-Policy` | INFO | INFO | 特性策略加固。 |

### 16.5 常开 HTTP 检查 — 15 条路径

无论 Nuclei 是否可用，都对每个存活的 webapp 运行这些检查。成本低；信号强。

| 路径 | 发现项 | 严重性 | 匹配逻辑 |
|---|---|---|---|
| `/.git/config` | 暴露的 `.git` 仓库 | **CRITICAL** | 响应体包含 `[core]`、`[remote`、`repositoryformatversion` |
| `/.git/HEAD` | 暴露的 `.git/HEAD` | HIGH | 响应体匹配 `^ref:\s` |
| `/.env` | 暴露的 `.env` | **CRITICAL** | 多行正则 `^\s*[A-Z_][A-Z0-9_]*\s*=` |
| `/server-status` | Apache server-status | MEDIUM | 响应体包含 `Apache Server Status` 或匹配的标题 |
| `/server-info` | Apache mod_info | MEDIUM | 响应体包含 `Apache Server Information` |
| `/.DS_Store` | 暴露的 `.DS_Store` | LOW | 字节特征 `\x00\x00\x00\x01Bud1` |
| `/phpinfo.php` | phpinfo() 泄露 | HIGH | 响应体包含 `phpinfo()`、`PHP Version` 或匹配的标题 |
| `/info.php` | phpinfo()（备用路径） | HIGH | 同上 |
| `/actuator/env` | Spring Boot `/actuator/env` | **CRITICAL** | 响应体包含 `"propertySources"`、`systemProperties`、`systemEnvironment` |
| `/actuator/heapdump` | Spring Boot heapdump | **CRITICAL** | HPROF 魔数 / 大体积二进制下载 |
| `/_cat/indices` | Elasticsearch 开放 | HIGH | 返回索引列表 |
| `/console` | Jenkins 脚本控制台 | HIGH | 响应体包含 `Jenkins`/`Script Console` |
| `/manager/html` | Tomcat Manager | HIGH | 响应体包含 `Tomcat Web Application Manager` |
| `/wp-admin/install.php` | 遗留的 WP 安装 | LOW | 响应体包含 `WordPress Installation` |
| `/.well-known/security.txt` | 披露政策信息 | INFO | 解析 contact 与 policy 字段 |

另外，解析 `/robots.txt` 中的 `Disallow:` 路径——它们会成为该目标的下一层词表。

### 16.6 SAML 元数据 — 5 条路径

```
/saml/metadata
/FederationMetadata/2007-06/FederationMetadata.xml
/federationmetadata/2007-06/federationmetadata.xml
/simplesaml/saml2/idp/metadata.php
/auth/saml2/metadata
```

可访问的 SAML 元数据 XML 会泄露：`EntityID`、签名证书（常被固定 → 可进行证书复用转向）、`SingleSignOnService` URL、`NameIDFormat`。标记为 `MISCONFIG`（严重性为 LOW，除非元数据泄露内部主机名或非公开证书，则为 MEDIUM）。

### 16.7 SSO 子域前缀 — 8 个前缀

对根域及每个同级品牌域分别探测这些前缀：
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

此外，对每个存活子域（无论前缀）探测 `/.well-known/openid-configuration`。

### 16.8 云存储桶排列组合工具库

**6 个前缀：**
```
""           # bare candidate
backup-
assets-
static-
dev-
prod-
```

**15 个后缀：**
```
""           # bare candidate
-backup
-assets
-static
-media
-data
-uploads
-dev
-prod
-staging
-logs
-private
-public
-dump
-archive
```

**47 个通用词干**（除非与标识目标的 token 组合，否则过滤掉）：
```
www, mail, email, app, apps, web, webmail, ftp, cdn, static, assets, media, img, images,
videos, download, downloads, upload, uploads, data, files, docs, support, help, kb,
blog, news, dev, test, staging, stg, qa, uat, sandbox, preprod, preview, vpn,
mx, smtp, imap, pop, dns, ns, ns1, ns2, mx1, mx2
```

**服务商 URL 模板：**

S3:
```
https://{candidate}.s3.amazonaws.com/
https://{candidate}.s3-{region}.amazonaws.com/      # try us-east-1, us-west-2, eu-west-1, ap-southeast-1 first
https://s3.{region}.amazonaws.com/{candidate}/
```

GCS:
```
https://{candidate}.storage.googleapis.com/
https://storage.googleapis.com/{candidate}/
```

Azure Blob:
```
https://{candidate}.blob.core.windows.net/
```

**探测技术：** 先发 HEAD → 200/301 = 存在，403 = 存在但私有，404 = 跳过。若存在，GET 根路径 → 若返回 XML/JSON 对象列表，则 **CRITICAL** `PUBLIC_CLOUD_BUCKET`。可通过直链读取对象但无法列出 → **HIGH** `PUBLIC_CLOUD_BUCKET_OBJECT_READ`。

### 16.9 用于端点发现的 JS 猜测路径

在每个存活的 webapp 上探测这些路径（除已抓取的 `<script src=...>` 外）：

```
/main.js
/app.js
/bundle.js
/runtime.js
/index.js
/vendor.js
/_next/static/_buildManifest.js
/_next/static/_ssgManifest.js
/static/js/main.js
/static/js/bundle.js
/assets/index.js
/static/js/main.<hash>.js                 # try hash discovery via 404 patterns
```

对每个找到的 JS，同时尝试 `<jsfile>.map` 以检测 sourcemap 泄露（HIGH `INFO_DISCLOSURE`）。

### 16.10 端点提取正则分层

共三层，按顺序对每个 JS 响应体与每个 sourcesContent[] blob 运行：

**第 1 层 — 通用引号路径：**
```regex
['"`](/[A-Za-z0-9_\-./{}\[\]?=&%:]+)['"`]
```
匹配组：路径。召回率高，误报很多——在下游应用白名单。

**第 2 层 — 类 API 路径（在第 1 层基础上加偏置过滤）：**
```regex
['"`](/(?:api|graphql|gql|v\d+|swagger|openapi|rest|services|internal|admin|auth|oauth|user|users|account|accounts|search|export|upload|file|files|download|webhook|hooks|callback|admin)/[A-Za-z0-9_\-./{}\[\]?=&%:]+)['"`]
```

**第 3 层 — 完整限定 URL：**
```regex
\bhttps?://[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?::\d+)?[/A-Za-z0-9_\-./{}\[\]?=&%:#]*
```

按 `(method, normalized-path-template)` 去重，其中模板会将 `/123/` 替换为 `/{id}/` 等。

### 16.11 内部主机泄露正则

对每个 JS 响应体 + sourcesContent + APK 字符串 + manifest 运行：

**RFC1918：**
```regex
\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3})\.(?:\d{1,3})|192\.168\.(?:\d{1,3})\.(?:\d{1,3})|127\.(?:\d{1,3}\.){2}\d{1,3})\b
```

**内部 DNS 后缀：**
```regex
\b[A-Za-z0-9][A-Za-z0-9\-]{0,62}\.(?:internal|corp|lan|intranet|local|prod|staging|dev|qa|test)\b
```

**Kubernetes 服务 DNS：**
```regex
\b[A-Za-z0-9\-]+\.[A-Za-z0-9\-]+\.svc(?:\.cluster\.local)?\b
```

每个匹配 → MEDIUM `INFO_DISCLOSURE`。按主机聚合：若许多匹配共享同一内部子域，则这可作为任何后续内部阶段的侦察种子。

### 16.12 子域接管服务商指纹（摘要，27 家服务商）

留意以下 CNAME 目标 + 对应的“可认领”响应特征：

| 服务商 | CNAME 模式 | 接管特征 |
|---|---|---|
| GitHub Pages | `*.github.io` | `There isn't a GitHub Pages site here.` |
| Heroku | `*.herokuapp.com` | `No such app` |
| AWS S3 | `*.s3*.amazonaws.com` | `NoSuchBucket` |
| AWS CloudFront | `*.cloudfront.net` | `Bad request` w/ specific X-Amz error |
| Azure（多个） | `*.azurewebsites.net`, `*.blob.core.windows.net`, `*.cloudapp.net`, `*.trafficmanager.net` | 各产品不同的 404 特征 |
| Shopify | `shops.myshopify.com` | `Sorry, this shop is currently unavailable.` |
| Squarespace | `*.squarespace.com` | `No Such Account` |
| Tumblr | `*.tumblr.com` | `Whatever you were looking for doesn't currently exist.` |
| WordPress | `*.wordpress.com` | `Do you want to register *.wordpress.com?` |
| Fastly | 多种 | Fastly 特定 404 |
| Pantheon | `*.pantheonsite.io` | `The gods are wise, but do not know of the site...` |
| Surge.sh | `*.surge.sh` | `project not found` |
| Bitbucket Pages | `*.bitbucket.io` | Repository not found |
| Tilda | `*.tilda.ws` | `Please renew your subscription` |
| Strikingly | `*.s.strikinglydns.com` | `PAGE NOT FOUND` |
| Smartling | `*.smartling.com` | Domain is not configured |
| Ngrok | `*.ngrok.io` | Tunnel not found |
| Webflow | `*.webflow.io` | Site not found |
| Zendesk | `*.zendesk.com` | `Help Center Closed` |
| Cargo | `*.cargocollective.com` | `404 Not Found` (with cargo branding) |
| Statuspage | `*.statuspage.io` | Not found |
| Intercom | `*.intercom.help` | Not found |
| Helpjuice | `*.helpjuice.com` | Not found |
| Helpscout | `*.helpscoutdocs.com` | Not found |
| Tictail | `*.tictail.com` | Not found |
| Brightcove | `*.brightcovegallery.com` | Not found |
| Smugmug | 多种 | Not found |

如需各服务商完整的检测特征与边界情况，请使用 SubdomainX 或 Subzy/Subjack 搭配最新获取的指纹数据库。

---

### 16.13 可直接复制的探测（curl 单行命令）

为 §16.1–16.12 中的每个探测路径提供可运行的 curl。默认参数：`-sk`（静默 + 忽略 TLS 错误）、`-m 10`（最长 10 秒）、`-o /tmp/r`（响应体写入磁盘）、`-w '%{http_code}\n'`（打印状态码）、`-A "Mozilla/5.0"`（UA——按角色调整）。

**常开 HTTP 检查（§16.5）：**

```bash
T="https://target.example"

# .git/config (CRITICAL)
curl -sk -m 10 "$T/.git/config" | grep -E '\[core\]|\[remote|repositoryformatversion'

# .git/HEAD (HIGH)
curl -sk -m 10 "$T/.git/HEAD" | grep -E '^ref:'

# .env (CRITICAL)
curl -sk -m 10 "$T/.env" | grep -E '^[[:space:]]*[A-Z_][A-Z0-9_]*[[:space:]]*='

# Apache /server-status (MEDIUM)
curl -sk -m 10 "$T/server-status" | grep -i 'Apache Server Status'

# Apache /server-info (MEDIUM)
curl -sk -m 10 "$T/server-info" | grep -i 'Apache Server Information'

# .DS_Store (LOW)
curl -sk -m 10 "$T/.DS_Store" -o /tmp/dsstore && file /tmp/dsstore | grep -i 'data'

# phpinfo.php (HIGH)
curl -sk -m 10 "$T/phpinfo.php" | grep -E 'phpinfo\(\)|PHP Version'

# info.php (HIGH)
curl -sk -m 10 "$T/info.php" | grep -E 'phpinfo\(\)|PHP Version'

# Spring Boot /actuator/env (CRITICAL)
curl -sk -m 10 "$T/actuator/env" | grep -E '"propertySources"|systemProperties|systemEnvironment'

# Spring Boot /actuator/heapdump (CRITICAL — saves binary; check size)
curl -sk -m 30 "$T/actuator/heapdump" -o /tmp/heap && file /tmp/heap | grep -i 'HPROF\|data'

# Elasticsearch open (HIGH)
curl -sk -m 10 "$T/_cat/indices?v"

# Jenkins script console (HIGH)
curl -sk -m 10 "$T/script" | grep -iE 'Jenkins|Script Console'

# Tomcat manager (HIGH)
curl -sk -m 10 "$T/manager/html" -w '%{http_code}\n' | tail -1     # 401 = present + auth-gated; 200 = no auth

# WordPress orphan installer (LOW)
curl -sk -m 10 "$T/wp-admin/install.php" | grep -i 'WordPress Installation'

# security.txt (INFO)
curl -sk -m 10 "$T/.well-known/security.txt"
```

**SSO 子域前缀（§16.7）：**

```bash
D="target.example"
for prefix in auth login sso idp iam identity accounts oauth; do
  echo "=== ${prefix}.${D} ==="
  curl -sk -m 10 "https://${prefix}.${D}/.well-known/openid-configuration" -o /dev/null -w '%{http_code}\n'
done

# Generic OIDC discovery on any host:
curl -sk -m 10 "https://${HOST}/.well-known/openid-configuration" | jq .
```

**SAML 元数据路径（§16.6）：**

```bash
H="target.example.com"
for p in /saml/metadata \
         /FederationMetadata/2007-06/FederationMetadata.xml \
         /federationmetadata/2007-06/federationmetadata.xml \
         /simplesaml/saml2/idp/metadata.php \
         /auth/saml2/metadata; do
  echo "=== $p ==="
  curl -sk -m 10 "https://${H}${p}" -o /dev/null -w '%{http_code} %{size_download}\n'
done
```

**云存储桶探测（§16.8）：**

```bash
B="candidate-bucket-name"

# S3 (us-east-1 first)
curl -sk -m 10 -I "https://${B}.s3.amazonaws.com/" -w 'STATUS:%{http_code}\n' | head -20
# If 200/301: list objects
curl -sk -m 10 "https://${B}.s3.amazonaws.com/?list-type=2" | head -50

# S3 region-specific
for r in us-east-1 us-west-2 eu-west-1 ap-southeast-1; do
  curl -sk -m 10 -I "https://${B}.s3-${r}.amazonaws.com/" -w "${r}: %{http_code}\n"
done

# GCS
curl -sk -m 10 -I "https://${B}.storage.googleapis.com/"
curl -sk -m 10 "https://storage.googleapis.com/${B}/"

# Azure Blob
curl -sk -m 10 -I "https://${B}.blob.core.windows.net/"
curl -sk -m 10 "https://${B}.blob.core.windows.net/?comp=list"
```

**GraphQL introspection POST（§16.2）：**

```bash
H="https://target.example/graphql"

curl -sk -m 15 -X POST "$H" \
  -H 'Content-Type: application/json' \
  -d '{
    "operationName":"IntrospectionQuery",
    "query":"query IntrospectionQuery { __schema { types { name kind fields { name type { name kind } } } queryType { name } mutationType { name } subscriptionType { name } } }"
  }' | jq '.data.__schema.types | length'
```

**只读密钥校验器（§23）：**

```bash
# Postman PMAK
curl -sk -m 10 -H "X-Api-Key: PMAK-..." https://api.getpostman.com/me | jq .

# AWS (use boto3 instead of curl — pre-signing complexity)
python3 -c "import boto3; print(boto3.client('sts', aws_access_key_id='AKIA...', aws_secret_access_key='...').get_caller_identity())"

# GitHub PAT (note scope header)
curl -sk -m 10 -H "Authorization: token ghp_..." https://api.github.com/user -D /tmp/h | jq -r '.login,.email'
grep -i 'X-OAuth-Scopes' /tmp/h

# Slack
curl -sk -m 10 -H "Authorization: Bearer xoxb-..." -X POST https://slack.com/api/auth.test | jq .

# Anthropic (read-only validation)
curl -sk -m 10 -H "x-api-key: sk-ant-..." -H "anthropic-version: 2023-06-01" https://api.anthropic.com/v1/models | jq '.data | length'

# OpenAI
curl -sk -m 10 -H "Authorization: Bearer sk-..." https://api.openai.com/v1/models | jq '.data | length'

# npm
curl -sk -m 10 -H "Authorization: Bearer npm_..." https://registry.npmjs.org/-/whoami | jq .

# Atlassian (account)
curl -sk -m 10 -u "email:ATATT3xFfGF0_..." https://your-domain.atlassian.net/rest/api/3/myself | jq .

# DataDog (API + APP key both required)
curl -sk -m 10 -H "DD-API-KEY: ..." -H "DD-APPLICATION-KEY: ..." https://api.datadoghq.com/api/v1/validate | jq .
```

**批量 webapp 研判（httpx，比 curl 循环更快）：**

```bash
# Install: go install github.com/projectdiscovery/httpx/cmd/httpx@latest
echo "target.example" | httpx -sc -title -tech-detect -web-server -ip -cdn -follow-redirects

# With probe list
cat subdomains.txt | httpx -sc -title -tech-detect -path /actuator/env,/.git/config,/.env -mc 200,301,403
```

**保存响应作为证据：**

```bash
mkdir -p evidence/$(date -u +%Y%m%d)
T="https://target.example"
P="/actuator/env"
TS=$(date -u +%Y%m%dT%H%M%SZ)
SAFE_NAME=$(echo "${T}${P}" | tr '/:' '_')
curl -sk -m 10 "$T$P" -o "evidence/$(date -u +%Y%m%d)/${TS}_${SAFE_NAME}.body" \
  -D "evidence/$(date -u +%Y%m%d)/${TS}_${SAFE_NAME}.headers"
sha256sum "evidence/$(date -u +%Y%m%d)/${TS}_${SAFE_NAME}".* > "evidence/$(date -u +%Y%m%d)/${TS}_${SAFE_NAME}.sha256"
```

---

### 16.14 邮件安全分析（SPF/DMARC/DKIM/BIMI/MTA-STS/DNSSEC）

根据目标的邮件 DNS 推断伪造可行性以及 SaaS 租户。

**SPF 查询 + 解析：**

```bash
D="target.example"
dig +short TXT "$D" | grep -i 'v=spf1'
```

**常见 SPF 解析检查清单：**
- 以 `-all`（hardfail）结尾 → 严格；主流服务商会拒绝伪造邮件。
- 以 `~all`（softfail）结尾 → 伪造邮件进入垃圾邮件文件夹。
- 以 `?all` 结尾或无 `all` → 宽松；伪造邮件很可能送达。
- Include（`include:`）会暴露 SaaS 租户：
  - `include:_spf.google.com` → Google Workspace。
  - `include:spf.protection.outlook.com` → Microsoft 365。
  - `include:_spf.salesforce.com` → Salesforce。
  - `include:mail.zendesk.com` → Zendesk 客户。
  - `include:sendgrid.net` → SendGrid 客户。
  - `include:mailgun.org` → Mailgun 客户。
  - `include:_spf.atlassian.net` → Atlassian Cloud。
  - `include:amazonses.com` → AWS SES。
  - `include:mktomail.com` → Marketo。
  - `include:_spf.intuit.com` → Intuit（QuickBooks/Mailchimp）。
  - `include:spf.mandrillapp.com` → Mandrill。
  - `include:_spf.workday.com` → Workday。

若 SPF 包含 ≥10 个机制（查询上限）→ SPF 评估很可能失败 → 伪造邮件可能通过。工具：`spfquery`、`spftools`（在线）、`dig +trace`。

**DMARC 策略 + 对齐：**

```bash
dig +short TXT "_dmarc.${D}"
```

解析以下字段：
- `p=` → 主策略（`none`、`quarantine`、`reject`）。
- `sp=` → 子域策略（默认为 `p=`）。
- `aspf=` / `adkim=` → 对齐模式（`r`=宽松，`s`=严格）。
- `pct=` → 策略适用的邮件百分比。
- `rua=` / `ruf=` → 报告地址（常暴露 SaaS DMARC 厂商：dmarcian、valimail、Agari、easydmarc）。

**严重性：**
- `p=none` → 可伪造，降低信任 → MEDIUM 发现项。
- `p=quarantine pct<100` → 部分执行 → LOW。
- `p=reject` + `aspf=s` + `adkim=s` → 态势良好 → 不生成发现项。

**DKIM 密钥发现：**

DKIM selector 并不固定；常见模式：
```bash
for selector in default google selector1 selector2 mail email k1 dkim s1 s2 mta1 mta2 \
                amazonses 20240101 20230101 mailchimp sendgrid mxvault; do
  echo "=== ${selector} ==="
  dig +short TXT "${selector}._domainkey.${D}"
done
```

若返回密钥：提取 `p=<base64>` 并检查密钥长度。RSA-1024 → MEDIUM（已弃用；应为 2048+）。缺失或很少轮换 → LOW 发现项。

**BIMI（Brand Indicators for Message Identification）：**

```bash
dig +short TXT "default._bimi.${D}"
```

若存在且 DMARC 为 `p=reject` → 可在收件箱 UI 中防御品牌冒充。缺失仅为 LOW（运营问题，不可利用）。

**MTA-STS（Mail Transfer Agent Strict Transport Security）：**

```bash
dig +short TXT "_mta-sts.${D}"
curl -sk -m 10 "https://mta-sts.${D}/.well-known/mta-sts.txt"
```

若两者均无响应 → MX 服务器 TLS 未强制执行；存在中间人攻击可能。LOW 发现项。若存在 `mode=enforce` 且策略文件匹配 → 态势良好。

**TLS-RPT（TLS Reporting）：**
```bash
dig +short TXT "_smtp._tls.${D}"
```

**DNSSEC 验证：**

```bash
dig +dnssec "${D}" SOA | grep -E 'flags|RRSIG'
delv "${D}" 2>&1 | grep -i 'fully validated\|insecur'
```

若 `delv` 返回 "insecure" → 未启用 DNSSEC（LOW 发现项；不会导致伪造，但属于加固缺口）。

**MX → IdP / 邮件主机推断：**

```bash
dig +short MX "${D}"
```

| MX 模式 | IdP / 托管 |
|---|---|
| `aspmx.l.google.com`, `*.googlemail.com` | Google Workspace |
| `*.mail.protection.outlook.com` | Microsoft 365 |
| `*.mail.eo.outlook.com` | Microsoft 365（较早） |
| `*.zoho.com` | Zoho Mail |
| `*.yandex.net` | Yandex 360 |
| `*.fastmail.com` | Fastmail |
| `*.proofpoint.com`, `*.pphosted.com` | Proofpoint（使用 Proofpoint 入站过滤的 M365 用户） |
| `*.mimecast.com`, `*.mimecast-eu.com` | Mimecast |
| `*.barracudanetworks.com` | Barracuda |
| 目标 ASN 内的自托管 IP | 自建邮件服务器（常为 Exchange） |

**DMARC 报告厂商推断（解析 `rua=` / `ruf=`）：**

| RUA/RUF 主机 | 厂商 | 含义 |
|---|---|---|
| `*.dmarcian.com` | dmarcian | DMARC 报告客户 |
| `*.valimail.com`, `*.dmarc-rua.com` | Valimail | DMARC 报告客户 |
| `*.kdmarc.com` | Kratikal kDMARC | 印度 DMARC 厂商；在印度组织中常见 |
| `*.agari.com` | Agari (Fortra) | 邮件安全厂商 |
| `*.easydmarc.com` | EasyDMARC | DMARC 报告客户 |
| `*.dmarcanalyzer.com` | DMARC Analyzer | 报告客户 |
| `*.postmarkapp.com` | Postmark | DMARC 报告附加服务 |
| `<addr>@<target-domain>` | 自托管报告 | 内部邮箱；有时泄露团队名（`itg@`、`secops@`、`dmarc@`） |

记录厂商 + 内部 RUA 邮箱。两者都是泄露面（厂商被攻陷 = 绕过 DMARC；内部邮箱 = 钓鱼目标）。

**整个 §16.14 审计的 Windows / PowerShell 并行实现：**

PS 5.1 的 `Resolve-DnsName` **不**支持 `-Type CAA`（请使用 PowerShell 7+ 或 `nslookup -type=CAA <domain>`）。其余如下：

```powershell
$D = "target.example"
"=== SPF ==="; (Resolve-DnsName $D -Type TXT -EA SilentlyContinue | ? { $_.Strings -match 'v=spf1' }).Strings
"=== DMARC ==="; (Resolve-DnsName "_dmarc.$D" -Type TXT -EA SilentlyContinue).Strings
"=== MTA-STS ==="; (Resolve-DnsName "_mta-sts.$D" -Type TXT -EA SilentlyContinue).Strings
"=== TLS-RPT ==="; (Resolve-DnsName "_smtp._tls.$D" -Type TXT -EA SilentlyContinue).Strings
"=== BIMI ==="; (Resolve-DnsName "default._bimi.$D" -Type TXT -EA SilentlyContinue).Strings
"=== MX ==="; Resolve-DnsName $D -Type MX -EA SilentlyContinue | Select NameExchange,Preference
"=== DKIM common selectors ==="
foreach ($s in @("default","google","selector1","selector2","mail","email","k1","dkim","s1","s2","amazonses","mailchimp","sendgrid","mxvault","20240101","zoho","zmail","outlook","o365")) {
  $r = Resolve-DnsName "$s._domainkey.$D" -Type TXT -EA SilentlyContinue
  if ($r) { "${s}: FOUND" }
}
"=== CAA (PS 5.1 fallback) ==="; nslookup -type=CAA $D 2>$null
```

### 16.15 源站发现 / CDN 绕过

若目标位于 Cloudflare/Akamai/Fastly/CloudFront 之后，其 CDN IP 范围是明确定义的。找到**不在**这些范围内但提供相同站点的 IP，即为源站。

**Cloudflare IPv4 范围：**
```
https://www.cloudflare.com/ips-v4
```
**Akamai ASN：** AS16625、AS20940、AS21342、AS21357。
**Fastly：** AS54113。
**AWS CloudFront：** 发布于 `https://ip-ranges.amazonaws.com/ip-ranges.json`，过滤 `service:CLOUDFRONT`。

**通过 DNS 历史发现源站：**

```bash
# SecurityTrails (paid)
curl -sk -H "APIKEY: ..." \
  "https://api.securitytrails.com/v1/history/${D}/dns/a" | jq '.records[] | {ip:.values[].ip, first_seen, last_seen}'
```

免费替代方案：
```bash
# Validin
curl -sk "https://app.validin.com/api/axon/${D}/dns" | jq .

# RiskIQ Community (free tier; auth required)
curl -sk -u "user:apikey" "https://api.riskiq.net/pt/v2/dns/passive?query=${D}" | jq .
```

过滤结果：任何**不在**当前 CDN 范围内的历史 A 记录 IP = 源站候选。

**通过证书 SAN 转向发现源站（Censys）：**

```bash
# Censys (free 250 queries/month with key)
censys search "services.tls.certificates.leaf_data.subject.common_name:${D} AND NOT services.tls.certificates.leaf_data.issuer.common_name:'Cloudflare'"
```

或通过 crt.sh + 手动检查 IP：
```bash
curl -sk "https://crt.sh/?q=%25.${D}&output=json" | jq -r '.[].name_value' | sort -u
```

**通过 favicon 哈希发现源站（Shodan）：**

```bash
# Compute favicon mmh3
python3 -c "
import urllib.request, codecs, mmh3
data = urllib.request.urlopen('https://target.example/favicon.ico').read()
b64 = codecs.encode(data, 'base64')
print(mmh3.hash(b64))"

# Search Shodan
shodan search "http.favicon.hash:<computed-hash>" --fields ip_str,port,org
```

与 CDN 范围交叉比对；非 CDN 匹配项 = 源站候选。

**通过 JARM 发现源站：**

```bash
# Compute JARM
python3 -c "
import jarm
print(jarm.scan('target.example'))
" 2>/dev/null || echo "Install: pip install pyjarm"

# Search Shodan for matching JARM
shodan search "ssl.jarm:<jarm-hash>" --fields ip_str,port
```

**通过 Host 头探测发现源站（验证候选）：**

```bash
CANDIDATE_IP="203.0.113.42"
curl -sk -m 10 -H "Host: target.example.com" "https://${CANDIDATE_IP}/" -o /tmp/candidate.html
diff <(curl -sk -m 10 https://target.example.com/) /tmp/candidate.html | head -50
```

若差异很小或无差异 → 确认源站。记录时标注 detectability=low。

**通过辅助子域发现源站（常绕过 CDN）：**

```bash
for sub in mail smtp ftp sftp cpanel webmail direct origin direct-connect noproxy \
           dev staging stg uat preprod sandbox preview origin-www old-www legacy \
           server srv host1 host2 vps server1; do
  echo "=== ${sub}.${D} ==="
  dig +short A "${sub}.${D}"
done | grep -vE '^(===|$)' | sort -u
```

将返回的任意 IP 与 CDN 范围交叉比对。

**通过邮件头退回发现源站：**

从马甲账号向 `<random>@${D}` 发送邮件。退回邮件常包含 `Received:` 头，显示入站邮件服务器的真实 IP——有时与 web 源站位于同一位置。

**通过配置错误的 CDN 错误页发现源站：**

历史上一些 CDN 5xx 错误页会泄露上游细节。触发错误并检查：
```bash
# Trigger CDN-side 5xx (oversized request, malformed Host)
curl -sk -m 10 -H "Host: " "https://target.example/" -o /tmp/err.html
curl -sk -m 10 -H "X-Forwarded-For: $(python3 -c 'print("a"*8000)')" "https://target.example/"
grep -iE 'origin|upstream|server|backend|cf-ray' /tmp/err.html
```

### 16.16 厂商产品指纹

目标边界上常见的边缘设备/产品，包含指纹路径与常见 CVE 说明。

| 产品 | 指纹路径 | 说明 |
|---|---|---|
| **Citrix Netscaler / Gateway** | `/vpn/index.html`, `/logon/LogonPoint/tmindex.html`, `/citrix/` | HTML 中可见版本；CVE-2023-3519（RCE）、CVE-2019-19781（路径遍历 RCE）——均已列入 KEV。 |
| **F5 BIG-IP TMUI** | `/tmui/login.jsp`, `/mgmt/tm/sys/` | Banner 暴露版本；CVE-2022-1388（认证绕过）、CVE-2023-46747——已列入 KEV。 |
| **Cisco ASA / AnyConnect** | `/+CSCOE+/`, `/CSCOE/index.html`, `/webvpn.html`, `/+CSCOE+/portal.html` | CVE-2020-3452（文件读取）、CVE-2018-0101（RCE）。 |
| **Pulse Secure / Ivanti Connect** | `/dana-na/`, `/dana-na/auth/url_default/welcome.cgi`, `/api/v1/` | CVE-2024-21887（KEV）、CVE-2023-46805（KEV）——串联命令注入。 |
| **FortiGate / FortiOS** | `/remote/login`, `/remote/info`, `/api/v2/` | CVE-2022-42475（RCE，KEV）、CVE-2024-21762（RCE，KEV）。 |
| **PaloAlto GlobalProtect** | `/global-protect/`, `/global-protect/portal/css/login.css`, `/api/?type=keygen` | CVE-2024-3400（RCE，KEV）、CVE-2019-1579。 |
| **VMware Horizon** | `/portal/info.jsp`, `/broker/xml`, `/login.jsp` | log4shell 暴露（CVE-2021-44228，KEV）。 |
| **VMware vCenter** | `/sdk`, `/ui/`, `/vsphere-client/`, `/websso/SAML2/` | CVE-2021-21972（RCE，KEV）、CVE-2021-22005。 |
| **VMware ESXi** | `/sdk`, `/ui/`, `/folder` | CVE-2021-21974（堆溢出 → ESXiArgs 勒索软件，KEV）。 |
| **Microsoft Exchange OWA** | `/owa/`, `/ews/exchange.asmx`, `/ecp/` | ProxyShell（CVE-2021-34473）、ProxyLogon（CVE-2021-26855）、ProxyNotShell（CVE-2022-41040）——均属 KEV。 |
| **WatchGuard Firebox** | `/auth/`, `/wgcgi.cgi` | CVE-2022-26318（CGI）。 |
| **SonicWall SMA** | `/cgi-bin/welcome`, `/__api__/v1/`, `/diagnostics/` | CVE-2021-20016、CVE-2024-40766（KEV）。 |
| **Sophos UTM/XG/XGS** | `/userportal/`, `/webconsole/`, `/cgi-bin/` | CVE-2022-1040（RCE，KEV）。 |
| **Check Point R80/R81** | `/sslvpn/portal/`, `/clients/` | CVE-2024-24919（KEV）。 |
| **Zoho ManageEngine** | `/RestAPI/Login`, `/api/json/v2/` | 多个 RCE CVE；检查版本。 |
| **Atlassian Confluence** | `/confluence/`, `/login.action`, `/rest/api/space` | CVE-2022-26134（OGNL RCE，KEV）、CVE-2023-22515（KEV）。 |
| **Atlassian Jira** | `/secure/Dashboard.jspa`, `/rest/api/2/serverInfo` | 多个 CVE；检查版本。 |
| **GitLab self-hosted** | `/users/sign_in`, `/-/oauth/applications`, `/help` | HTML 页脚中可见版本；CVE-2021-22205（RCE，KEV）。 |
| **Telerik UI** | `/Telerik.Web.UI.WebResource.axd?type=rau` | CVE-2017-9248、CVE-2019-18935——老旧但仍能发现。 |
| **ConnectWise ScreenConnect** | `/SetupWizard.aspx`, `/Bin/SetupWizard.aspx` | CVE-2024-1709（认证绕过，KEV）。 |
| **SolarWinds Orion** | `/Orion/Login.aspx` | SUNBURST 供应链攻击（CVE-2020-10148）。 |
| **Kaseya VSA** | `/dl.asp`, `/userFilterTableRpt.asp` | CVE-2021-30116（REvil 供应链攻击）。 |
| **Microsoft IIS / OWA misc** | `Server: Microsoft-IIS/<version>` | 旧版本 = 旧 CVE；检查。 |
| **Cisco Smart Install** | 4786 端口开放 | CVE-2018-0171（smart install 客户端模式 RCE）。 |

**各厂商探测模式：**

```bash
T="https://target.example"
# Citrix
curl -sk -m 10 "$T/vpn/index.html" -o /tmp/c1 -w '%{http_code}\n'
grep -iE 'NetScaler|Citrix|version' /tmp/c1
# F5
curl -sk -m 10 "$T/tmui/login.jsp" -o /tmp/c2 -w '%{http_code}\n'
grep -iE 'BIG-IP|version' /tmp/c2
# (etc — repeat per product)
```

**使用 Nuclei 自动指纹识别：**

```bash
nuclei -u $T -t http/technologies/ -severity info,low,medium,high,critical
nuclei -u $T -t http/cves/ -severity high,critical -etags fuzz
```

### 16.17 云原生服务指纹

现代应用部署在 serverless / 托管服务上。可根据 URL 模式对平台进行指纹识别。

| 服务商 | URL 模式 | 说明 |
|---|---|---|
| **AWS Lambda Function URL** | `*.lambda-url.<region>.on.aws` | 直接调用；检查 IAM 认证态势。 |
| **AWS App Runner** | `*.<region>.awsapprunner.com` | 托管容器；通常位于认证之后。 |
| **AWS API Gateway** | `*.execute-api.<region>.amazonaws.com` | REST/HTTP/WebSocket；检查 authorizer 配置。 |
| **AWS CloudFront** | `d{14}\.cloudfront\.net` | 分发；其后为源站（见 §16.15）。 |
| **AWS ALB / ELB** | `*.elb.<region>.amazonaws.com` | 后面是 EC2 / ECS。 |
| **AWS Amplify** | `*.amplifyapp.com` | 静态 + Lambda 后端。 |
| **Google Cloud Run** | `*.run.app`（以及 `*.<region>.run.app`） | 容器；检查公开访问与 IAM 认证。 |
| **Google Cloud Functions** | `*.cloudfunctions.net`, `*.<region>-<project>.cloudfunctions.net` | Serverless。 |
| **Google App Engine** | `*.appspot.com` | 较早的 serverless。 |
| **Azure Functions** | `*.azurewebsites.net`（亦为 App Service） | 使用相同域名模式的 Function App。 |
| **Azure Container Apps** | `*.azurecontainerapps.io` | 容器。 |
| **Azure Static Web Apps** | `*.azurestaticapps.net` | 静态 + Functions。 |
| **Vercel** | `*.vercel.app`, `*.now.sh`（遗留） | 前端 + serverless。 |
| **Netlify** | `*.netlify.app`, `*.netlify.com` | 前端 + functions。 |
| **Cloudflare Workers** | `*.workers.dev` | 边缘函数。 |
| **Cloudflare Pages** | `*.pages.dev` | 静态 + functions。 |
| **Heroku** | `*.herokuapp.com` | Dynos。 |
| **Render** | `*.onrender.com` | 容器/静态。 |
| **Fly.io** | `*.fly.dev` | 边缘容器。 |
| **Railway** | `*.railway.app` | 应用平台。 |
| **DigitalOcean App Platform** | `*.ondigitalocean.app` | 静态 + 容器。 |

**对每种模式：**
- 确认公开还是需要认证（HEAD / GET）。
- 检查 CORS 态势。
- 对于 Lambda Function URL / Cloud Run / Cloud Functions：检查是否强制执行 IAM 认证（匿名调用 = HIGH 发现项）。
- 对于静态 + 函数混合体（Vercel/Netlify/Cloudflare Pages）：函数路径通常为 `/api/*`；通过 JS 提取进行枚举。

### 16.18 容器与 Kubernetes 暴露

越来越常见；位于 NAT 之后时常被遗忘。

| 目标 | 端口 | 探测 | 暴露时的严重性 |
|---|---|---|---|
| **Docker API（未加密）** | 2375 | `curl -sk -m 5 http://${IP}:2375/v1.40/info` | CRITICAL（接管容器/主机） |
| **Docker API（TLS）** | 2376 | `curl -sk -m 5 https://${IP}:2376/v1.40/info` | HIGH（可能存在证书校验绕过） |
| **Kubernetes API 服务器** | 6443 / 8443 | `curl -sk -m 5 https://${IP}:6443/api` | 若 `system:anonymous` 返回非 403 则为 HIGH |
| **Kubernetes Dashboard** | 8001 / 9090 / 30000+ | `curl -sk -m 5 http://${IP}:8001/api/v1/namespaces/kube-system/services/kubernetes-dashboard` | 可达则为 HIGH |
| **kubelet** | 10250（HTTPS）、10255（HTTP，已弃用） | `curl -sk -m 5 https://${IP}:10250/pods` | CRITICAL（无认证 = pod 执行） |
| **etcd** | 2379（客户端）、2380（对等） | `curl -sk -m 5 https://${IP}:2379/v2/keys/`（v2）或 `etcdctl --endpoints=${IP}:2379 get /`（v3） | CRITICAL（集群状态 + secrets） |
| **kube-proxy** | 10256 | `curl http://${IP}:10256/healthz` | INFO |
| **kube-controller-manager** | 10257 | `curl https://${IP}:10257/metrics` | MEDIUM |
| **kube-scheduler** | 10259 | `curl https://${IP}:10259/metrics` | MEDIUM |
| **cAdvisor** | 4194（已弃用） | `curl http://${IP}:4194/metrics` | LOW（资源指标） |
| **Helm Tiller**（Helm 2——已弃用但仍能发现） | 44134 | `helm --host ${IP}:44134 list` | HIGH（Tiller 拥有 cluster-admin） |

**用于检查泄露的公共容器镜像仓库：**

| 镜像仓库 | 搜索模式 |
|---|---|
| Docker Hub | `https://hub.docker.com/search?q=<target-keyword>&type=image` |
| Quay（Red Hat） | `https://quay.io/search?q=<target-keyword>` |
| GitHub Container Registry（GHCR） | 可通过 GitHub API 枚举：`https://api.github.com/orgs/<org>/packages?package_type=container` |
| Amazon ECR Public | `https://gallery.ecr.aws/?searchTerm=<keyword>` |
| Azure Container Registry（公开） | 各异；检查 `*.azurecr.io` |
| Google Container Registry（公开） | `https://console.cloud.google.com/gcr/images/<project>?project=<project>` |

**单镜像扫描工作流：**
1. `docker pull <registry>/<image>:<tag>`（或 `skopeo inspect`）。
2. `docker save <image> -o /tmp/img.tar`.
3. 解压各层；用密钥目录（§17）扫描。
4. 检查 `Dockerfile` 历史（`docker history <image>`）——有时会暴露构建参数或 COPY 的密钥。

### 16.19 CI/CD 平台暴露

| 平台 | 常见暴露 | 探测 |
|---|---|---|
| **Jenkins** | `/script`（Groovy 控制台 = 无认证即 RCE）、`/asynchPeople/`、`/jnlpJars/jenkins-cli.jar`、`/computer/`、`/job/<name>/api/json` | `curl -sk -m 10 "${T}/script"` 与 `curl -sk -m 10 "${T}/asynchPeople/api/json"` |
| **GitLab self-hosted** | `/users/sign_in`（HTML 中可见版本）、`/-/oauth/applications`（需要认证）、`/api/v4/version`、`/-/snippets/<id>/raw` | `curl -sk -m 10 "${T}/api/v4/version"` |
| **GitHub Actions 工作流文件** | 任意公共仓库中的 `.github/workflows/*.yml` | 通过 GitHub 代码搜索：`path:.github/workflows extension:yml secrets` |
| **CircleCI 配置** | 任意仓库中的 `.circleci/config.yml` | 搜索：`path:.circleci/config.yml` |
| **TeamCity** | `/login.html`, `/agent.html?agentId=*`, `/admin/admin.html` | `curl -sk -m 10 "${T}/login.html" \| grep -i 'TeamCity'`——版本泄露。CVE-2024-27198（KEV）。 |
| **Bamboo（Atlassian）** | `/userlogin.action`, `/rest/api/latest/info` | `curl -sk -m 10 "${T}/rest/api/latest/info"` |
| **Drone CI** | `/api/info`, `/login` | `curl -sk -m 10 "${T}/api/info"` |
| **Travis CI（遗留）** | 仓库中的 `.travis.yml`；`https://api.travis-ci.com/repos/<owner>/<repo>` | API 常暴露构建环境。 |
| **Argo CD** | `/api/version`, `/applications` | `curl -sk -m 10 "${T}/api/version"`。检查 anonymous-auth 态势。 |
| **Tekton** | `/apis/tekton.dev/v1beta1/pipelineruns`（K8s 原生） | 通过 K8s API 枚举。 |
| **Spinnaker** | `/gate/info`, `/applications` | `curl -sk -m 10 "${T}/gate/info"` |
| **Buildkite** | 按组织划分的仪表板；通常位于认证之后。 | 检查公开的 agents 页面。 |

**在工作流中要查找的 GitHub Actions 密钥泄露模式：**

```yaml
# Anti-pattern: secret echoed to log
run: echo "${{ secrets.MY_API_KEY }}"

# Anti-pattern: secret in environment without mask
env:
  KEY: ${{ secrets.MY_API_KEY }}
run: ./deploy.sh   # script may echo $KEY

# Anti-pattern: pull_request_target with checkout of fork code (CVE class)
on: pull_request_target
jobs:
  test:
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}   # checks out fork code with secrets in env
```

### 16.20 文档 / Wiki 泄露路径

协作平台的公开分享功能经常发生泄露。

| 平台 | URL 模式 | 暴露内容 |
|---|---|---|
| **Notion（发布页面）** | `*.notion.site/<slug>` 或 `notion.so/<workspace>/<page-id>` | 公开页面；有时整个工作区被意外发布。 |
| **Confluence Cloud（匿名）** | `<target>.atlassian.net/wiki/spaces/` | 公开空间；检查 `/wiki/display/<SPACE>/`。 |
| **Atlassian Service Desk** | `<target>.atlassian.net/servicedesk/customer/portal/<N>` | 有时列出所有内部请求类型。 |
| **Trello 看板** | `https://trello.com/b/<id>/<slug>` | 含卡片的公开看板；通过 Google `site:trello.com "${target}"` 检查。 |
| **Asana 公开项目** | `https://app.asana.com/0/<id>/<id>` | 公开项目视图。 |
| **ReadTheDocs** | `<project>.readthedocs.io` | 托管文档；“private builds”有时默认为公开。 |
| **GitBook** | `<workspace>.gitbook.io/<book>/` | 已发布文档；有时包含内部 SOP。 |
| **子域上的 MkDocs / Docusaurus** | `docs.<target>` | 常包含内部架构图 + 搭建说明。 |
| **Slab** | `<workspace>.slab.com/posts/<id>` | 已发布帖子。 |
| **Coda** | `coda.io/d/<doc-id>` | 公开文档。 |
| **Miro** | `https://miro.com/app/board/<id>/` | 公开看板（常为架构图）。 |
| **Lucidchart** | `https://lucid.app/lucidchart/<id>/view` | 公开图表。 |
| **Figma** | `https://www.figma.com/file/<key>/` | 公开设计文件；有时泄露产品规格。 |
| **GitHub Wiki** | `github.com/<org>/<repo>/wiki` | 公开 wiki；检查陈旧的那些。 |
| **Linear** | `linear.app/<workspace>/issue/<id>` | 公开 issue（少见但会发生）。 |
| **Confluence 匿名服务器** | `<target>/confluence/`, `<target>/wiki/`（自托管） | 匿名读取有时未被关闭。 |
| **Monday.com** | `view.monday.com/<id>` | 共享看板。 |
| **Wrike** | `app.wrike.com/external/<id>` | 对外共享的空间。 |

**通过 Dork 发现：**
```
site:notion.site "{target}"
site:notion.so "{target}"
site:atlassian.net "{target}"
site:trello.com "{target}"
site:miro.com "{target}"
site:lucid.app "{target}"
site:figma.com "{target}"
site:asana.com "{target}"
site:gitbook.io "{target}"
site:readthedocs.io "{target}"
```

### 16.21 WHOIS / RDAP / 历史记录

WHOIS 提供当前注册人信息；RDAP 是其结构化替代；历史 WHOIS 是转向分析的黄金资料。

**当前 WHOIS：**

```bash
whois target.example                              # standard CLI
curl -sk -m 10 "https://www.whois.com/whois/${D}"  # web fallback
```

**RDAP（RFC 7480，结构化 JSON）：**

```bash
# IANA bootstrap → returns the registry RDAP server
curl -sk "https://rdap.org/domain/${D}" | jq .
curl -sk "https://www.iana.org/rdap" | jq .   # bootstrap registry
```

从 WHOIS / RDAP 中提取什么：
- 注册人：姓名、组织、邮箱、电话、地址（GDPR 后常被隐去，但非欧盟注册人不总是如此）。
- 注册商：可据此对相关域名进行注册商账户转向。
- 创建 / 更新 / 到期日期：批量注册的模式 = 同一注册人。
- 域名服务器：NS 复用转向。
- 状态标志（`clientHold`、`clientTransferProhibited` 等）= 态势指标。
- 滥用联系地址：对负责任披露有用（§30）。

**历史 WHOIS：**

GDPR 之前的记录常有未隐去的联系信息。来源：

| 来源 | 说明 |
|---|---|
| **DomainTools** | 付费；黄金标准；完整 WHOIS 历史。 |
| **WhoisXML API** | 付费；批量 + 历史。 |
| **SecurityTrails** | 付费；WHOIS + DNS 历史。 |
| **viewdns.info** | 免费 WHOIS 历史（有限）。 |
| **whoisology.com** | 付费；按注册人邮箱反查 WHOIS。 |

**反向 WHOIS 转向：**

若已掌握注册人邮箱，可搜索“该邮箱注册的所有域名”：
```bash
# DomainTools (paid)
curl -sk -H "X-API-Username: ..." -H "X-API-Key: ..." \
  "https://api.domaintools.com/v1/reverse-whois/?terms=admin@target.example"
```

这能发现关联的企业资产（子公司域名、品牌变体、员工用公司邮箱注册的个人项目）。

### 16.22 DNS 记录目录（TXT 验证 token，MX→IdP）

对每个目标域，导出所有常见记录类型：

```bash
D="target.example"
for rtype in A AAAA MX TXT NS SOA CAA SRV CNAME PTR; do
  echo "=== ${rtype} ==="
  dig +short "${D}" "${rtype}"
done
```

**TXT 记录验证 token 目录**（每个 token 都暴露一个 SaaS 租户）：

| TXT 模式 | SaaS / 服务 | 含义 |
|---|---|---|
| `google-site-verification=<token>` | Google Workspace / Search Console / Analytics | Google 租户。 |
| `MS=ms<digits>` | Microsoft 365（较早） | M365 租户。 |
| `apple-domain-verification=<token>` | Apple Business Manager / iCloud Calendar | Apple 生态。 |
| `atlassian-domain-verification=<token>` | Atlassian Cloud (Jira/Confluence/etc.) | Atlassian 客户。 |
| `facebook-domain-verification=<token>` | Facebook Business / Pixel | FB Business。 |
| `adobe-idp-site-verification=<token>` | Adobe Sign / Creative Cloud | Adobe 客户。 |
| `docusign=<token>` | DocuSign | DocuSign 客户。 |
| `dropbox-domain-verification=<token>` | Dropbox Business | Dropbox 客户。 |
| `box-verification=<token>` | Box | Box 客户。 |
| `webexdomainverification.<id>` | Webex | Cisco Webex。 |
| `zoom_verify_<id>` | Zoom | Zoom 客户（管理域）。 |
| `notion=<token>` (rare) | Notion workspace | Notion 企业版。 |
| `slack-domain-verification=<token>` | Slack Enterprise Grid | Slack EG。 |
| `asana-domain-verification=<token>` | Asana Enterprise | Asana 客户。 |
| `mongodb-site-verification=<token>` | MongoDB Atlas | 数据库租户。 |
| `_dnsauth.<token>` | Many ACME / Let's Encrypt CAs | DNS-01 挑战进行中。 |
| `pinterest-site-verification=<token>` | Pinterest Business | 营销面。 |
| `cisco-ci-domain-verification=<token>` | Cisco Spark / Webex | Cisco。 |
| `_globalsign-domain-verification=<token>` | GlobalSign cert authority | 证书服务商。 |
| `mailru-verification:<token>` | Mail.ru | 俄罗斯业务存在。 |
| `yandex-verification:<token>` | Yandex services | 俄罗斯业务存在。 |
| `zscaler-verification-<id>-<date>-<random>` | Zscaler (ZIA / ZPA / ZDX) | **Web SSE / SASE 客户**；日期后缀为验证签发日期。 |
| `cloudflare-verify=<token>` | Cloudflare (Zero Trust / Access / WARP) | Cloudflare 组织层级客户。 |
| `autosect-site-verification=<token>` | AutoSect (security tooling) | 租户上的安全厂商。 |
| `cisco-site-verification=<token>` | Cisco (various products) | Cisco 厂商。 |
| `mscid=<token>` | Microsoft (newer M365 verification) | M365 租户（较新格式）。 |
| `_amazonses=<token>` | AWS SES sender verification | SES 发件人。 |
| `salesforce-domain-verification=<token>` | Salesforce | SF 客户。 |
| `workday-domain-verification=<token>` | Workday | Workday 客户（HR + 财务）。 |
| `shopify-domain-verification=<token>` | Shopify | 电商客户。 |
| `klaviyo-domain-verification=<token>` | Klaviyo | 营销自动化。 |
| `mailchimp-domain-verification=<token>` | Mailchimp | 营销邮件。 |
| `hubspot-domain-verification=<token>` | HubSpot | CRM / 营销。 |
| `zendesk-verification=<token>` | Zendesk | 支持系统租户（另见 §43）。 |
| `freshworks-verification=<token>` | Freshworks | 支持 / CRM 客户。 |
| `intercom-verification=<token>` | Intercom | 消息系统租户。 |
| `loom-site-verification=<token>` | Loom | 视频。 |
| `miro-site-verification=<token>` | Miro | 白板租户。 |
| `gitlab-domain-verification=<token>` | GitLab | 自托管或云端验证。 |

每个发现的租户都是一个独立的攻击面（自有凭据、自有 MFA 态势、自有数据）。

**以 Autodiscover 作为确认的模式：**

`autodiscover.<domain>` 解析到 Microsoft IP 段（`40.96.0.0/13`、`52.96.0.0/14`、`13.107.0.0/16`）是 M365 Exchange Online 租户的**确凿证据**——即使 MX 记录被 Mimecast/Proofpoint/Barracuda 入站过滤所掩盖。探测：

```powershell
Resolve-DnsName "autodiscover.$D" -Type A | Select Name,IPAddress
```

若 IP 位于 Microsoft 范围内 → `M365_CONFIRMED`。与 `getuserrealm.srf`（§22.1）交叉比对以提取租户 GUID。

**CAA 记录：**
```bash
dig +short CAA "${D}"
```
列出允许签发证书的 CA。缺失 = LOW 发现项（任何 CA 均可误签发）。存在 + 严格限制列表 = 态势良好。

**SOA serial 模式分析：**
```bash
dig +short SOA "${D}"
```
serial 格式 `YYYYMMDDNN` 会暴露最后编辑日期。跨多个区域的模式可用于关联所有权。

### 16.23 Wayback CDX 深度用法

Wayback Machine 提供结构化查询 API。

**基础 CDX 查询：**
```bash
D="target.example"
curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*&output=json&fl=timestamp,original&limit=10000"
```

返回 `[timestamp, original_url]` 元组的 JSON 数组。

**常用过滤器：**
- `&from=20200101&to=20231231` — 日期范围。
- `&filter=mimetype:application/json` — 仅 JSON 响应（常为 API）。
- `&filter=mimetype:application/javascript` — JS 打包文件。
- `&filter=statuscode:200` — 仅成功抓取。
- `&filter=urlkey:.*api.*` — 仅包含 "api" 的 URL。
- `&collapse=urlkey` — 按 URL 去重。
- `&collapse=digest` — 按内容去重（捕获重复归档的相同页面）。

**获取特定快照：**
```bash
TS="20231215120000"
URL="https://target.example/admin/dashboard"
curl -sk "https://web.archive.org/web/${TS}/${URL}"
```

**快照与实时内容差异对比：**
```bash
LIVE=$(curl -sk -m 10 "${URL}")
ARCHIVED=$(curl -sk -m 10 "https://web.archive.org/web/${TS}/${URL}")
diff <(echo "$LIVE") <(echo "$ARCHIVED") | head -100
```

**保存当前页面：**
```bash
curl -sk -X POST "https://pragma.archivelab.org/" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://target.example/admin"}'
```

**查找所有已归档 JS：**
```bash
curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*.js&output=json&fl=timestamp,original&filter=statuscode:200" | \
  jq -r '.[1:][] | "\(.[0]) \(.[1])"'
```

对每个 JS，抓取归档版本并运行密钥目录（§17）。旧 JS 常包含后来被移除的硬编码密钥。

**遗留应用转向（当 `*.js` 返回为空时）：**

静态宣传型站点（较老的企业站点，尤其是 2015 年前）常有**零个归档 JS**，因为前端是服务端渲染的。转向遗留文件扩展名：

```bash
# ASP / ASP.NET classic
curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*.asp&output=json&fl=timestamp,original&filter=statuscode:200&collapse=urlkey&limit=500"

# PHP
curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*.php&output=json&fl=timestamp,original&filter=statuscode:200&collapse=urlkey&limit=500"

# JSP / .NET aspx / CGI / Coldfusion
for ext in aspx jsp cgi cfm; do
  echo "=== .$ext ==="
  curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*.${ext}&output=json&fl=timestamp,original&filter=statuscode:200&collapse=urlkey&limit=200"
done

# JSON / XML config (sometimes leaks endpoints + creds)
for ext in json xml yml yaml ini conf; do
  echo "=== .$ext ==="
  curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*.${ext}&output=json&fl=timestamp,original&filter=statuscode:200&collapse=urlkey&limit=100"
done

# Anything indexed (broad sweep — useful for legacy enumeration)
curl -sk "https://web.archive.org/cdx/search/cdx?url=${D}/*&output=json&fl=timestamp,original&filter=statuscode:200&collapse=urlkey&limit=10000"
```

遗留的 `.asp` / `.cfm` / `.jsp` URL 常暴露：被遗忘的管理面板、旧的用户枚举端点、遗留认证流程、易受 SQL 注入的参数。与当前 DNS 交叉比对——许多遗留主机现已 NXDOMAIN，但这些 URL 路径有时会在改名后的主机上继续存在。

### 16.24 常见前缀子域扫描（主动、低可检测性）

经验表明：**被动证书透明度枚举（crt.sh / VirusTotal / Subfinder）会遗漏 20–40% 的高价值子域**，原因包括 (a) 许多内部主机使用不暴露 FQDN 的泛域名证书，(b) 一些主机从未签发过公共证书（仅 HTTP 或自签名），(c) 刚配置不久的主机尚未传播到 CT 日志镜像。

**始终将被动枚举与主动前缀探测配合使用。** 可检测性：低（每主机单次 A 记录查询；无端口扫描、无 HTTP）。

**高产出前缀列表（按真实评估项目的命中率排序）：**

```
www, mail, webmail, smtp, imap, pop, owa, autodiscover, ftp, sftp,
vpn, sslvpn, gateway, gp, globalprotect, citrix, fortinet, anyconnect,
api, app, apps, mobile, m,
portal, login, sso, idp, iam, identity, accounts, oauth, auth, adfs,
admin, manage, console, dashboard, cp, cpanel,
intranet, internal, hr, payroll, finance, sap, erp, crm, helpdesk, servicedesk,
support, help, kb, status, monitoring, grafana, kibana, prometheus,
docs, wiki, confluence, jira, bitbucket, gitlab, jenkins, sonar, nexus,
git, svn, repo, code,
dev, test, staging, stg, qa, uat, sandbox, preprod, preview, demo,
careers, jobs, vacancies, recruit, eapps,
shop, store, ecommerce, checkout, payments, pay, billing,
old, legacy, archive, backup, beta, v1, v2, classic,
cdn, static, assets, media, img, files, downloads, public,
ns, ns1, ns2, dns, mx, mx1, mx2,
zoom, teams, slack, lync, sip, voice, meet,
eproc, tender, tenders, suppliers, vendor, vendors, procurement, purchase
```

**单行命令（PowerShell）：**
```powershell
$D = "target.example"
$prefixes = @("www","mail","webmail","owa","autodiscover","ftp","vpn","sslvpn","gateway","api","app","portal","login","sso","idp","iam","identity","accounts","oauth","auth","adfs","admin","intranet","hr","sap","erp","crm","support","help","status","grafana","kibana","docs","wiki","jira","jenkins","gitlab","dev","test","staging","stg","qa","uat","sandbox","preprod","preview","careers","jobs","eapps","old","legacy","beta","tender","suppliers","procurement")
foreach ($p in $prefixes) {
  $r = Resolve-DnsName "$p.$D" -Type A -ErrorAction SilentlyContinue
  if ($r) {
    $ips = ($r | ? {$_.IPAddress}).IPAddress -join ","
    "$p.$D -> $ips"
  }
}
```

**单行命令（bash + dig）：**
```bash
D="target.example"
for p in www mail webmail owa autodiscover ftp vpn sslvpn gateway api app portal login sso idp iam identity accounts oauth auth adfs admin intranet hr sap erp crm support help status grafana kibana docs wiki jira jenkins gitlab dev test staging stg qa uat sandbox preprod preview careers jobs eapps old legacy beta tender suppliers procurement; do
  IP=$(dig +short A "$p.$D" | head -1)
  [ -n "$IP" ] && echo "$p.$D -> $IP"
done
```

**批量 DNS 方法（对大型前缀列表更快）：**
```bash
# Generate candidate FQDNs from a wordlist; resolve in parallel via puredns
puredns resolve <(awk -v d="$D" '{print $1"."d}' assetnote-best-dns-wordlist.txt) -r resolvers.txt
```

**从每个命中中提取什么：**
- IP / IP 段 → ASN 查询（§28.1）→ 确认目标自有还是托管在别处。
- 对 `vpn.*` / `gateway.*` / `gp.*` / `globalprotect.*` / `citrix.*` → 在单独的评估范围下标出以进行主动厂商指纹识别（§16.16）。
- 对 `api.*` / `app.*` → 作为 §16.1–16.10 webapp 探测的种子。
- 对 `staging.*` / `dev.*` / `uat.*` → 作为 §16.5 常开 HTTP 检查的种子（常有更弱的认证 + 调试端点）。
- 对 `intranet.*` / `eapps.*` / `eproc.*` / 类似内部应用短名 → 公网 intranet 发现项（常为 MEDIUM；见 §40）。

**真实评估验证：** 在一次内部冒烟测试中，前缀扫描发现了 `vpn.`、`api.`、`intranet.`、`staging.`、`support.`、`eapps.`、`eproc.`、`autodiscover.`——这些都被 crt.sh 遗漏（或返回 502）。应将被动 + 主动视为**互补，而非替代**。

---

