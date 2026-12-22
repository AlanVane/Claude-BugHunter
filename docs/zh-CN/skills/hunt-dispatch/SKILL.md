---
name: hunt-dispatch
description: Skill-set loader for /hunt orchestrator. Fingerprints the target, picks the right platform attack skills, and loads the Red Team or WAPT skill set. Use when /hunt has just received a mode answer (redteam or wapt + blackbox|greybox) and needs to load the appropriate skills and print the taxonomy. Not for direct user invocation.
sources: community
report_count: 0
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-dispatch/SKILL.md](../../../../skills/hunt-dispatch/SKILL.md)

# hunt-dispatch

用于 `/hunt` 的技能集加载器。一个概念（加载哪些技能），一个位置。

## 评估项目（engagement）上下文

下方加载的每个技能都在同一个框架下运行，且该框架适用于整个会话：

- **已授权且受范围约束。** 操作者在调用 `/hunt` 时声称为指定范围提供了书面授权。
  测试始终停留在该范围内。范围外的主机会终止本次运行，
  而不是扩大范围。
- **产出是一项发现项（finding），而不是漏洞利用。** 交付物是证明缺陷存在且可复现的证据，
  写法应便于所有者修复。足以证明影响即可，不要更进一步。
- **修复才是重点。** 这些技能存在的目的，是让拥有缺陷的人将其修复。

在此声明这一框架，是因为它是每次 `/hunt` 运行在加载任何 `hunt-*` 技能之前都会经过的关口。
它不是一个提示词，也无需回答。

调用约定：

```
hunt-dispatch mode=redteam
hunt-dispatch mode=wapt box=blackbox
hunt-dispatch mode=wapt box=greybox
```

## 步骤 0：404 基线（所有模式，强制，在任何枚举之前）

在对**任何**路径进行探测之前，为**每台**主机运行此项。每台主机只需一个请求，
而且它是整个工具包中成本最低的误报消除手段。

许多现代资产环境（CDN 后面的 SPA / Next.js / React 前端）会对不存在的路径返回
**HTTP 200 及应用外壳**。因此状态码本身什么也证明不了。如果没有记录对照组，
那么在其实不存在这些路径的主机上，`/.well-known/security.txt`、
`/api/revalidate`, `/__nextjs_original-stack-frame` 和 `/__nextjs_launch-editor`
全都会“存在”。

```bash
for H in $HOSTS; do
  # two independent bogus paths — if they agree, that IS the soft-404 signature
  for P in /zzz-nope-12345 /qqq-other-98765; do
    printf "%-34s %-20s " "$H" "$P"
    curl -sk -m 12 -o /tmp/b -w "%{http_code} %{size_download} " "https://$H$P"
    shasum /tmp/b | cut -c1-12
  done
done
```

每台主机记录：**状态码、字节长度、响应体哈希**。这三元组就是对照基线。

**规则：在响应与对照基线不同之前，任何路径都谈不上“被发现”。**
与对照组哈希一致的 200 是软 404。响应体与对照组不同的 404 可能是
真实的处理程序。比较响应体，绝不只比较状态码。

按主机重新推导基线：它在同一资产环境中也可能不同。在一次评估项目中，
两台提供*同一*应用的主机返回的软 404 响应体大小差异极大，
因此从一台主机取得的对照组在另一台主机上毫无意义。
若某个框架渲染不同的回退响应，还要**按路径深度**重新推导，
例如 `/x` 和 `/a/b/x`。

边缘页面不是源站发现项：CDN 返回的“Access Denied”/“Unsupported Request”响应体
意味着请求从未到达应用。将其归类为边缘
行为，然后继续。

## 步骤 1：指纹识别（仅红队）

为**每台**存活主机做指纹识别，而不只是根域。对于多主机 / 通配符目标，
平台技能路由必须由所有 banner 驱动，而不是由某一台主机的 banner 决定。

使用 `-L`（跟随重定向）：身份提供商和 CDN 信号
（`login.microsoftonline.com`、`okta`、`auth0`、CDN banner）经常位于 30x 之后，
因此不跟随重定向的 `curl -sI` 会静默漏掉这些匹配。同时获取响应头和落地页 HTML
（`__NEXT_DATA__`、`VIEWSTATE`、`laravel_session`、`Ignition`，框架标记存在于响应体中，
而不是响应头里）。

```bash
HOSTS="$TARGET"
if [ -f "recon/$TARGET/live-hosts.txt" ]; then
  HOSTS=$(cat "recon/$TARGET/live-hosts.txt")
fi
for H in $HOSTS; do
  echo "=== $H ==="
  # -L follow redirects, -D - dump headers, -o body; cap body to keep context small
  curl -sSL -m 12 -D - -o /tmp/fp_body "https://$H" 2>/dev/null | tr -d '\r'
  # surface body-only platform markers
  grep -aoE '__NEXT_DATA__|/_next/|VIEWSTATE|rO0[AB]|laravel_session|Ignition|Telescope|Whitelabel|/actuator|application/grpc|socket\.io|swagger|\.js\.map' \
    /tmp/fp_body | sort -u
done
rm -f /tmp/fp_body
```

如果 `live-hosts.txt` 不存在，该循环仍会针对 `$TARGET` 运行一次。记录每个信号
来自哪台主机：在主机 B 上匹配到的平台技能，并不意味着
主机 A 运行该技术栈。

查找以下信号 → 平台技能的映射关系：

```
okta.com | auth0.com | pingidentity         →  okta-attack
login.microsoftonline.com | outlook | sts   →  m365-entra-attack
pulse | fortinet | ivanti | citrix          →  enterprise-vpn-attack
vsphere | vcenter | :9443                   →  vmware-vcenter-attack
amazonaws | azure | googleapis | gcp        →  cloud-iam-deep
github.com/<org>/                           →  supply-chain-attack-recon
.apk | play.google.com                      →  apk-redteam-pipeline
MongoDB | mongoose | CouchDB | Redis        →  hunt-nosqli
?page= | ?file= | ?path= | php wrapper      →  hunt-lfi
rO0A | VIEWSTATE | rememberMe cookie        →  hunt-deserialization
Access-Control-Allow-Origin header          →  hunt-cors
/forgot-password | /reset | X-Forwarded    →  hunt-host-header
?redirect= | ?next= | ?return= | ?url=     →  hunt-open-redirect
OTP | /verify | /2fa | no-rate-limit        →  hunt-brute-force
Set-Cookie session | PHPSESSID              →  hunt-session
Active Directory | LDAP | OpenLDAP | ADFS  →  hunt-ldap
__NEXT_DATA__ | /_next/ | buildId           →  hunt-nextjs
X-Powered-By: Express | Node.js | .js stack →  hunt-nodejs
postMessage | dangerouslySetInnerHTML        →  hunt-dom
WebSocket | ws:// | socket.io               →  hunt-websocket
gRPC | :50051 | application/grpc            →  hunt-grpc
laravel_session | Ignition | Telescope       →  hunt-laravel
X-Application-Context | Whitelabel | /actuator → hunt-springboot
:6443 | :10250 | :2379 | kubectl            →  hunt-k8s
.github/workflows | Jenkins | GitLab CI     →  hunt-cicd
.js.map | swagger.json | /.env              →  hunt-source-leak
HSTS missing | SPF | DMARC | AXFR           →  hunt-tls-network
```

### 冲突消解与加载预算

真实目标几乎总会同时返回多个信号，例如单台主机可能同时出现
Cloudflare（CDN）+ `login.microsoftonline.com`（重定向）+ `__NEXT_DATA__`
（Next.js 前端）+ `amazonaws`（源站）。盲目加载所有匹配项
可能拉入 20 多个技能并撑爆上下文窗口，让高价值技能
淹没在噪声中。请应用以下优先级和上限：

**优先级顺序（优先加载最高层级，到达上限即停止）：**

```
tier 1  identity / SSO fabric    okta-attack, m365-entra-attack
        (own the auth boundary — highest blast radius if compromised)
tier 2  perimeter appliances     enterprise-vpn-attack, vmware-vcenter-attack
        (pre-auth RCE / direct internal foothold)
tier 3  cloud / IAM              cloud-iam-deep, hunt-cloud-misconfig
        (credential → lateral movement)
tier 4  app framework / stack    hunt-nextjs, hunt-nodejs, hunt-laravel,
        hunt-springboot, hunt-aspnet, hunt-sharepoint
tier 5  protocol / class signals hunt-nosqli, hunt-lfi, hunt-deserialization,
        hunt-cors, hunt-host-header, hunt-open-redirect, hunt-grpc,
        hunt-websocket, hunt-dom, hunt-k8s, hunt-cicd, hunt-source-leak,
        hunt-tls-network, hunt-ldap, hunt-brute-force, hunt-session
```

**加载预算：平台技能的加载上限为 8 个。** 如果匹配超过 8 个，保留
层级最高的 8 个并舍弃其余；在分类块的 `deferred:` 下列出
被舍弃的技能，以便后续按需加载。

**去重规则（避免为同一证据加载两个技能）：**

- 仅凭 CDN banner（Cloudflare/Akamai/Fastly）**不构成**平台匹配：它
  指纹识别的是边缘层，而不是应用。不要为此加载技能；只需为
  `hunt-cache-poison` / `hunt-http-smuggling` 记下该线索，模式集已经包含这两个技能。
- **响应头/源站**中的 `amazonaws` / `azure` / `googleapis` → `cloud-iam-deep`。
  若同一字符串以**泄露密钥/JSON 出现在 JS bundle 或 APK 中** → 仍为
  `cloud-iam-deep`，但标记为活跃凭据线索（更高优先级，对该主机而言 tier 3
  提升为 tier 1）。
- 同一主机上同时出现框架标记（`__NEXT_DATA__`、`laravel_session`）和通用类别
  信号（`?redirect=`、`Access-Control-Allow-Origin`）→ 加载框架技能（tier 4），
  并**仅当仍有预算时**保留类别技能；
  WAPT/redteam 模式集已无条件加载常见类别技能。

## 步骤 2：加载技能集

通过 Skill 工具按顺序调用每个技能。

### mode=redteam

常驻技能（优先加载）：

```
redteam-mindset
mid-engagement-ir-detection
```

平台技能（第二加载，取决于步骤 1 的指纹匹配）：

```
okta-attack
m365-entra-attack
enterprise-vpn-attack
vmware-vcenter-attack
cloud-iam-deep
supply-chain-attack-recon
apk-redteam-pipeline
```

支撑技能（按需加载：仅当本次运行有扫描器/CVE 线索时）：

```
exploit-research
```

高影响 hunt-* 技能集（第三加载）：

```
hunt-rce
hunt-sqli
hunt-ssrf
hunt-ato
hunt-auth-bypass
hunt-saml
hunt-oauth
hunt-mfa-bypass
hunt-file-upload
hunt-http-smuggling
hunt-cloud-misconfig
hunt-sharepoint
hunt-aspnet
```

报告格式：`redteam-report-template`（subject / observations / description / impact / recommendation / poc）。

### mode=wapt

常驻技能：

```
bb-methodology
security-arsenal
triage-validation
```

完整 hunt-* 技能集（所有 OWASP 相关）：

```
hunt-xss             hunt-sqli            hunt-ssrf            hunt-idor
hunt-csrf            hunt-xxe             hunt-rce             hunt-graphql
hunt-oauth           hunt-saml            hunt-mfa-bypass      hunt-auth-bypass
hunt-ato             hunt-file-upload     hunt-business-logic  hunt-race-condition
hunt-llm-ai          hunt-api-misconfig   hunt-ssti            hunt-cache-poison
hunt-http-smuggling  hunt-subdomain       hunt-cloud-misconfig hunt-misc
hunt-aspnet          hunt-sharepoint      hunt-ntlm-info
hunt-lfi             hunt-nosqli          hunt-deserialization
hunt-cors            hunt-host-header     hunt-open-redirect
hunt-brute-force     hunt-session         hunt-ldap
hunt-nextjs          hunt-nodejs          hunt-dom
hunt-websocket       hunt-grpc            hunt-laravel
hunt-springboot      hunt-k8s             hunt-cicd
hunt-source-leak     hunt-tls-network
hunt-jwt-crypto      hunt-forgot-password hunt-captcha-bypass
hunt-shadow-api      hunt-spa-api         hunt-fintech-graphql
hunt-clickjacking    hunt-html-injection
hunt-rag-vector      hunt-exceptional-conditions
```

报告格式：`report-writing`（若目标位于 bugcrowd，则使用 `bugcrowd-reporting`）。

box=greybox：凭据已由 `/hunt` 捕获，可在会话记忆中获取。

**在凭据验证通过之前，不要在整个已认证的 hunt-* 技能集上做扇出。**
`/hunt` 只负责提示并存储凭据（commands/hunt.md），它并不确认凭据是否可用。
用失效的、受 MFA 保护的或角色错误的凭据去触发每一个已认证测试，
会浪费整次运行并产生错误的“无认证攻击面”结论。
先运行一次低成本的认证预检：

```bash
# session-cookie creds: one authenticated GET against an identity echo endpoint
curl -sS -m 12 -b "$SESSION_COOKIE" "https://$TARGET/api/me" -w '\n%{http_code}\n'
#   200 + your username/email  → live session, role visible in body
#   401/403                    → dead or insufficient — STOP, re-auth

# bearer/JWT creds: same probe with Authorization
curl -sS -m 12 -H "Authorization: Bearer $TOKEN" \
  "https://$TARGET/api/me" -w '\n%{http_code}\n'

# raw user/pass: drive the real login flow once, capture Set-Cookie, then echo
#   watch for an MFA / step-up challenge in the response — if present, the creds
#   alone do not yield an authenticated session (see memory: operator-capability)
```

从预检确认三件事，并为 hunt-* 技能记录下来：

1. **存活**：认证探测返回 200，而非 401/403。
2. **角色/权限**：`/api/me`（或等价端点）的响应体显示预期的
   角色/租户/作用域。IDOR 和授权测试需要一个已知的基线身份；
   悄无声息就是管理员或只读的凭据会扭曲每一项授权发现项。
3. **未受 MFA 限制**：登录未停在 2fa/step-up 挑战上。如果停住了，
   你持有的是凭据而**不是**会话：按最小能力处理，并在声称已认证可达之前
   与操作者确认。

如果预检失败，**不要**静默地以 blackbox 继续：应抛出
“greybox creds did not validate (HTTP {code} / MFA challenge)”，以便操作者
重新提供。只有在预检干净通过后：才将验证过的会话应用到每个
已认证测试。

## 步骤 3：分类打印（仅在会话开始时一次）

输出一个确定性的块。纯文本、小写、冒号分隔、无装饰。

### mode=redteam

```
loaded for red team: {N} skills
  mindset:    redteam-mindset
  platform:   {fingerprint-matched skills (<=8, tier order), or "none detected"}
  deferred:   {platform skills past the 8-cap, or omit line if none}
  auth:       hunt-ato, hunt-auth-bypass, hunt-saml, hunt-oauth, hunt-mfa-bypass
  inj:        hunt-rce, hunt-sqli, hunt-ssrf, hunt-file-upload
  infra:      hunt-http-smuggling, hunt-cloud-misconfig
  stack:      hunt-sharepoint, hunt-aspnet
  ir:         mid-engagement-ir-detection
```

### mode=wapt

```
loaded for wapt ({blackbox|greybox}): {N} skills
  inj:        hunt-xss, hunt-sqli, hunt-ssrf, hunt-rce, hunt-xxe, hunt-ssti, hunt-file-upload
  authz:      hunt-idor, hunt-auth-bypass, hunt-ato
  auth:       hunt-oauth, hunt-saml, hunt-mfa-bypass
  api:        hunt-graphql, hunt-api-misconfig
  logic:      hunt-business-logic, hunt-race-condition
  infra:      hunt-http-smuggling, hunt-cache-poison
  recon:      hunt-subdomain
  cloud:      hunt-cloud-misconfig
  ai:         hunt-llm-ai
  stack:      hunt-aspnet, hunt-sharepoint, hunt-ntlm-info
  misc:       hunt-misc, hunt-csrf
  reporting:  bb-methodology, security-arsenal, triage-validation
```

## 子代理范围继承

若漏洞挖掘的任何部分委托给子代理，范围**不会**隐式继承。
每个子代理提示词都必须携带：

1. **授权主机列表，逐字照抄，作为数据。** 不要写“目标资产”，不要写
   "*.target.com"：必须是明确列表。子代理无法推断边界。
2. **发现主机规则：** 在运行中途发现的主机（通过 CT 日志、CSP 响应头、
   JS bundle、CNAME 链、错误消息）**仅上报**。解析 DNS、
   记录、交回。在操作者重新授权之前，绝不探测、绝不写入。
3. **一份执行动作端点的拒绝列表，且在任何允许列表之前应用。**
   首先按名称中的动词拒绝：`refund`、`settle`、`payout`、`transfer`、`adjust`、
   `disburse`、`create`、`update`、`delete`、`rotate`、`reset`、`send`、`initiate`、
   `generate`、`process`。之后才允许读形态的名称。顺序很重要：
   像 `refund/batch/status` 这样的路径匹配了读形态关键词 "status"，
   但它实际上是退款路由；若先应用允许列表就会去探测它。
4. **把 "read-only" 明确写成禁止动词**，而不是当作形容词。"read-only
   通常被理解为“不要具有破坏性”，这并不能阻止代理
   向名称以 `generate*` 开头的端点发送 `{}` 并在生产环境创建一条
   真实记录。

**来自一次授权评估项目的教训：** 某个子代理被明确告知 READ-ONLY，却仍然
(a) 在生产环境创建了一条真实记录，因为它以为 `{}` 会返回
校验错误；以及 (b) 向一个从未出现在授权列表中的云存储桶写入了一个对象
（该桶在父提示词中只是为了做 DNS 检查而被提及）。两件事都在
交付物中披露了。修复方式是结构性的：把范围作为数据传递，先按动词拒绝
再按动词允许，并将每台发现的主机都视为范围外，
直到另行通知。

## 步骤 4：将控制权交回 /hunt

分类块打印完毕后，将控制权交回 `/hunt`，由其执行步骤 3（同级委托）和步骤 4（主动测试）。不要在此处运行探测：本技能只负责加载上下文。

## 隐私

绝不回显、记录或持久化：
- SOW / 工作说明书 / 评估项目授权函内容
- 灰盒凭据（由 `/hunt` 保存在会话记忆中，绝不写入磁盘）
- 用户级记忆中的客户标识符

---

## 相关技能与链

- **`bb-methodology`**：当 PART 0 模式确认完成时。工作流原语：`bb-methodology` 确认评估项目类型（红队 vs WAPT vs 漏洞赏金）；其答案直接传入本技能的 `mode=redteam` / `mode=wapt` 调用。
- **`redteam-mindset`** + **`mid-engagement-ir-detection`**：当 `mode=redteam` 被加载时。工作流原语：这些是 redteam 流程步骤 2 最先加载的常驻技能，位于任何平台技能或 hunt-* 技能之前。
- **`okta-attack`** / **`m365-entra-attack`** / **`enterprise-vpn-attack`** / **`vmware-vcenter-attack`** / **`cloud-iam-deep`** / **`supply-chain-attack-recon`** / **`apk-redteam-pipeline`**：当指纹信号匹配时。工作流原语：步骤 1 针对 `recon/<target>/live-hosts.txt` 的 curl 指纹扫描，将 banner / 域名信号映射到这些平台技能中的一个或多个。
- **`hunt-rce`** / **`hunt-sqli`** / **`hunt-ssrf`** / **`hunt-ato`** / **所有其他 hunt-* 技能`**：当正在打印特定模式的技能集时。工作流原语：本技能是加载器；它列出 hunt-* 技能但不运行探测：实际的漏洞挖掘发生在步骤 4 将控制权交回 `/hunt` 之后。
- **`exploit-research`**：当本次运行有扫描器/CVE 线索时（Nessus/OpenVAS 结果、banner 到 CVE 匹配、可改编的公开 PoC）。工作流原语：从 redteam 支撑技能块按需加载；它驱动 scan → research → adapt → prove 循环，随后把尝试交给 `exploit-completion`，或把发现项交给 `triage-validation`。
- **`report-writing`** vs **`redteam-report-template`**：当分类打印指定报告格式时。工作流原语：`mode=wapt` 以 `report-writing` 作为交付格式；`mode=redteam` 则以 `redteam-report-template` 结束。
