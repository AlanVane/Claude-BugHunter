---
name: hunt-session
description: "Hunt Session Management vulnerabilities — session fixation (no regeneration on login), insufficient invalidation on logout / password-change / email-change, predictable or low-entropy session IDs, JWT-as-session with no exp/revocation, refresh-token rotation/reuse-detection gaps, OAuth/SSO session linkage, device-bound-session (DBSC) downgrade, and cookie attribute issues (Secure/HttpOnly/SameSite/__Host-). Validate with TWO real sessions (attacker A + victim B), body-diff every 200, and OOB confirmation for theft chains. Medium to Critical (fixation→admin hijack, no-invalidation→persistent ATO)."
sources: hackerone_public, portswigger_research, owasp_wstg
report_count: 2
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-session/SKILL.md](../../../../skills/hunt-session/SKILL.md)

## 自主测试优先级

**缺少 HttpOnly 的 cookie 会被自动检测到——请把主动测试集中在生命周期失效上（影响更高）。**

**模式 1——会话在登出后仍存活（最常见的高价值发现项）：**

1. 登录并记录会话 token/cookie 值
2. 调用登出端点（`/logout`、`POST /api/logout` 等）
3. 尝试使用旧的会话 token 访问受保护资源（`/api/me`、`/dashboard`、`/account`）
4. 如果返回 200 且带用户数据 → 登出时未使会话失效 = ATO 持久化

**模式 2——登录时未重新生成会话（会话固定）：**

1. GET 任意页面以获取一个认证前的会话 token/cookie
2. 向登录端点 POST 有效凭据
3. 比较登录之前与之后的会话 token
4. 如果 token 未变化 → 会话固定漏洞

**模式 3——会话在修改密码后仍存活：**

1. 登录 → 记录会话 A 的值
2. 通过账户设置端点修改密码
3. 在受保护端点上重放会话 A
4. 如果返回 200 → 凭据变更时 token 未轮换 = 持久化 ATO（与 XSS/cookie 窃取组合时是严重利用链）

**Content-type：** 登录和会话端点各不相同——REST API 使用 `application/json`，传统 Web 表单使用 `application/x-www-form-urlencoded`。如果第一次返回了意外的响应，两种都试一下。

**证据：** 使用一个本应已失效的会话 token，访问受保护资源得到带用户数据的 200 响应，即可确认该发现项。

---

# HUNT-SESSION — 会话管理

## 高价值目标

会话固定导致管理员劫持 = 严重。会话在修改密码后仍存活 = 高危到严重（被盗 cookie 造成持久化 ATO，而受害者以为自己通过重置密码已经撤销了访问）。

**价值最高的利用链：**

- **会话固定**——服务器接受客户端设置的会话 ID，且登录时不会重新生成 → 攻击者预植入一个 ID，受害者完成认证，攻击者利用这个已认证的会话 → 持久化 ATO。
- **登出时未失效**——调用 `/logout` 后旧 token 仍可用 → 窃取窗口永不关闭。
- **密码/邮箱变更时未失效**——被盗会话在受害者的“我觉得我被黑了，让我重置一下”之后仍然存活 → 持久化 ATO。这是赏金最高的单类会话漏洞。
- **refresh token 重用但无轮换检测**——泄露的 refresh token 可以永久铸造新的 access token；没有重用检测意味着合法用户之后的刷新不会撤销攻击者的分支。
- **可预测 / 低熵的会话 ID**——顺序化、由时间戳或 userId 派生的 ID → 暴力枚举或计算其他用户的会话。
- **JWT 用作会话且无 `exp` / 无撤销列表**——被盗 JWT = 永久访问；登出只是装饰。

---

## 依据——塑造每个阶段的模式

下文没有编造的 CVE/报告 ID。以下是本技能所编码的*有名称、公开记录的*模式：

- **会话固定、登录 CSRF、认证时不重新生成**——OWASP WSTG-SESS-03 / WSTG-SESS-01；经典的 ACROS / Mitja Kolšek 会话固定论文。影响最高的变体：固定 SSO/管理员用户的会话。
- **SameSite=Lax 的兄弟子域 CSRF 触达会话状态**——Argo CD **CVE-2024-22424**（来自兄弟子域的顶层跨站导航会携带 Lax cookie）。当会话 cookie 仅依赖 `SameSite=Lax` 作为其唯一 CSRF 防御时使用此模式。
- **refresh token 轮换与自动重用检测**——Auth0/IETF OAuth-Security-BCP 模型：已轮换的 refresh token 一旦被重放，必须使*整个 token 家族*失效。缺失这一点 = 需要证明的核心漏洞。
- **设备绑定会话凭据（DBSC）**——W3C/Chrome DBSC 草案将会话绑定到 TPM/设备密钥。测试*降级*：当 DBSC 挑战被剥离时，服务器是否仍接受非绑定 cookie？
- **Cookie 属性加固**——OWASP WSTG-SESS-02；`__Host-`/`__Secure-` 前缀依据 RFC 6265bis。缺少 `HttpOnly` 只有在存在真实 XSS/DOM sink 时才算发现项（与 `hunt-xss`/`hunt-dom` 串接）。
- **熵**——NIST SP 800-63B 要求会话标识符熵至少 64 位。任何可解码为计数器/时间戳/userId 的内容都应视为发现项，无论长度如何。

交叉引用：ATO 串接 → `hunt-ato`；JWT alg/kid 篡改 → `hunt-api-misconfig`；OAuth code/state 缺陷 → `hunt-oauth`；CSRF 机制 → `hunt-csrf`；cookie 窃取 sink → `hunt-xss` / `hunt-dom`。

---

## 攻击面信号

```
Set-Cookie: session=...            # name varies: sid, JSESSIONID, connect.sid,
                                   # PHPSESSID, ASP.NET_SessionId, laravel_session, _csrf
/login /logout /api/login /oauth/token
/auth/refresh /api/token/refresh   # refresh-token rotation surface
/account/change-password /settings/email
?sid= ?session= in URL             # session-in-URL → leaks via Referer/logs (finding)
```

```
# Header signals worth flagging immediately:
Set-Cookie: session=abc; Path=/                 # no HttpOnly/Secure/SameSite
Set-Cookie: session=abc; SameSite=None          # None without Secure = rejected by modern browsers, but flag
Set-Cookie: __Host-sess=...; Secure; Path=/     # GOOD — hard to fixate
Sec-Session-Registration: ...                   # DBSC in play → test downgrade
```

---

## 逐步挖掘方法论

> **双会话规则。** 每一项失效/固定断言都要用真实流程捕获的**两个具体会话**来证明——攻击者 **A** 与受害者 **B**——绝不用硬编码的占位符字符串。下面的辅助函数从 `curl` 的 Netscape jar 中捕获真实 cookie。

```bash
TARGET=target.com
JAR_A=$(mktemp); JAR_B=$(mktemp)

# Robust session-cookie extractor: handles #HttpOnly_ prefix lines and any
# cookie name (sid/JSESSIONID/connect.sid/PHPSESSID/...). Prints name=value.
get_cookie () {  # $1=jar  $2=name-regex (default: common session names)
  local jar="$1" re="${2:-session|sid|sess|JSESSIONID|connect\.sid|PHPSESSID|laravel_session}"
  awk -v re="$re" '
    /^#HttpOnly_/ { sub(/^#HttpOnly_/,""); }   # strip jar HttpOnly marker
    /^#/ { next }                              # skip remaining comments
    NF>=7 && $6 ~ re { print $6"="$7 }         # field6=name field7=value
  ' "$jar" | tail -1
}
```

### 阶段 1——会话固定（登录时重新生成）

```bash
# Step 1: grab a pre-auth session the SERVER hands an anonymous client.
curl -s -L -c "$JAR_A" "https://$TARGET/login" -o /dev/null
PRE=$(get_cookie "$JAR_A"); echo "pre-auth: $PRE"

# Step 1b (stronger): can we FORCE an arbitrary ID? attacker-chosen value.
FIX="session=AAAAdeadbeefAAAA"

# Step 2: authenticate while CARRYING the pre-auth/forced cookie (reuse same jar).
curl -s -L -c "$JAR_A" -b "$JAR_A" -X POST "https://$TARGET/login" \
  -d "username=attacker@example.com&password=CorrectHorse1" -o /dev/null
POST=$(get_cookie "$JAR_A"); echo "post-auth: $POST"

# DECISION:
#  - If $POST == $PRE (value unchanged across the auth boundary) AND that value
#    now returns authenticated data → FIXATION. The server reused the anon ID.
#  - If the forced $FIX value is accepted and authenticates → CRITICAL fixation
#    (attacker controls the ID; no email/XSS needed to plant it).
AUTH=$(curl -s -L -b "$JAR_A" "https://$TARGET/api/me")
echo "$AUTH" | head -c 200
```

**误报防护：** 值*发生变化*并不自动意味着安全——有些应用会轮换可读的 cookie，但仍保留一个由第二个 cookie 索引的服务端稳定会话。对完整的 `Set-Cookie` 集合做差异比较，并确认*旧*值确实已经作废（阶段 2）。同时确认 `/api/me` 返回的是*你的*身份，而不是通用的 200/落地页。

### 阶段 2——登出时失效

```bash
# A logs in for real (fresh jar), capture A's live session.
curl -s -L -c "$JAR_A" -X POST "https://$TARGET/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"attacker@example.com","password":"CorrectHorse1"}' -o /dev/null
A=$(get_cookie "$JAR_A"); echo "A=$A"

# Baseline: what does an authenticated /api/me look like for A? (capture body, not just code)
BEFORE=$(curl -s -L -b "$JAR_A" "https://$TARGET/api/me")

# Logout A.
curl -s -L -b "$JAR_A" -X POST "https://$TARGET/api/logout" -o /dev/null

# Replay A's OLD cookie value explicitly (do NOT reuse the jar — logout may have
# overwritten it). Compare body + code against the authenticated baseline.
AFTER=$(curl -s -L -H "Cookie: $A" "https://$TARGET/api/me" -w '\n[%{http_code}]')
echo "AFTER: $AFTER"
```

**误报纪律（强制）：**

- 不要信任状态码。缓存/边缘的 200 或通用 SPA 外壳会对所有人返回 200。对 `AFTER` 与 `BEFORE` 做**响应体差异比较**——只有当 `AFTER` 仍包含 A 的*唯一身份标识*（邮箱、user-id、CSRF token、账户名）时，该发现项才成立。
- 用**负向对照**确认：随机/垃圾 cookie 值绝不能返回相同的已认证响应体。如果垃圾值也返回带用户数据的 200，则该端点并不受会话门控，这里没有发现项。
- 在**短暂延迟**后并从**不同 IP** 重新测试——有些服务器在下次访问时才惰性过期，或将会话固定到 IP。

### 阶段 3——密码/邮箱变更时失效（持久化 ATO 的核心）

```bash
# This is the real two-session flow. A = attacker holding a stolen/old session.
# B = the victim who changes their password believing it revokes access.
# (In a real engagement A is a session you legitimately captured for a TEST account
#  that you also control as B — never use a real third party.)

# 1) Log the TEST account in as session A, capture it.
curl -s -L -c "$JAR_A" -X POST "https://$TARGET/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"victim@example.com","password":"OldPass!1"}' -o /dev/null
SESSION_A=$(get_cookie "$JAR_A"); echo "SESSION_A=$SESSION_A"
BEFORE=$(curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/api/profile")

# 2) Log the SAME account in as session B (separate jar = "the victim's browser").
curl -s -L -c "$JAR_B" -X POST "https://$TARGET/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"victim@example.com","password":"OldPass!1"}' -o /dev/null

# 3) Victim (session B) changes the password.
curl -s -L -b "$JAR_B" -X POST "https://$TARGET/api/change-password" \
  -H 'Content-Type: application/json' \
  -d '{"old_password":"OldPass!1","new_password":"BrandNew!2"}' -o /dev/null

# 4) THE TEST: replay the OLD SESSION_A captured in step 1.
AFTER=$(curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/api/profile" -w '\n[%{http_code}]')
echo "AFTER pw-change: $AFTER"
```

**判定与误报纪律：**

- 只有当 `AFTER` 返回 200 **且**响应体仍包含该账户的唯一数据（与 `BEFORE` 做响应体差异）时，发现项才得到确认。在公开/SPA 路由上仅有一个 200 不构成证据。
- 再次运行**垃圾 cookie 负向对照**，以证明该端点受会话门控。
- 对**邮箱变更**（`/settings/email`）和**登出所有设备**重复完全相同的流程——应用经常使*执行操作的*会话（B）失效，却不让*兄弟*会话（A）失效。这种兄弟会话存活正是 `hunt-ato` 串接的持久化 ATO 原语。
- **严重性门槛：** 如果修改密码端点也缺少当前密码 / MFA 提权步骤（参见 `hunt-mfa-bypass`），A 可以从只读升级为完全接管 → 升级严重性。

### 阶段 4——Cookie 属性分析

```bash
curl -sI -L "https://$TARGET/" | grep -i '^set-cookie'
```

- 缺少 **HttpOnly** → cookie 可通过 `document.cookie` 读取。只有与真实的 XSS/DOM sink **串接**时才算发现项（`hunt-xss`/`hunt-dom`）——记录下来，不要作为高危单独报告。
- 缺少 **Secure** → cookie 会通过明文 HTTP 发送；与 `hunt-tls-network`（降级/HSTS 缺口）配合，形成网络攻击者利用链。
- 缺少 **SameSite** / `None` → CSRF 可达；`SameSite=Lax` 可通过兄弟子域的顶层导航绕过（Argo CD **CVE-2024-22424** 这一类）→ 交给 `hunt-csrf`。
- 缺少 **`__Host-` / `__Secure-` 前缀** → 会话可从子域或非安全上下文被覆盖/固定；前缀的存在基本能消除 cookie 固定，因此把其*缺失*标记为阶段 1 的前置条件。

### 阶段 5——会话 ID 熵

```bash
# Collect a LARGE sample (200+) of freshly-issued IDs. -L is required: a 302
# /login often sets the cookie on the redirect target, not the first response.
N=200; SAMP=$(mktemp)
for i in $(seq 1 $N); do
  J=$(mktemp)
  curl -s -L -c "$J" "https://$TARGET/login" -o /dev/null
  get_cookie "$J" | cut -d= -f2- >> "$SAMP"
  rm -f "$J"
done
sort "$SAMP" | uniq -d | head            # duplicates = catastrophic (re-use)
awk '{print length($0)}' "$SAMP" | sort -n | uniq -c   # length distribution
```

然后进行分析，不要用肉眼判断：

- **顺序化 / 单调**——对解码后的值执行 `sort -n`；稳定的 +1/+N 增量 = 可预测。
- **可解码结构**——对每个 ID 执行 `base64 -d` / 十六进制解码，查找内嵌的 `userId`、Unix 时间戳或 PID。
- **比特熵**——把原始字节输入 `ent` 或 `dieharder`；NIST SP 800-63B 要求 ≥64 位。10 个样本远远不足以断言任何结论——收集数百个。
- **误报防护：** 一个看起来很随机的长 token 并不能证明其强度；只有结构化解码加上大样本熵估计才算。反过来，一个每字符熵很高但很短的 token 可能仍然安全——要测量，而不是数长度。

### 阶段 6——用 JWT 作为会话

```bash
JWT="eyJ..."        # captured from Authorization: Bearer or a cookie
# Decode header + payload safely (base64url padding fix).
b64url(){ local s="${1//-/+}"; s="${s//_//}"; printf '%s' "$s===" | base64 -d 2>/dev/null; }
b64url "$(cut -d. -f1 <<<"$JWT")" | jq .   # header: alg, kid
b64url "$(cut -d. -f2 <<<"$JWT")" | jq .   # claims: exp, iat, sub, jti
```

- **缺少 `exp` 或过期时间在多年之后** → 无过期。**缺少 `jti`** → 服务器无法维护撤销列表 → 登出无法真正撤销。
- **撤销测试：** 登出，然后对 `/api/me` 重放*同一个* JWT。如果仍返回该用户 → token 无法在服务端撤销；这就是 JWT 会话持久化发现项。做响应体差异，避免被缓存的 200 误导。
- **篡改（alg/kid/密钥混淆）归 `hunt-api-misconfig` 负责**——把 `jwt_tool $JWT -T` / `-X a` 交给那里，不要在这里重复。

### 阶段 7——Refresh Token 轮换与重用检测

```bash
# 1) Obtain a refresh token (login or /oauth/token), then rotate it once.
RT1=$(curl -s -L -X POST "https://$TARGET/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"victim@example.com","password":"OldPass!1"}' | jq -r '.refresh_token')

# 2) Use RT1 to mint a new access token — server SHOULD return a rotated RT2.
R2=$(curl -s -L -X POST "https://$TARGET/auth/refresh" \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT1\"}")
RT2=$(jq -r '.refresh_token' <<<"$R2"); echo "rotated? RT1!=RT2 -> $([ "$RT1" != "$RT2" ] && echo yes || echo NO-ROTATION)"

# 3) REUSE-DETECTION test: replay the OLD RT1 again (simulating the leaked token).
REPLAY=$(curl -s -L -X POST "https://$TARGET/auth/refresh" \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT1\"}" -w '\n[%{http_code}]')
echo "RT1 replay: $REPLAY"

# 4) Then confirm RT2 was KILLED by the replay (correct BCP behaviour invalidates
#    the whole family). If RT2 still works after RT1 was replayed → no family-revocation.
curl -s -L -X POST "https://$TARGET/auth/refresh" \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT2\"}" -w '\n[%{http_code}]'
```

**发现项：** 不轮换（RT1==RT2）= 可长期窃取的凭据；有轮换但**没有**重用检测（重放 RT1 仍能铸造 token，或 RT2 在重放后仍存活）= 符合 OAuth Security BCP 的泄露 token 持久化漏洞。**OOB 注意事项：** 如果怀疑 RT 经由 SSRF/日志/JS bundle 泄露，用 `hunt-ssrf`/`hunt-source-leak` 确认该 token 的可达范围，而不是靠猜测。

### 阶段 8——OAuth/SSO 会话关联与 DBSC 降级

```bash
# SSO linkage: after IdP callback, is the app session bound to the IdP session?
#  - Log out at the IdP only; replay the app session cookie. Still 200 with user
#    data → app session outlives the IdP session (single-logout gap).
# DBSC downgrade: if responses carry Sec-Session-Registration / Sec-Session-Id,
#  strip the device-bound proof header and replay the plain cookie:
curl -s -L -H "Cookie: $A" "https://$TARGET/api/me" -w '\n[%{http_code}]'
#  If the plain (non-bound) cookie is still accepted → device-binding is advisory,
#  not enforced → a stolen cookie defeats DBSC entirely.
```

把 OAuth 的 `state`/`redirect_uri`/code 注入交给 `hunt-oauth`；本阶段只覆盖*会话层*的绑定。

---

## 利用链表

| 会话发现项                                 | 可串接至                                             | 影响                            |
| ------------------------------------------ | ---------------------------------------------------- | ------------------------------- |
| 会话固定（强行设置无 `__Host-` 的 cookie） | 诱骗管理员/SSO 用户在植入的 ID 上完成认证            | 管理员会话接管（严重）          |
| 登出/修改密码时未失效                      | `hunt-xss`/`hunt-dom` 窃取 cookie → 重放仍存活的会话 | 持久化 ATO，跨越受害者的重置    |
| refresh token 无重用检测                   | 泄露的 RT（SSRF/日志/bundle）→ 无限铸造 access token | 持久化 ATO，在修改密码后仍存活  |
| 仅有 `SameSite=Lax`                        | 兄弟子域顶层导航（CVE-2024-22424 类）→ CSRF          | 状态变更 / 登录 CSRF → 会话固定 |
| JWT 无 `exp`/`jti`                         | 窃取 token，无服务端撤销                             | 永久访问                        |
| 接受 DBSC 降级                             | 尽管有设备绑定仍可窃取普通 cookie                    | 击破唯一的窃取缓解措施          |
| 可预测 ID                                  | 计算/暴力枚举其他用户的会话                          | 跨用户 ATO                      |

---

## 验证（本仓库误报纪律）

在声称任何会话发现项之前：

- **两个真实会话，而非占位符**——每一项固定/失效断言都使用上面 `curl` 流程捕获的 A 和 B。
- **做响应体差异，绝不只看状态码**——没有账户唯一身份标识出现在响应体中并与已认证基线比较之前，200 毫无意义。
- **负向对照**——垃圾/随机 cookie 在“存活”cookie 成功的地方必须失败；否则该端点并未受会话门控，不构成发现项。
- **缓存/边缘检查**——带缓存破坏参数并从第二个 IP 重新请求；排除边缘缓存或 IP 固定的 200。
- **窃取链需 OOB 确认**——当影响依赖于外带 cookie/token（XSS、SSRF、日志泄露）时，用 Collaborator 确认收到，而不是直接断言。
- **静态 vs 状态**——`HttpOnly`/`Secure`/`SameSite` 缺失只是*策略*观察；只有与真实利用原语（XSS、网络 MITM、CSRF）配对后才作为高危报告。单独的属性缺口为低危/信息级。

**严重性：**

- 会话固定 → 管理员/SSO 接管：**严重**
- 密码/邮箱变更时未失效，或 refresh token 重用无检测：**高危 → 严重**（若 MFA/提权步骤同样缺失则升级）
- 可预测/重复的会话 ID：**高危**
- 登出时未失效：**中危 → 高危**（取决于窃取途径）
- 单独的 `HttpOnly`/`SameSite` 缺失：**低危/信息级**，直到串接利用
