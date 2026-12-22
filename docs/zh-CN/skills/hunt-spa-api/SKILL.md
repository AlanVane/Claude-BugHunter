---
name: hunt-spa-api
description: Discover a single-page-app's hidden backend API from its public JS bundle, then test that API for broken access control / missing authentication. One of the highest-yield web plays in modern recon — SPAs ship their entire backend route map to the browser, and the API behind them is frequently missing the auth middleware the login page implies. Built from an authorized engagement where this play found an unauthenticated financial API that an ASM scan reporting hundreds of "Criticals" completely missed. Use whenever a target serves a JS-heavy SPA (React/Vue/Angular/Next), an "app"/"console"/"dashboard"/"portal" subdomain, or any `*api*` host shows up in recon. Leaked build artifacts (source maps / .env / .git / asset-manifest) are owned by hunt-source-leak; API version-inventory and behavioral diffing by hunt-shadow-api; this skill owns mapping a live SPA's backend routes from its JS bundle and testing them for broken access control / missing auth.
sources: authorized-engagement
curation: uncited
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-spa-api/SKILL.md](../../../../skills/hunt-spa-api/SKILL.md)

## 何时使用本技能

触发条件：

- 目标主机返回一个很小的 HTML 外壳 + 很大的 `/static/js/*.js` 或 `/_next/static/*` bundle（React/Vue/Angular/Next/Svelte SPA）
- 你看到一个名为 `console`、`app`、`dashboard`、`portal`、`admin`、`panel`、`manage`、`internal` 的子域名
- 侦察发现任何 `*api*`、`*-api*`、`api.*` 主机
- 登录页面由 OAuth/SSO 管控（*前端*认证并不能告诉你*API*是否强制认证）

核心洞察：**SPA 是后端 API 的客户端，并且它会向任何查看源码的人暴露该 API 的完整地图——主机、路由，有时还有密钥。** 登录页面受保护并不意味着它背后的 API 会校验 token。认证通常在前端*网关/登录*处强制执行，而在 API 的某个*路由组*中缺失。

不要因为“应用需要登录”就跳过这个——那恰恰是它最有价值的时候。

---

## 打法（5 步）

### 1. 拉取外壳 + 枚举 bundle

```bash
curl -s https://console.target.com/ -o index.html
# React/CRA:
grep -oE '/static/js/[^"]+\.js' index.html
# Next.js:
grep -oE '/_next/static/[^"]+\.js' index.html
# generic:
grep -oiE 'src="[^"]+\.js[^"]*"' index.html
```

下载每一个 bundle（它们可能有数 MB——没关系，全都是路由数据）：

```bash
mkdir bundles
for j in $(grep -oE '/static/js/[^"]+\.js' index.html | sort -u); do
  curl -s "https://console.target.com$j" -o "bundles/$(echo "$j"|tr '/' '_')"
done
```

### 2. 从 bundle 中收集 API 主机、路由和密钥

```bash
B=bundles/*.js
# Backend API hosts (incl. dev/beta/staging variants — often weaker auth)
grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[a-z0-9/_-]*' $B | sort -u
# Versioned API base paths
grep -ohiE '/api/v[0-9]+/?' $B | sort -u
# Route literals — minified bundles store routes as STRING segments, not full URLs.
# Grep for quoted "resource/action" strings:
grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' $B | tr -d '"' \
  | grep -iE '(login|user|account|order|billing|invoice|payment|deal|report|token|otp|password|reset|admin|profile|auth|upload|export|role|permission|dashboard|wallet|finance|sales)' | sort -u
# Secrets (validate before trusting — most AIza keys are Maps/analytics, not Auth)
grep -ohiE '(AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|apiKey["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"']+)' $B | sort -u
```

**注意：** 压缩器会把路由存成拼接的字符串片段（例如 `"account/payment/list"`），而不是完整的 `/api/v2/...` URL——所以天真的 `/api/v*` grep 什么也找不到。要 grep **资源词路由字符串**，然后自己补上前缀。

**懒加载（异步）分块——不要止步于 HTML 引用的 bundle。** CRA/webpack SPA 在 index.html 中只引用 runtime+main+vendor；编号的异步路由分块名字位于 main.js 的 chunk map 中并在运行时加载，因此只从外壳 grep `/static/js/*.js` 会把路由覆盖范围截断为急切加载的分块。

```bash
grep -oE '[0-9]+:"[a-f0-9]+"' bundles/*main*.js        # {chunkId:"hash"} pairs
# reconstruct /static/js/<id>.<hash>.chunk.js, download each, re-run route/host/secret harvest
# asset-manifest.json (if present) lists them all -> hunt-source-leak
```

### 3. 建立对照——找到一个确实有闸门的端点

在声称任何东西有漏洞之前，先向一个你预期应当受保护的端点发送未认证请求，并记录*正确*的拒绝长什么样：

```bash
curl -s -X POST https://api.target.com/api/users -H 'Content-Type: application/json' -d '{}'
# secure → {"error":"Missing or invalid authorization header"} or HTTP 401
```

这就是你的差异基准。一个兄弟 API（例如第二个 API 主机，或同一主机上的不同路由组）是理想的对照——相同的技术栈，因此不同的响应 = 真实的授权缺口，而不是怪癖。

### 4. 对每个路由族分别以未认证方式测试两种方法

对每一个发现的路由，都带上**没有 `Authorization` 头**发送请求，并与对照比较：

```bash
for r in <routes>; do
  curl -s -o /tmp/r -w "[%{http_code}] $r\n" -X POST -H 'Content-Type: application/json' -d '{}' "https://api.target.com/api/v2/$r"
done
```

解读：

- **`401`/`"Missing authorization"`** → 有闸门（正确）。继续下一个。
- **`200` 且带数据** → 未认证数据暴露。**发现项。**
- **`400 "field X is mandatory"`** → 该路由在没有认证检查的情况下处理了你的请求并到达了*业务逻辑校验* → **认证绕过；最少化地提供该字段以确认。**
- **`200` + 冗长的数据库/堆栈错误**（例如 `PROCEDURE db_x.sp_y does not exist`）→ 未认证即到达数据层；这也是 SQLi 攻击面信号。
- **必填字段名为 `is_admin` / `is_internal` / `requested_by` / `role_id` / `account_type`** → **授权由客户端提供的参数推导**——设置特权标志即可自我提权。Critical 级别。

### 5. 转向并（最小化地）证明

- 一个端点返回的 ID（`account_id`、`order_id`、`deal_id`）就是*其他*端点消费的键——它们证明整个路由器都可达，而不只是单个路由。
- 测试 `dev-`/`beta-`/`staging-` API 变体——它们常常认证更弱或被禁用。
- 检查响应头：`Access-Control-Allow-Origin: *` 会加剧问题（任何 web 源都能从受害者浏览器读取它）。
- **停在最小必要证明。** 少量记录（或一个 `totalCount`）就能确认缺失的检查。不要枚举整张表——参见 `redteam-mindset` 的数据最小化边界。发现项是缺失的认证，而不是数据量。

---

## “SSO 登录后面的 API”究竟意味着什么

一种常见且危险的架构：

- `console.target.com`（SPA）→ 登录是 **Entra/Okta/Google OAuth**（看起来很严密）。
- `api.target.com`（后端）→ 一些路由组强制校验 bearer token，**另一些路由组忘了加中间件。**

如果 API 不在每条路由上独立校验 token，前端登录就只是演戏。无论登录 UI 锁得多紧，始终直接、裸地测试 API。

---

## 反模式

- **“应用需要登录，所以 API 一定有保护。”** 不对——直接未认证地测试 API。这正是重点。
- **“压缩过的 bundle，读不了。”** 你不需要读它——grep 主机/路由/密钥即可。5 分钟。
- **“`/api/v1/foo` 返回 404，所以这里没有 API。”** 基础路径错了或方法错了。试试 `/api/`、`/api/v2/`、用 POST 而不是 GET，以及 bundle 中确切的路由字符串（Express 的 404 会回显路径——用它来校准）。
- **“找到 AIza 密钥 → 严重密钥。”** 先验证——大多数是 Maps/analytics 密钥（identitytoolkit 上的 `CONFIGURATION_NOT_FOUND` = 未启用 Auth）。不要过度声称。
- **一旦拿到 200 就转储整个数据集。** 停在 PoC。`redteam-mindset`。
- **把账户创建 / 写入端点当作“证明”。** 读取端点就能在无需创建状态的情况下证明认证缺口。绝不要 POST `create`/`signup`/`upload` 来“演示”——那是破坏性写入，需要明确的逐操作授权。

---

## 相关技能与利用链

- **`hunt-api-misconfig`** — 映射 API 之后，按路由运行更广泛的错误配置矩阵（方法篡改、批量赋值、JWT 算法混淆）。
- **`hunt-idor`** — `account_id`/`order_id` 转向会直接进入跨已发现路由的 IDOR 测试。
- **`hunt-source-leak`** — sourcemap（`*.js.map`）可重建原始源码以更深入提取路由/密钥；同样的采集能力。
- **`hunt-nextjs`** — 对于 Next.js 目标，在本技能之上叠加中间件绕过（`x-middleware-subrequest`）和 `/_next/data` 路由测试。
- **`redteam-mindset`** — 数据最小化边界支配第 5 步：证明缺失的检查，不要外带整张表。
- **`recon-scope-triage`** — 测试之前先确认 API 主机确实属于目标（不要误打同名的第三方 API）。
