---
name: hunt-business-logic
description: Hunting skill for business logic vulnerabilities. Built from 25 cited public bug bounty reports. Covers coupon-race-stacking (Instacart, Stripe, Reverb), negative-quantity-in-cart price tampering (Upserve, Eternal/Zomato), decimal/fraction price-field overflow (Shipt), client-side checkout amount trust on PayPal redirect (WordPress.org), price-per-unit mass-assignment (Krisp), and archived-price swap / cart-TOCTOU (Stripe). Use when hunting business logic — heavy emphasis on financial-impact-demonstrated cases.
sources: hackerone_public, github
report_count: 25
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-business-logic/SKILL.md](../../../../skills/hunt-business-logic/SKILL.md)

## 皇冠明珠目标

业务逻辑漏洞在那些金融交易、身份验证和访问控制相交织并产生现实后果的平台上回报最高。最有价值的目标包括：

- **电子商务与支付平台**（Valve/Steam、Shopify）——支付流程操纵、免费商品、价格篡改
- **市场与零工经济应用**（Airbnb、Uber）——身份/验证绕过，从而引发欺诈或不安全交互
- **分级访问的 SaaS**（Mozilla Monitor）——绕过验证，在无授权情况下解锁监控功能
- **高流量消费类应用**（Snapchat、Yelp）——绕过速率限制，实现大规模垃圾信息、枚举或滥用

会产生回报的资产类型：结账流程、订阅端点、回调/验证系统、webhook 处理器、暴露在互联网上的员工/内部门户，以及任何信任客户端提供的数据来做授权决定的端点。

---

## 攻击面信号

**需要关注的 URL 模式：**

- `/checkout`, `/order`, `/subscribe`, `/payment`, `/verify`, `/confirm`, `/callback`
- `/internal`, `/employee`, `/summit`, `/staff`, `/admin` —— 意外公开的内部页面
- `/api/v*/payment`, `/api/v*/notify`, `/webhook` —— 支付提供商回调
- 接受 `X-Forwarded-For`、`X-Real-IP`、`CF-Connecting-IP` 请求头的端点

**响应/响应头信号：**

- `Set-Cookie` 携带与购物车或订单数据绑定的、未经验证的会话状态
- 响应中出现支付提供商名称：`Smart2Pay`、`Stripe`、`PayPal`、`Braintree`
- 经由第三方支付页面的重定向链（在途数据机会）
- 订阅/验证端点返回 `200 OK`，且没有 CAPTCHA 或令牌

**JS 模式：**

- 前端 bundle 中硬编码的内部 URL（`/employee/`、`/staff/`、`/internal/`）
- 在提交到服务端之前于客户端计算价格
- 只在客户端执行的验证逻辑（`if (verified) { ... }`）
- 不带防 CSRF 令牌或限流令牌的 `fetch('/api/subscribe', { method: 'POST', body: ... })`

**技术栈信号：**

- 带有草稿/未发布渠道页面的 Shopify 店面
- 使用基于 IP 的速率限制、但没有会话/账户绑定的应用
- 没有 HMAC 签名校验的支付 webhook
- 在启用功能前不验证所有权的短信/电话回调流程

---

## 分步挖掘方法论

1. **测绘所有认证边界。** 爬取目标站点。识别提供已认证内容的页面/端点（员工门户、高级功能、订单页面），并以未认证状态逐一测试。查找已被索引进 JS bundle 或由 robots.txt/sitemap.xml 链接的内部页面。

2. **识别每一个验证流程。** 枚举：邮件验证、电话/短信验证、支付验证、CAPTCHA、年龄门槛。对每一个流程测试：如果完全跳过验证步骤会发生什么？如果在一个不同账户上重放有效令牌会发生什么？

3. **测试每个表单上的限流控制。** 对每个 POST 端点（subscribe、login、OTP、search），发送 50+ 次快速请求。变换：移除 cookie、轮换 `X-Forwarded-For` / `X-Real-IP` 请求头、更改 `User-Agent`。检查服务器是否使用来自请求头的 IP 而非连接 IP。

4. **拦截并篡改支付流程。** 使用 Burp Suite 拦截浏览器、应用与支付提供商之间的每个请求。识别在何处设置价格、货币、订单 ID 或状态字段。尝试将金额修改为 $0.01，或将货币改为低价值货币。查找接受支付确认的 POST-back/webhook 端点 —— 测试它们是否校验 HMAC/签名。

5. **测试电话/回调号码验证。** 每当平台接受回调号码时，测试：你能否将其设置为一个你并不拥有的号码？平台是否仅凭提交就调用/发送短信给该号码并授予信任？尝试将其设置为受害者的号码。

6. **检查无保护的员工/内部界面。** 在 Shodan、GitHub、JS bundle 和 Wayback Machine 中搜索内部子域名/路径引用。测试未认证访问。检查这些界面是否允许下单、访问数据或提升权限。

7. **验证业务影响。** 对每个发现项（finding），确定：这是否导致财务损失、未授权访问或数据暴露？记录端到端的利用链。

---

## Payload 与检测模式

**通过轮换请求头绕过速率限制：**

```bash
# Rotate X-Forwarded-For to bypass IP rate limiting
for i in $(seq 1 100); do
  curl -s -X POST https://target.com/api/subscribe \
    -H "X-Forwarded-For: 10.0.0.$i" \
    -H "X-Real-IP: 10.0.0.$i" \
    -H "Content-Type: application/json" \
    -d '{"email":"victim+'"$i"'@example.com"}' \
    -o /dev/null -w "%{http_code}\n"
done
```

**支付篡改 —— 修改在途价格：**

```http
POST /payment/initiate HTTP/1.1
Host: target.com

amount=0.01&currency=USD&order_id=12345&product_id=99
```

```bash
# Look for unvalidated webhook endpoints
curl -X POST https://target.com/payment/callback \
  -H "Content-Type: application/json" \
  -d '{"status":"success","amount":"0.01","order_id":"12345","transaction_id":"fake-txn"}'
```

**未认证的内部页面发现：**

```bash
# Check robots.txt and sitemap for internal paths
curl -s https://target.com/robots.txt | grep -iE "(disallow|allow)" 
curl -s https://target.com/sitemap.xml | grep -iE "(employee|internal|staff|summit|admin)"

# Grep JS bundles for internal paths
curl -s https://target.com/assets/app.js | grep -oE '"/[a-zA-Z0-9/_-]{3,50}"' | sort -u
```

**邮件验证绕过：**

```bash
# Skip the verification step: hit the post-verification API endpoint directly
# with an unverified session. If it succeeds, the gate is UI-only.
curl -s -X POST https://monitor.target.com/api/monitoring/enable \
  -H "Cookie: session=<your_unverified_session>" \
  -H "Content-Type: application/json" \
  -d '{"email":"victim@example.com"}'

# Replay verification token on different account
curl -X POST https://target.com/verify \
  -d 'token=VALID_TOKEN_FROM_ACCOUNT_A&email=account_b@example.com'
```

**针对客户端逻辑问题的 grep 模式：**

```bash
# Find price calculations in JS
grep -iE "(price|amount|total|cost)\s*[=*+]" app.js

# Find internal URLs in JS bundles
grep -oE '"/(employee|internal|staff|admin|summit)[^"]*"' *.js

# Find unvalidated IP header usage in server code
grep -iE "x-forwarded-for|x-real-ip|cf-connecting-ip" src/ -r
```

---

## 常见根因

1. **服务端信任客户端提供的金融决策数据。** 开发者将价格计算下放给前端，或在表单/URL 中透传金额字段，而不在服务端对照权威来源（产品数据库）重新校验。

2. **验证只在 UI 中强制执行，而非 API。** 前端把功能藏在验证闸门之后，但后端 API 端点在未验证状态下仍完全可用 —— 任何已认证请求都能成功。

3. **基于 IP 的速率限制读取可伪造的请求头。** 开发者使用 `request.headers['X-Forwarded-For']` 而非真实连接 IP 实现速率限制，使得通过操纵请求头即可轻易绕过。

4. **支付 webhook 缺乏签名校验。** 开发者实现 "success" webhook 时未校验支付提供商提供的 HMAC 签名，任何人都能 POST 一个伪造的成功通知。

5. **内部/员工页面未做访问控制。** 内部工具被部署到生产域名却没有认证中间件，要么因为开发者笃信隐蔽性（未公开列出的 URL），要么因为忘记为新路由应用认证。

6. **电话/回调验证是建议性的，而非强制性的。** 系统接受一个电话号码并信任任何提交它的人，而不确认提交者拥有或控制该号码。

7. **草稿/渠道专属店面继承了完整的下单功能。** 像 Shopify 这样的平台允许为特定渠道（员工活动）创建未公开列出但下单功能完全可用的店面，只要知道 URL 即可下单。

---

## 绕过技巧

| 防御措施             | 绕过方式                                                                                                                                                   |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 基于 IP 的速率限制   | 每次请求轮换 `X-Forwarded-For`、`X-Real-IP`、`True-Client-IP`、`CF-Connecting-IP` 请求头                                                                   |
| 订阅表单上的 CAPTCHA | 优先使用基于请求头的绕过；如果 CAPTCHA 只存在于 Web 表单，直接调用底层 API 端点                                                                            |
| 邮件验证闸门         | 直接访问验证后的 API 端点；重放有效令牌；检查 `verified=true` 是否是客户端设置的 cookie/参数                                                               |
| 支付金额服务端校验   | 将货币改为低价值货币；用 $0.00 或负数金额测试；操纵订单 ID 以引用不同产品                                                                                  |
| Webhook HMAC 校验    | 用无签名/空签名请求头测试（校验到底有没有强制执行 —— 修改后的 payload 只有在未校验时才会“通过”）；重放一个未修改的已捕获 webhook 来测试缺失的幂等性/防重放 |
| 内部页面的认证       | 先尝试未认证访问；再尝试用低权限账户；再尝试路径穿越变体（`/employee/../employee/`）                                                                       |
| 电话验证（发送 OTP） | 提交他人的号码而不做 OTP 验证；检查系统是在提交时授予信任还是在 OTP 确认时授予信任                                                                         |

---

## Gate 0 验证

在撰写任何报告之前，回答以下三个问题：

1. **攻击者现在能做什么？**
   要具体："未认证用户可以以 $0 成本下单实物商品"，或"攻击者可以绕过邮件验证，并在不拥有任何邮箱的情况下监控任意邮箱地址"，或"攻击者可以向任意地址发送无限量的订阅邮件"。含糊的影响 = 拒绝。

2. **受害者失去了什么？**
   指出具体的、可归因的损失：财务损失（免费商品、欺诈性支付）、隐私损失（电话号码被冒用、未授权监控）、服务滥用（通过绕过速率限制发起垃圾信息活动），或安全降级（未验证的身份被信任以执行敏感操作）。如果损失纯属理论，重新评估严重等级。

3. **能否从头开始 10 分钟内复现？**
   创建一个新账户（或完全不使用账户）。按照你记录的步骤操作。达成影响。如果你无法用写下的步骤在 10 分钟内端到端可靠复现，你的方法论就不完整 —— 在提交前继续改进。

---

## 真实影响示例

**场景 1 —— 通过暴露的内部店面获取免费实物商品（Shopify 风格）**
一个员工峰会页面被部署到公开的 Shopify 店面，作为向员工分发免费书籍的私有渠道。该 URL 可通过 JS bundle 分析或链接分享被发现。访问该 URL 的匿名用户无需任何认证即可浏览并完成结账，收到由公司承担费用的实物商品。影响：每笔订单造成直接财务损失，若未及时发现可能被批量下单。

**场景 2 —— 通过在途篡改操纵支付（Valve/Steam 风格）**
某支付流程在重定向到第三方支付提供商（Smart2Pay）之前，通过客户端控制的参数传递订单金额和货币。通过在 Burp Suite 中拦截该重定向并修改金额字段，攻击者可以支付 $0.01 完成真实支付，而应用的 webhook —— 缺乏 HMAC 校验 —— 会接受提供商的确认并将完整的商品/服务记入账户。影响：严重的财务损失；攻击者以近乎零成本获得完整价值的商品/服务，且可无限重复。

**场景 3 —— 绕过邮件验证进行未授权监控（Mozilla 风格）**
某泄露监控服务在为某地址启用监控告警前要求进行邮件验证。验证检查在 UI 流程中强制执行，但底层 API 接受任何地址的监控设置请求（只要会话有效）—— 完全跳过了验证步骤。攻击者可以为自己并不拥有的邮箱地址设置监控，从而收到受害者账户的泄露通知数据（可能包括凭据暴露状态）。影响：隐私侵犯；攻击者在目标不知情或未同意的情况下，获得关于目标邮箱是否出现在泄露中的情报。

---

## 已公开披露报告引用（回填 +5 —— 2016-2023）

以下真实、经核实的漏洞赏金/协同披露案例扩展了本技能。这五个案例都具有可量化的财务影响角度（展示了实际 $ 损失，或可量化的平台范围暴露面）。

8. **Stripe —— 费用折扣竞态兑换**（[H1 #1849626](https://hackerone.com/reports/1849626)）
   - 子类：优惠券/折扣竞态多重兑换 + 金融原语
   - Payload：Stripe Support 应用了一笔一次性的 $20,000 费用抵扣。研究人员捕获了 "accept-discount" POST 请求，并通过 Burp Turbo Intruder 并行重放 30 次，每次接受都会向账户重新入账
   - 根因：折扣接受端点缺失幂等性；对 (account_id, discount_id) 没有唯一约束
   - 年份：2023 —— **$5,000**，修复前累计了 $600,000 的无手续费交易（按 3% 抽成率约合 $18,000 实际 Stripe 损失）

9. **Reverb.com —— 礼品卡竞态多重兑换**（[H1 #759247](https://hackerone.com/reports/759247)）
   - 子类：礼品卡 / 商店余额竞态兑换
   - Payload：单张有效礼品卡，通过 Turbo Intruder 从 10 个套接字并行 POST 到 `/redeem`。余额入账达到面值的 N 倍
   - 根因：gift_card 表上没有行级锁；余额扣减与入账位于不同事务中
   - 年份：2019 —— **$1,500**

10. **Upserve / OLO —— 负数量价格操纵**（[H1 #364843](https://hackerone.com/reports/364843)）
    - 子类：购物车负数量价格篡改
    - Payload：`POST /api/order {"items":[{"id":1,"qty":1,"price":50},{"id":2,"qty":-3,"price":50}]}` —— 订单总额计算为 `-$100`，在支付捕获时下限归零为 ~$0，餐品仍会履约
    - 根因：服务端用 `qty * price` 相乘却没有 `qty >= 1` 守卫
    - 年份：2018 —— 该子类的教科书级引用（仅确认致谢的项目）

11. **Krisp —— 通过 PUT 篡改降低每席位费用**（[H1 #1446090](https://hackerone.com/reports/1446090)）
    - 子类：每单位价格批量赋值 / 数量折扣操纵
    - Payload：`PUT /v2/seats` 请求体包含一个服务端信任的 `price` 字段。将其设为 `price=1` 而非 $60。订阅更新，计费引擎按每席位 $1 收取 100 个席位的费用
    - 根因：服务端从请求体读取价格，而非根据 plan_id 查询；典型的批量赋值
    - 年份：2021 —— Stripe 计费 SaaS 定价暴露

12. **Stripe —— 在流程中途切换以使用归档价格支付**（[H1 #1328278](https://hackerone.com/reports/1328278)）
    - 子类：购物车状态 TOCTOU / 先取消后交付（结账时的价格版本竞态）
    - Payload：商户归档一个旧价格（例如 $5，而新价格为 $50）。买家通过新的 payment-link 开始结账，然后在流程中途将 `price_id` 切回归档价格。Stripe 收取 $5；订阅仍按新层级开通
    - 根因：payment-link 校验 "is active"，price 对象校验 "exists" —— 但缺少 "price.active AND price ∈ link.allowed_prices" 的连接条件
    - 年份：2021 —— Stripe Medium（按订阅反复发生的损失）

---

## 相关技能与利用链

- **`hunt-race-condition`** —— 逻辑流程中的每一个唯一性/配额检查都是竞态候选。利用链原语：业务逻辑（优惠券/余额/促销）+ 竞态条件 → 通过 Turbo Intruder 在单个 TCP 包中兑换优惠券 N 次。
- **`hunt-idor`** —— 信任客户端提供标识符（order_id、tenant_id、beneficiary_id）的逻辑流程与 IDOR 直接重叠。利用链原语：业务逻辑跳过步骤 + 对 beneficiary_id 的 IDOR → 从受害者账户转出资金。
- **`hunt-api-misconfig`** —— 步骤跳过和验证绕过常常与批量赋值字段相邻。利用链原语：业务逻辑邮件验证跳过 + API 批量赋值（`verified:true, role:admin`）→ 无需控制邮箱的 ATO。
- **`hunt-ato`** —— 密码重置、邮箱变更和恢复流程中的逻辑缺陷是核心 ATO 路径。利用链原语：业务逻辑（邮箱变更无需重新认证即可接受）+ `hunt-ato` 路径 2 → 静默替换受害者邮箱 → 密码重置到攻击者邮箱。
- **`security-arsenal`** —— 加载业务逻辑探测清单（负数量、小数溢出、货币切换、通过直接 URL 导航跳过步骤、状态机反向）和 Always-Rejected 列表，以避免提交自己造成的 bug。
- **`triage-validation`** —— 应用 7-Question Gate（尤其是 Q4“这是否能由外部攻击者在没有不现实前提条件的情况下利用？”）：逻辑漏洞需要具体的金额/PII/状态影响，而不仅仅是“流程看起来很奇怪”。
