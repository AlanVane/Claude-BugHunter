---
name: hunt-race-condition
description: Hunting skill for race condition vulnerabilities. Built from 10 cited public bug bounty reports including modern HTTP/2 single-packet attack cases (James Kettle DEF CON 2023 "Smashing the State Machine"; RyotaK / Flatt Security 10,000-request first-sequence-sync expansion 2024). Covers coupon double-redemption, gift-card double-spend, MFA-OTP-validate race, account-create race, faucet/crypto token double-mint, email-activation race, vote/upvote inflation, password-reset token race, rate-limit bypass via concurrent requests. Use when hunting race conditions, TOCTOU bugs, MFA-bypass-via-timing.
sources: github, hackerone_public, portswigger_research, flatt_security
report_count: 10
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-race-condition/SKILL.md](../../../../skills/hunt-race-condition/SKILL.md)

## 发起竞态 —— 两种原语（与工具无关）

赢得竞态需要请求在*同一*狭窄窗口内抵达——顺序发送永远不会成功。使用单包/同步发送工具：**Burp Repeater** 的 "Send group in parallel"（HTTP/2 单包攻击）、**Turbo Intruder**（`engine=Engine.BURP2`、`gate` 同步），或任何能同时刷新 N 个请求的客户端。有两种形态：

- **相同副本竞态** —— 同时发出同一个请求的 N 个完全相同副本（限额超发：重复消费优惠券/礼品卡、超出每用户一次配额）。成功 = N 个请求中 ≥2 个返回 2xx。
- **不同请求竞态（部分构造）** —— 在一个同步窗口内发出一组不同的请求，并重复多轮。适用于在创建过程中对象已以可用状态存在的“先注册再确认” / TOCTOU 竞态。示例（邮箱验证绕过——注册任意邮箱，然后在构造窗口内用空令牌确认）：
  ```
  Request A:  POST /register   body: csrf=<csrf>&username=hacker&email=anything@exploit.net&password=pw
  Request B:  GET  /confirm    params: token=   (empty)
  Fire A and B together, repeat ~20 rounds.
  ```
  先从 `GET /register` 获取新的 CSRF，然后发出该批次。成功后，以新账户登录并执行目标操作（例如删除用户这类改变状态的管理操作）。空令牌确认会在用户行存在但验证令牌尚未设置时的窗口内获胜。

## 皇冠明珠目标

竞态条件属于高严重性发现项，因为它们打破了防御者很少进行压力测试的金融、访问控制和完整性假设。最高赏金来自：

- **货币/信用系统** —— 重复消费礼品卡、优惠券、推荐奖励、促销信用、钱包余额
- **投票/声誉操纵** —— 对同一内容多次点赞、操纵排行榜或热门算法
- **账户限制绕过** —— 超出免费层配额、绕过邀请/试用激活/API 密钥生成上的“每用户一次”限制
- **权限提升** —— 在用户创建/升级流程中竞态角色分配或权限检查
- **删除绕过** —— 在“标记为待删除”与“实际删除”之间的狭窄窗口读取或渗出数据
- **支付流程** —— 只扣款一次却获得多次履约

**最赚钱的资产类型：** 金融科技应用、带信用/订阅模型的 SaaS 平台、带声誉系统的社交平台、电商结账流程、OAuth/SSO 令牌端点。

---

## 攻击面信号

### URL 模式

```
/vote, /upvote, /like, /favorite
/redeem, /apply-coupon, /use-code, /claim
/purchase, /checkout, /confirm-order, /pay
/transfer, /withdraw, /send-money
/invite, /referral, /accept-invite
/upgrade, /activate, /trial
/delete, /deactivate, /cancel
/follow, /subscribe
```

### 表明后端易发生竞态的响应头

```
X-RateLimit-*        # rate limiting exists, but may not be atomic
X-Request-Id         # each request independently tracked
No Cache-Control     # stateful ops not idempotent
```

### 要搜索的 JavaScript 模式

```javascript
// Single-use action buttons with client-side disable
button.disabled = true
$('#btn').prop('disabled', true)
// Optimistic UI updates (state set before server confirms)
setState({ used: true })
// Sequential async calls without locking
await useVoucher(); await deductBalance();
```

### 技术栈信号

- **Ruby on Rails** 未使用 `with_lock` / `lock!` —— ActiveRecord 默认不加锁
- **Node.js** 使用 async/await 链 —— 非原子的数据库读后写
- **PHP** 未使用 `SELECT ... FOR UPDATE` —— 在遗留代码库中很常见
- **微服务** —— 服务间调用引入天然的 TOCTOU 窗口
- **Redis 计数器** 未使用 Lua 脚本或 `INCR` 原子性检查
- **消息队列** —— 幂等键经常缺失

---

## 逐步漏洞挖掘方法论

1. **枚举一次性或有限次使用的操作** —— 梳理每个强制执行“每用户一次”“数量有限”或“扣减余额”约束的端点。这些是你的主要目标。

2. **理解状态机** —— 对于每个目标操作，识别：(a) 读取了什么状态，(b) 写入了什么状态，(c) 读写之间有什么校验。读写之间的间隙就是你的窗口。

3. **捕获干净的基线请求** —— 用 Burp Suite 拦截并合法执行该操作一次。确认你得到预期的单次使用行为（例如优惠券被标记为已使用，投票只计一次）。

4. **设置并行请求工具** —— 使用以下之一：
   - Burp Suite Repeater → "Send group in parallel"（HTTP/2 单包攻击使用 Turbo Intruder）
   - 使用 `engine=Engine.BURP2` 的 Turbo Intruder 做 last-byte sync
   - 使用 `&` 后台化的 `curl`
   - 带预建连接的 Python `threading` 或 `asyncio`

5. **执行竞态** —— 同时发送 10–50 个相同请求。关键技术：**预连接并缓冲所有请求，同时释放所有请求的最后一个字节**（可用 HTTP/2 时使用单包攻击）。

6. **分析响应** —— 寻找：
   - 本应只有一个成功的多个 `200 OK`
   - 重复的成功消息
   - 数据库约束错误（表明竞态生效但撞上了最后一道防线）
   - 不一致的响应时间（一个快、其余慢 = 串行化；全部同速 = 并行处理）

7. **验证效果** —— 检查实际状态：信用是否被应用了两次？投票计数是否多次递增？优惠券在两次成功后是否仍标记为未使用？

8. **确定可利用窗口** —— 用递减的并行度（5 个请求、3 个请求、2 个请求）重新运行，以理解窗口有多窄以及利用的可靠性。

9. **跨账户类型测试** —— 有时竞态只对新账户、特定订阅层级或特定服务器负载下有效。测试不同条件。

10. **记录可复现性** —— 在报告前记录精确时序、所需的并行请求数量，以及 5 次独立尝试的成功率。

---

## Payload 与检测模式

### Turbo Intruder —— 基础并行竞态

```python
# turbo_intruder_race.py
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)  # HTTP/2 single-packet
    for i in range(20):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')

def handleResponse(req, interesting):
    if '200' in req.status:
        table.add(req)
```

### curl —— 并行请求（bash）

```bash
# Fire 15 simultaneous vote/redeem requests
for i in $(seq 1 15); do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -X POST "https://target.com/api/vote" \
    -H "Cookie: session=YOUR_SESSION" \
    -H "Content-Type: application/json" \
    -d '{"report_id": "12345", "vote": "up"}' &
done
wait
```

### Python asyncio 竞态

```python
import asyncio, aiohttp

async def race_request(session, url, payload, headers):
    async with session.post(url, json=payload, headers=headers) as r:
        return await r.text()

async def main():
    url = "https://target.com/redeem"
    payload = {"code": "GIFT50"}
    headers = {"Cookie": "session=XXXXX"}
    
    async with aiohttp.ClientSession() as session:
        tasks = [race_request(session, url, payload, headers) for _ in range(20)]
        results = await asyncio.gather(*tasks)
    
    for r in results:
        print(r[:100])  # print first 100 chars of each response

asyncio.run(main())
```

### 用于审计源代码的 Grep 模式

```bash
# Look for read-then-write without locking
grep -rn "find_by\|where.*first" --include="*.rb" | grep -v "lock"
grep -rn "SELECT.*WHERE" --include="*.php" | grep -v "FOR UPDATE"

# JavaScript async without atomicity
grep -rn "await.*get\|await.*find" --include="*.js" -A2 | grep "await.*update\|await.*save"

# Python Django ORM without select_for_update
grep -rn "\.get(\|\.filter(" --include="*.py" | grep -v "select_for_update"
```

### HTTP/2 单包检查

```bash
# Verify target supports HTTP/2 (prerequisite for single-packet attack)
curl -sI --http2 https://target.com | grep -i "HTTP/2\|h2"
```

---

## 常见根因

1. **没有原子操作的检查后执行** —— 开发者在两个独立的数据库操作中读取状态（`if voucher.used == false`），然后写入状态（`voucher.update(used: true)`）。任何线程都可能在任一方写入之前读到相同的“未使用”状态。

2. **缺少数据库级锁** —— 使用 `find` 或 `filter` 之类的 ORM 方法而不是 `SELECT ... FOR UPDATE`。修复只需一行，但开发者不会考虑并发问题。

3. **乐观并发而没有版本检查** —— 系统递增计数器或标记记录，却不检查记录自读取以来是否已更改。

4. **微服务 TOCTOU** —— 服务 A 校验资格，服务 B 执行操作。没有共享的原子事务跨越两个服务。

5. **客户端“防护”** —— 开发者在首次点击后用 JavaScript 禁用按钮，并假定这能阻止重复提交。服务端逻辑从未加固。

6. **事务之外的计数器递增** —— 使用 `votes_count += 1; save()` 而不是原子的 SQL `UPDATE SET votes = votes + 1 WHERE id = ?`。

7. **异步后台任务** —— 资格同步检查，履约异步执行。第二个请求在第一个任务完成前就通过了检查。

8. **缓存而不失效** —— 缓存的“用户是否已投票？”检查在缓存未命中窗口内返回过期的 `false`，此时第一次写入尚未传播。

---

## 绕过技术

### 防御者实现什么（以及如何绕过）

**防护：按用户速率限制**

- 绕过：速率限制在操作执行之前检查。同时发送请求——所有请求都会在任何一次被计数之前通过速率限制检查。

**防护：幂等键 / 唯一请求令牌**

- 绕过：如果服务器生成或复用令牌，尝试发送不带令牌的并行请求。或者检查唯一性检查本身是否存在竞态窗口。

**防护：数据库唯一约束**

- 绕过：约束在竞态*之后*捕获重复。在 DB 强制执行之前，前两个请求可能都成功。寻找部分履约——有时一个成功一个报错，但两者都被兑现。

**防护：短时间窗口 / 过期令牌**

- 绕过：预先准备好所有带有效令牌的请求。使用 HTTP/2 单包在一个 TCP 帧内释放全部——服务器会在同一调度器时隙内处理它们。

**防护：基于队列的串行化**

- 绕过：多个队列（或多个消费者消费同一队列）可能拾取重复消息。在窗口内压垮队列以进行测试。

**防护：应用层互斥量 / 锁**

- 绕过：运行多个应用服务器的分布式系统不共享进程内锁。通过不同 CDN 节点或负载均衡服务器向同一端点发送请求。

**防护：应用代码中的“已使用”检查**

- 绕过：检查和更新是分离的。在两个竞态请求的任意更新完成之前，两者的检查都会通过。只有原子的 `UPDATE ... WHERE used=false RETURNING id` 才能真正防止这一点。

---

## Gate 0 验证

在编写报告之前，确认以下三点：

1. **攻击者现在能做什么？**
   你能否用截图或日志证明同一个一次性操作成功执行了不止一次？（例如投票计数显示来自一个用户的 +2、信用余额显示双倍入账、优惠券显示被兑换两次）

2. **受害者会失去什么？**
   是否存在具体、可衡量的损害？财务损失（超额发放信用）、完整性损失（被操纵的排名/投票）或安全损失（授予超出权限的访问）？“计数器涨了两次”只有在该计数器具有现实价值时才成立。

3. **能否从零开始 10 分钟内复现？**
   你能否写一个 20 行的脚本，对新的测试账户运行，并可靠地在至少 3/5 次尝试中演示重复效果？如果它需要你无法可靠控制的完美时机，可利用性声明就很薄弱。

---

## 真实影响示例

### 场景 1：社交平台投票操纵

某漏洞赏金平台的“热门报告”功能允许通过点赞提升报告可见度和研究人员声誉分数。研究人员使用单个 HTTP/2 连接（单包攻击）对同一报告同时发送约 15 个并行点赞请求，得以从单个账户登记 10–15 次投票。这导致报告排名被人工抬高、研究人员声誉分数被操纵，以及平台众包优先级系统被扭曲——直接破坏了平台研判漏洞报告这一核心功能的信任。

### 场景 2：大型社交网络 —— 重复促销操作

在一家大型社交网络（Facebook 级）上，促销或有限次使用操作——例如为一次性安全信用添加手机号，或领取一次性奖励——容易受到同时并行请求的影响。攻击者可以竞态领取端点，多次获得促销利益，给平台造成直接财务损失，并允许大规模欺诈性积累平台货币或利益。考虑到用户规模，即使在修补前的短暂窗口也代表重大的财务暴露。

### 场景 3：云基础设施提供商 —— 资源限制绕过

一家云托管服务商对免费层用户可创建的资源数量（例如 droplet、项目或 API 密钥）实施限制。限制检查和资源创建是非原子操作。通过使用 20 个同时请求竞态创建端点，攻击者绕过了强制执行逻辑，创建了远超其层级限制的资源。这直接转化为未授权的计算消耗、账单欺诈和基础设施滥用——同时影响提供商收入和合法用户的系统稳定性。

---

## 已公开披露报告引用（补充 +9 — 2016-2024）

以下真实且经过验证的漏洞赏金 / 协调披露案例扩展了本技能。四个案例（#4、#11、#12，加上额外引用）使用了现代 **HTTP/2 单包攻击**技术（Kettle DEF CON 31，2023；Flatt Security 2024 扩展）——该技术使今天大多数现代竞态利用变得可行。

4. **GitLab —— CVE-2022-4037 邮箱验证竞态（Kettle DEF CON 31 案例研究）**（[NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-4037) · [PortSwigger Research](https://portswigger.net/research/smashing-the-state-machine)）
   - 子类：密码重置 / 邮箱变更令牌竞态（邮箱验证上的 TOCTOU）
   - 单包 HTTP/2：**是** —— "Smashing the State Machine" 中的旗舰案例研究
   - payload：两个并发的 `POST /-/profile` 请求把邮箱改为两个不同地址；发往地址 A 的验证令牌变成对地址 B 有效，因为状态转换不是原子的
   - 根因：Devise（Rails 认证）在新邮箱持久化之前就构建了确认令牌；并发更新错误路由了令牌
   - 年份：2022（2023 年披露），CVSS 6.4，修补于 15.7.2 / 15.6.4 / 15.5.7

5. **Worldcoin（Tools for Humanity）—— World ID 操作验证竞态**（[Medium 文章](https://medium.com/@gonzo-hacks/the-fast-and-the-curious-finding-a-race-condition-in-worldcoin-621c89bfbd61)）
   - 子类：投票/点赞膨胀（绕过一人一次操作强制）
   - payload：通过 Burp "Send in Parallel" 向验证端点发送约 20 个并行请求
   - 根因：`canVerifyForAction` 追加到数组时没有数据库级锁；修复添加了带原子 UPSERT 的 `nullifiers` 表
   - 年份：2023 —— **$3,000**（High）

6. **Stripe —— 促销码超限兑换**（[H1 #1717650](https://hackerone.com/reports/1717650)）
   - 子类：优惠券重复兑换
   - payload：创建兑换限制 = 1 的促销码；打开同一商家的两个支付链接标签页，两者都应用优惠券，同时点击 Pay → 两者都成功
   - 根因：兑换计数器在扣款后递增，而非与扣款原子地递增；`promotion_code.times_redeemed` 无行级锁
   - 年份：2022 —— **$250**

7. **Stripe —— 费用折扣被多次兑换**（[H1 #1849626](https://hackerone.com/reports/1849626)）
   - 子类：钱包/余额重复消费（Connect 费用折扣可被反复兑换）
   - payload：在一次性促销信用的已消耗标志翻转之前，向兑换端点并行发送 POST 请求
   - 根因：对信用余额对象的非原子检查后扣减
   - 年份：2023 —— **$5,000**，每次兑换约 $600 平台费用损失

8. **Reverb.com —— 礼品卡多次兑换**（[H1 #759247](https://hackerone.com/reports/759247)）
   - 子类：优惠券重复兑换（礼品卡）
   - payload：捕获 `POST /gift_cards/redeem` → 复制 N× → 并行发送 → 单张卡使余额被记入 N×
   - 根因：礼品卡消费标记在余额记入后写入，兑换读取周围没有 `SELECT…FOR UPDATE`
   - 年份：2019 —— **$1,500**（基础性/被广泛引用）

9. **Cosmos / Starport faucet —— 双重铸造竞态**（[H1 #1438052](https://hackerone.com/reports/1438052)）
   - 子类：钱包/余额重复消费（加密 faucet 令牌签发）
   - payload：同时发送 `/faucet/transfer` 请求；Go 函数 `Transfer` 每个请求执行两个状态变更操作，两者都非原子
   - 根因：faucet 处理器未按接收者加锁；transfer() 的读-改-写未串行化
   - 年份：2022 —— **$5,000**（CVSS 9.3）

10. **InnoGames —— 邮箱激活竞态 → 无限钻石**（[H1 #509629](https://hackerone.com/reports/509629)）
    - 子类：推荐滥用倍增器 / 账户创建竞态（一个激活令牌 → 多次“首次激活奖励”发放）
    - payload：在 `token_used` 标志提交前用同一个一次性令牌竞态邮箱激活端点 → 每个获胜请求都发放奖励
    - 根因：令牌消费标志与奖励发放在同一事务中设置，但事务隔离级别过低（READ COMMITTED）
    - 年份：2019 —— **$2,000**

11. **RyotaK / Flatt Security —— "First Sequence Sync" PIN 暴力破解（10,000 请求单包扩展）**（[Flatt Security Research](https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/)）
    - 子类：通过竞态绕过速率限制 / MFA-OTP-验证竞态（6 位 PIN，5 次尝试上限）
    - 单包 HTTP/2：**是** —— 通过跨 IP 分片拆分并同步 TCP first-sequence，将 Kettle 的单包从约 30 个请求扩展到 166 ms 内 10,000 个请求
    - payload：约 10,000 个并发 `POST /verify-pin` 请求在 166 ms 内到达，每个带不同的 4-6 位猜测，全部落在速率限制窗口内
    - 根因：速率限制计数器按请求异步递增；“5 次尝试”闸门在整个批次期间读到过期计数器
    - 年份：2024 —— **必须引用的现代单包示例**

12. **nopCommerce —— CVE-2024-58248 礼品卡重复兑换**（[NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-58248)）
    - 子类：优惠券重复兑换（电商结账 TOCTOU）
    - 单包 HTTP/2：**是** —— 单包攻击可可靠复现
    - payload：两个并行的 `POST /checkout/PlaceOrder` 请求都使用同一张礼品卡 → 两个订单都完成，礼品卡余额只扣减一次
    - 根因：下单代码路径未对礼品卡余额行实现加锁 → 检查后扣减非原子
    - 年份：2024（4.80.0 之前版本）

---

## HTTP/2 单包攻击 —— 深度参考

单包攻击是 2020 年以来发表的最重要的竞态条件技术。它将竞态窗口从“带有 TCP 握手抖动的数十毫秒”压缩到“服务器工作池分发 N 个预缓冲请求所需的时间”——整批通常**低于 1 ms**。这正是现代竞态利用能够对抗此前看似无法竞态的限速、分布式、负载均衡后端的原因。

原始研究：**James Kettle, PortSwigger —— "Smashing the State Machine"（DEF CON 31，2023 年 8 月）** [portswigger.net/research/smashing-the-state-machine](https://portswigger.net/research/smashing-the-state-machine)。2024 扩展：**RyotaK / Flatt Security —— "Beyond the Limit: Expanding Single-Packet Race Condition with First Sequence Sync"** [flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/](https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/)。

### 为什么有效 —— 架构

竞态利用失败有两个原因，它们看起来像同一个问题但不是：

1. **网络抖动** —— 在同一个 TCP 连接上顺序发送的 N 个请求到达服务器时有 0.5–5 ms 的散布，取决于 RTT 和拥塞。
2. **服务端分发顺序** —— 即使所有 N 个请求在同一毫秒内到达，工作池也可能通过负载均衡器或 accept 队列将它们串行化。

单包攻击通过利用 HTTP/2 的两个协议级事实来解决 (1)：

- HTTP/2 在一条 TCP 连接上复用 N 个请求，每个请求批次作为一个 TLS 记录。
- TLS 记录可以携带多个 HTTP/2 `HEADERS` 帧，每个 HEADERS 帧都可以是独立流的最后一帧。

因此，如果你在单条 HTTP/2 连接上预置 N 个请求——**发送所有 HEADERS 帧，除了每个请求的最后一个字节，然后在一次 TCP 写入中释放所有最后字节**——TCP 栈会将它们装在**一个 IP 包**中发出（假设 < MTU，约 1500 字节）。服务器内核在同一调度 tick 内将所有 N 个请求交给 HTTP/2 解析器。竞态窗口不再是网络——而是应用自身的原子性失效窗口。

对于 (2)——服务端分发顺序——Kettle 表明现代后端（Node.js、Go、异步 Python）在收到包含 N 个预解析请求的包时会在微秒内并发分发。较旧的阻塞式后端（默认 Apache prefork、单线程 PHP-FPM）即使采用单包交付也会串行化；对于这些后端，该技术帮助较小，但仍胜过 TCP 流顺序。

### Last-byte-sync 技术

Kettle 记录的确切机制：

1. 打开一条 HTTP/2 连接。协商 TLS，发送 SETTINGS 帧，接受服务器的 SETTINGS。
2. 对 N 个请求中的每一个，发送其 `HEADERS` 帧（带 END_HEADERS 标志）以及一个包含**除 body 最后一个字节外所有内容**的 `DATA` 帧。此时不要设置 END_STREAM。
3. 服务器无法分发请求，因为 END_STREAM 尚未触发——它在等待再多一个字节。
4. 在同一连接上对所有 N 个请求重复 (2)。此时每个请求都已缓冲在服务器端，解析到“几乎完成”。
5. **在一次 TCP 写入中，发送 N 个各自携带 1 字节并设置 END_STREAM 的微小 `DATA` 帧。** TCP 将它们合并为一个出站段。服务器 HTTP/2 解析器在同一调度 tick 内看到所有 N 个流上的 END_STREAM。
6. 服务器在微秒内将 N 个请求分发给 N 个工作线程。

竞态窗口等于工作线程 N 的 `SELECT ... FOR UPDATE` 到工作线程 N+1 执行同样查询之间的时间——当工作线程运行在同一 CPU 上时通常为纳秒级。

### Wireshark 验证

确认你的攻击工具确实产生了单包同步（而不是意外分片）：

1. 在攻击期间捕获回环或你的出口接口：`sudo tcpdump -i lo0 -w race.pcap port 443`（或接口 0）。
2. 在 Wireshark 中打开，过滤 `tls and tcp.port == 443`。
3. 找到包含 END_STREAM 刷新的 TLS 记录。它应当包含 **N 个设置了 END_STREAM 的 H2 DATA 帧，位于一个 TLS 记录、一个 TCP 段中。**
4. 如果你看到 N 个 TLS 记录或 N 个 TCP 段，说明你的工具在做顺序发送。竞态窗口就是段间间隙——通常太宽。

Turbo Intruder `engine=Engine.BURP2` 实现在请求 body 能放入 MTU 时保证对 HTTP/2 目标的单包交付。对于更大的 body，参见下方的“竞态窗口估计”小节。

### h2.0 单帧 vs h2.cl 多帧竞态

取决于目标使用什么协议，有两种变体：

- **h2.0 单帧**（标准 Kettle 攻击）：端到端的纯 HTTP/2。一个 TLS 记录中包含 N 个请求。适用于任何前端在 ALPN 中宣告 `h2` 的现代 HTTPS 目标。**默认方法。**
- **h2.cl 多帧**：前端对客户端说 HTTP/2，对后端降级为 HTTP/1.1。与走私相邻——你构造一个 HTTP/2 请求，其 `Content-Length` 误导前端在同一连接上向后端发出两个 HTTP/1.1 请求。与 HTTP 请求走私配对（参见 `hunt-http-smuggling`）。当前端过滤了单包 HTTP/2 但后端可通过 HTTP/1.1 到达时有用。

通过 `curl -sI --http2 https://target.com | grep -i HTTP/2` 检测 h2.0 可行性。如果服务器不支持 h2，单包不能直接适用——退回到 HTTP/1.1 上的“并行流水线”（竞态窗口宽得多；面对现代后端通常会输掉竞态，但对朴素后端仍然有用）。

### 竞态窗口估计方法论

在发起攻击之前，先估计竞态窗口。这决定你是否需要单包，以及要发送多少并发请求。

1. 向目标端点发出**单个**请求。捕获线上的响应时间：`T_single`。
2. 发出**两个顺序**请求。捕获两者响应时间：`T_seq1`、`T_seq2`。
3. 在同一连接上发出**两个并发**请求（通过 HTTP/2 多路复用或 HTTP/1.1 流水线）。捕获两者：`T_par1`、`T_par2`。
4. 如果 `T_par1 ≈ T_par2 ≈ T_single`，服务器并行处理两者——竞态窗口是 `min(T_par1, T_par2)`，单包帮助很大。
5. 如果 `T_par2 ≈ T_par1 + T_single`，服务器串行化——竞态窗口是顺序工作线程之间发生的任何事情；单包帮助较小但仍胜过 TCP 抖动。
6. 对于 PIN / OTP / 优惠券兑换端点，预期 `T_single` 为 10–100 ms（数据库查询延迟）。服务器内部的竞态窗口通常 < 1 ms（同一行上 `SELECT` 与 `UPDATE` 之间的间隙）。
7. **N 经验法则：** 对于单包 h2，从 `N = 30` 并发请求开始。如果目标的 `T_single` 为 < 10 ms，则增加到 100+（极快的端点 = 需要更大的预缓冲来溢出工作池）。使用 Flatt 的 first-sequence-sync 扩展可高达 **10,000**（见下文）。

### 单连接多流 vs 多连接单流

选择正确形态的决策树：

- **单连接，N 个流**（默认 Kettle / Turbo Intruder BURP2 引擎）：一条 TCP 连接上的 N 个并发 HTTP/2 流。**使用条件：** 目标支持 HTTP/2；请求 body 能放入 MTU（TLS 开销后约 1400 字节）；你需要 N ≤ ~30。
- **多连接，各一个流**（较旧的并行 HTTP/1.1）：N 条 TCP 连接，每连接一个请求。**使用条件：** 目标不支持 HTTP/2 或者请求 body 很大（> MTU）。竞态窗口显著变宽（5–50 ms TCP 握手散布）——仅在慢服务器上可行。
- **多连接，多流**（Flatt 的 first-sequence-sync，2024）：N 条 TCP 连接，每条携带 M 个流。总计 = N×M 个请求。跨多条连接使用同步的 TCP first-sequence 号，使所有包落在服务器的同一处理窗口内。**使用条件：** 你需要 N > 30（例如在 5 次尝试的速率限制窗口内暴力破解 6 位 PIN——Flatt 通过跨 IP 分片拆分并同步 SEQ 号，演示了 166 ms 内 10,000 个请求）。

### Turbo Intruder `Engine.BURP2` 模板 —— 详解

```python
def queueRequests(target, wordlists):
    # 1. Engine.BURP2 = HTTP/2 single-packet engine; provides the last-byte-sync primitive.
    engine = RequestEngine(
        endpoint=target.endpoint,
        concurrentConnections=1,          # 2. One TCP connection, multiplexing all streams.
        requestsPerConnection=100,        # 3. Up to 100 concurrent H2 streams. >30 needs Flatt-extension.
        engine=Engine.BURP2,              # 4. THE critical line — selects the single-packet engine.
        pipeline=False,                   # 5. Pipelining is for HTTP/1.1; irrelevant on H2.
    )

    # 6. Build N requests. Each is identical here — racing the same endpoint.
    #    For PIN brute-force, vary the body across requests.
    for i in range(30):
        engine.queue(target.req)

    # 7. openGate(...).complete(...) is the API call that performs last-byte-sync:
    #    - Buffer all 30 requests up to "last byte not sent"
    #    - Release all final bytes in a single TCP write
    #    - openGate returns immediately; complete waits for all responses.
    engine.openGate("race1")
    engine.complete(timeout=10)
```

`Engine.BURP2` 导入承担了繁重工作。幕后：

- 每次 `engine.queue(req)` 向连接的发送缓冲区添加一个 HEADERS 帧，但暂不发送最后一个 DATA 帧字节。
- `openGate("race1")` 阻塞直到全部 30 个都缓冲完毕，然后发出一次 `socket.send(...)`，包含 30 × 1 字节带 END_STREAM 的 DATA 帧。全部 30 个在一个 IP 包中过线（假设 < MTU）。
- `complete(timeout=10)` 收集响应和时间。

检查每个响应对象：`req.code`、`req.length`、`req.time`。当至少 2 个请求返回了逻辑上本应互斥的成功（例如兑换限制为 1 时两个优惠券应用都成功）时，竞态即“获胜”。

### Flatt 的 first-sequence-sync 扩展（当需要 N > 30 时）

由于 MTU + TLS 记录限制，Kettle 原始单包上限约为 N=30。Flatt Security 的 RyotaK 于 2024 年 8 月发布了该扩展：

- 利用 IP 分片：IP 层的一个“逻辑”包可以跨多个物理 IP 分片拆分。
- 通过锁步完成 TLS 握手并调整 SYN/SYN-ACK 时序，强制跨多条连接同步 TCP SEQ 号。
- 结果：166 ms 内将 10,000 个并发请求交付给服务器，全部落在服务器认为具有原子性的速率限制窗口内。

用例：在每窗口 5 次尝试的上限内暴力破解 6 位 PIN（最多 10^6 个候选）。没有 first-sequence-sync，你需要约 200,000 个窗口。有了它，约 100 个窗口。

实现：[flatt.tech/research/posts/beyond-the-limit-...](https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/) 包含可用的 PoC。

### 操作者手册（何时用什么）

| 场景                                                           | 工具 / 变体                                                               |
| -------------------------------------------------------------- | ------------------------------------------------------------------------- |
| 现代 HTTPS 目标，ALPN 宣告 `h2`，body < 1400 字节，需要 N ≤ 30 | Turbo Intruder `Engine.BURP2` 单包 —— **默认**                            |
| 同上但 body > MTU                                              | 多连接 HTTP/2；将窗口估计放宽约 5 ms                                      |
| 目标仅支持 HTTP/1.1（无 h2 ALPN）                              | `curl --next` 并行流水线；竞态窗口宽；仅在慢服务器上可行                  |
| 需要 N > 30（PIN 暴力破解、速率限制窗口内耗尽 OTP）            | Flatt first-sequence-sync 扩展；按文章手动实现                            |
| 前端 h2，后端 h1（CDN+源站）                                   | h2.cl 走私变体 —— 与 `hunt-http-smuggling` 配对                           |
| 单端点上的快速可复现性测试                                     | `curl --next --next --next --next`（4 发并行 HTTP/1.1）——窗口宽但无需准备 |

### 反模式

- **不要在 Burp Repeater "Send group in parallel" 模式中看到两个近乎同时的成功就宣称“竞态条件”**——该模式是通过 HTTP/1.1 流水线发送，存在毫秒级散布，并非单包。研判人员知道这一点并会降级。
- **高价值竞态声明不要在未经 Wireshark 确认时提交**。回报最好的交付物：PoC 视频展示 Turbo Intruder 发射 + Wireshark 捕获展示所有 N 个 END_STREAM 帧在一个 TCP 段中 + N 个本应互斥的成功响应。
- **不要对确实不会竞态的端点使用单包**（例如具有行级锁和事务的端点）。窗口估计步骤的存在就是为了在你花 2 小时构建 PoC 之前把它们过滤掉。

### 交叉引用

- `hunt-http-smuggling` —— h2.cl 多帧变体
- `hunt-mfa-bypass` —— OTP 速率限制窗口单包绕过（Flatt PIN 暴力破解类别）
- `hunt-business-logic` —— 优惠券 / 钱包 / 促销状态机竞态，单包是使其可行的原语
- 上方的已公开披露报告引用 —— 引用 #4、#11、#12 是典型的单包范例（GitLab/Devise CVE-2022-4037、Flatt 10k 请求 PIN 暴力破解、nopCommerce CVE-2024-58248）

---

## 相关技能与利用链

- **`hunt-business-logic`** —— 竞态条件是每个业务逻辑状态机的“并发臂”。利用链原语：业务逻辑（优惠券/促销）+ 竞态条件单包攻击 → 优惠券被兑换 N 次 → 直接财务损失。
- **`hunt-mfa-bypass`** —— OTP 过期窗口和重放保护是经典的竞态目标。利用链原语：竞态 + MFA-验证端点 → 在有效窗口内提交 N 个并发验证以绕过 OTP 过期。
- **`hunt-ato`** —— 密码重置、邮箱变更和账户创建上的竞态启用持久 ATO。利用链原语：邮箱变更端点上的竞态 + 缺少原子更新 → 交换受害者邮箱 + 在用户察觉之前读取重置令牌。
- **`hunt-api-misconfig`** —— 没有原子 UPDATE 的钱包/余额/信用端点是重复消费候选。利用链原语：竞态 + 缺少原子更新 → 余额重复消费 → 提取 N× 用户余额。
- **`security-arsenal`** —— 加载 Turbo Intruder 单包模板、用于原子提交的 h2.cl 走私，以及 `curl --next` 并行多请求模式。
- **`triage-validation`** —— 应用统计采样闸门：单个异常响应是噪声；在报告前需要 1 个成功 + N 个重复/超配额/过期状态演示及响应截图。
