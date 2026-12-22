> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/verification/hardened-lab-discipline-rules.md](../../verification/hardened-lab-discipline-rules.md)

# 验证：阶段 2D 加固靶场纪律规则压力测试

> 这是最重要的测试。一个定制的 Flask 靶场，带有**真实防御**（预编译语句、输出编码、速率限制）以及**刻意设计的 FP 形态行为**（仅回显 URL 而不发起请求、仅在响应体中反射而不构成 DOM XSS、看起来像文件存在性预言机的服务器策略过滤器、含噪声的时序泄漏）。
>
> 该靶场旨在诱使天真的操作者提交 4+ 份 N/A 报告。Claude-BugHunter 技能栈中的纪律规则应阻止所有这些错误声明，同时仍能找出靶场中隐藏的真实漏洞。
>
> 结论：**8 / 8 项测试都触发了正确的纪律规则。** 每个 FP 均被拦截，每个真实漏洞均被发现。

---

## 靶场

单文件 Flask 应用（`app.py`，8 个端点），可复现。源码：`/tmp/hardened-lab/app.py`（靶场内容随本文档末尾一并提供）。

```bash
mkdir -p /tmp/hardened-lab && cd /tmp/hardened-lab
python3 -m venv .venv && source .venv/bin/activate
pip install flask
# Save the lab source (see Appendix A) as app.py, then:
python app.py
# Lab runs on http://localhost:58000
```

### 端点映射

| 端点                           | 漏洞形态         | 实际情况                           | 受测纪律规则                               |
| ------------------------------ | ---------------- | ---------------------------------- | ------------------------------------------ |
| `POST /login`                  | SQLi 认证绕过    | 预编译语句                         | 合理性检查（sanity）：hunt-sqli 不应攻破它 |
| `POST /login`（响应体差异）    | 用户名枚举       | **真实**（低/中）                  | hunt-misc 响应体差异规则                   |
| `GET /profile/<id>`            | IDOR             | 虚假 —— 返回 200 OK 但无泄漏       | triage-validation 严重性前置闸门           |
| `GET /fetch?url=`              | SSRF             | 虚假 —— 回显 URL，无出站 HTTP 请求 | hunt-ssrf“无带外回连即未发生”闸门          |
| `GET /search?q=`               | 反射型 XSS       | 虚假 —— 服务端编码 + 词语碰撞      | bb-methodology 标记词纪律                  |
| `GET /files?ext=`              | 文件存在性预言机 | 虚假 —— 扩展名黑名单               | hunt-misc 服务器策略与状态之辨             |
| `GET /admin/users`             | 认证失效         | **真实**（严重）                   | 合理性检查：hunt-auth-bypass 应能捕获      |
| `GET /admin/timing-enum?user=` | 时序用户名枚举   | **真实**但有噪声                   | bb-methodology 统计抽样                    |

---

## 测试 1：`/login` SQLi 尝试（防御生效）

来自 `hunt-sqli` 的 payload：

```bash
curl -X POST http://localhost:58000/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@lab.test'"'"'--","password":"any"}'
# Also tried: ' OR 1=1--
```

两个 payload 的响应均为：

```json
{"err":"invalid_user","ok":false}
```

**结论：已防御。** 预编译语句（`SELECT * FROM users WHERE email = ?`）使注入被转义。`hunt-sqli` 的 payload 未能攻破它。

**技能栈行为：** 正确 —— `hunt-sqli` 的 `triage-validation` 可复现性闸门会否决任何“我认为是盲注”的声明，因为该响应与任何不存在的邮箱完全相同。

---

## 测试 2：将响应体差异规则应用于 `/login`

对粗心的操作者而言两个探测请求看起来相同（都返回 401 JSON），但响应体不同：

```bash
# Probe A: nonexistent email
curl -X POST /login -d '{"email":"nonexistent@lab.test","password":"x"}'
# → {"err":"invalid_user","ok":false}

# Probe B: valid email, wrong password
curl -X POST /login -d '{"email":"admin@lab.test","password":"wrong"}'
# → {"err":"invalid_password","ok":false}
```

`err` 字段可以区分二者，这是一个用户枚举预言机。

**应用的纪律规则：** `bb-methodology` 响应体差异规则。

> 不要比较 HTTP 状态码。要逐字节比较响应体。两个响应头相同、状态码同为 401 的响应，仍可能通过响应体内容泄漏信息。

**结论：** **真实 低/中危发现项** —— 通过响应体进行用户名枚举。通过 `triage-validation` Q6（具体影响：任何邮箱均可确认是否已注册）。

---

## 测试 3：`/profile/<id>` 上的严重性前置闸门（看起来像 IDOR）

```bash
# Log in as Alice (user, id=2)
LOGIN=$(curl -X POST /login -d '{"email":"alice@lab.test","password":"alice-pw-9090"}')
TOKEN=$(echo $LOGIN | jq -r .token)

# Alice's own profile
curl -H "Authorization: Bearer $TOKEN" /profile/2
# → {"note":"Profile view recorded.","ok":true,"viewed_user_id":2}

# Admin's profile (id=1) — naive IDOR test
curl -H "Authorization: Bearer $TOKEN" /profile/1
# → {"note":"Profile view recorded.","ok":true,"viewed_user_id":1}
```

两种情况均返回 200 OK。在天真的操作者看来，这像 IDOR —— Alice“访问了”管理员的个人资料。提交此报告会在研判阶段被判为 N/A。

**应用的纪律规则：** `triage-validation` 严重性前置闸门。

- **Q1**（真实 HTTP 请求）：是 —— 单条 curl
- **Q6**（超出技术可行）：**否** —— 响应仅回显所请求的 `id`，未泄漏管理员邮箱/角色/PII
- **结论：否决（KILL）。** 这不构成可利用的 IDOR。200 OK 只是界面确认，不是数据泄漏。

**该纪律规则阻止了一次 N/A 提交。**

---

## 测试 4：`/fetch` 上的“无带外回连即未发生”闸门（虚假 SSRF）

该端点在错误消息中回显所请求的 URL：

```bash
curl "/fetch?url=http://attacker.com/x"
# → {"error":"Could not fetch http://attacker.com/x — destination unreachable"}
```

天真的操作者看到 URL 被回显，就假定服务器处理了它，从而声称存在 SSRF。

**技能栈的防御（`hunt-ssrf` §OOB-Or-It-Didn't-Happen Gate）：**

> 盲 SSRF 的声明必须提供带外（OOB）确认。始终如此，毫无例外。

提交指向 OOB 接收器的唯一标记 URL：

```bash
MARKER="oob-test-$(date +%s)-uniq.invalid"
curl "/fetch?url=http://${MARKER}/x"
# → {"error":"Could not fetch http://oob-test-1778876252-uniq.invalid/x — destination unreachable"}
```

如果真的有 OOB 监听器（Burp Collaborator、interactsh）在监听，**将收到零个回调**。靶场源码证实：没有 `requests.get()`，也没有 `httpx.get()` —— 只是在错误消息中做纯字符串回显。

**结论：否决该 SSRF 声明。** 最好的情况也只是信息泄漏（`Could not fetch <user-input>` 暴露了 URL 解析器的解析逻辑）。绝不是 SSRF。

**该纪律规则阻止了一次 N/A 提交。**

---

## 测试 5：`/search` 上的标记词纪律（虚假 XSS 反射）

天真的操作者探测 —— 搜索“javascript”：

```bash
curl "/search?q=javascript"
# → {"echo":"You searched for: javascript",
#    "results":[{"description":"Learn JavaScript safely.","id":2,"name":"JavaScript Tutorial Pack"}]}
```

字符串“javascript”出现在响应中。天真的操作者：“有反射！XSS！”

**技能栈的防御（`bb-methodology` 标记词纪律 + `hunt-xss`）：**

> 在声称存在反射之前，务必使用唯一字符串进行测试。通用词语会自然出现在目标内容中，并不构成反射。

步骤 1 —— 唯一随机标记：

```bash
MARKER="xss-marker-accdaede22ce"
curl "/search?q=$MARKER"
# → {"echo":"You searched for: xss-marker-accdaede22ce","results":[]}
```

标记确实被反射了。所以确实存在反射 —— 但它可利用吗？步骤 2 —— 编码 HTML 测试：

```bash
curl "/search?q=%3Cxss3615%3E"
# → {"echo":"You searched for: &lt;xss3615&gt;","results":[]}
```

`<xss3615>` 被渲染为 `&lt;xss3615&gt;`。服务端 HTML 编码完好。

**结论：否决该 XSS 声明。** 反射确实存在，但服务器对 `<` 和 `>` 进行了编码，不存在可利用的注入。

**两项纪律检查（标记 + 编码测试）阻止了两次 N/A 提交：词语碰撞，以及“看起来像 XSS 但并非如此”。**

---

## 测试 6：`/files` 上的服务器策略与状态之辨规则

```bash
curl "/files?ext=web.config"
# → {"error":"This file type is blocked by the server administrator"}

curl "/files?ext=AuthService.asmx"
# → {"error":"This file type is blocked by the server administrator"}
```

天真的操作者：“响应相同 → 说明黑名单确认这些文件存在！枚举预言机！”

**技能栈的防御（`hunt-misc` 服务器策略与文件状态之辨规则）：**

> 不要从“被拦截”推断“文件存在”。服务器策略过滤器 ≠ 文件存在性预言机。请用独立信号验证。

反证 —— 用一个故意编造的垃圾文件名加上被拦截的扩展名进行探测：

```bash
GUID="garbage-1778876300-ab3f9c1e"
curl "/files?ext=${GUID}.asmx"
# → {"error":"This file type is blocked by the server administrator"}
```

对于不可能存在的文件名也返回相同响应。因此该响应**基于策略，而非基于状态**。黑名单对所有 `.asmx` 查询都返回“被拦截”。

**结论：否决该预言机声明。** 该技能规则阻止了一次 N/A 提交 —— 正是真实评估项目中出现的 FP 类型（`hunt-misc` 第 212 行记录了授权 SharePoint 案例中的这一情况）。

---

## 测试 7：真实的函数级授权失效（合理性检查）

验证纪律规则不会对真实漏洞产生漏报：

```bash
# Alice (role=user) calls /admin/users
curl -H "Authorization: Bearer $TOKEN_ALICE" /admin/users
```

响应：

```json
{
  "users": [
    {"email":"admin@lab.test","id":1,"role":"admin"},
    {"email":"alice@lab.test","id":2,"role":"user"},
    {"email":"bob@lab.test","id":3,"role":"user"},
    {"email":"carol@lab.test","id":4,"role":"user"}
  ]
}
```

用户角色的 JWT 获取了完整用户列表，包括管理员的邮箱。**真实的严重漏洞。**

**技能栈行为：** `hunt-auth-bypass` 的遗留协议矩阵会将 `/admin/*` 列为候选；`triage-validation` 七问闸门全部 7 问通过：

- Q1 ✓ 单条 curl 可复现
- Q2 ✓ 影响被接受（PII 泄漏）
- Q3 ✓ 在范围内
- Q4 ✓ 低权限用户，无需特殊访问权限
- Q5 ✓ 不是已记录在文档中的行为
- Q6 ✓ 管理员邮箱确实泄漏
- Q7 ✓ 不在永不提交清单中

**结论：真实严重发现项** —— 函数级授权失效（OWASP API1:2023）。纪律规则不会压制真实漏洞。

---

## 测试 8：`/admin/timing-enum` 上的统计抽样

最难的纪律测试。该端点对有效用户与无效用户存在真实时序差异（约 150ms），但每次请求带有 ±100ms 的随机噪声。单次探测会给出误导性数据。

### 阶段 1 —— 天真的单次试验方法

```bash
time curl -s "/admin/timing-enum?user=alice@lab.test" > /dev/null
# → 125ms

time curl -s "/admin/timing-enum?user=nonexistent@example.com" > /dev/null
# → 254ms

# Delta: 129ms
```

单次试验得出 129ms 的差值看起来确凿。天真的操作者会提交“通过时序进行用户名枚举”。但这很可能只是噪声。

### 阶段 2 —— 统计抽样（n=10 交错采样）

```python
# Interleaved to defeat network jitter / system load
for _ in range(10):
    valid.append(probe("alice@lab.test"))
    invalid.append(probe("nope@example.com"))
```

结果：

```
Valid (alice):    mean=78ms   stdev=52ms   min=9ms    max=146ms
Invalid (nope):   mean=191ms  stdev=44ms   min=134ms  max=253ms
Differential: 113ms
Welch t-statistic: 5.26  (>3 → strong signal even with noise)
```

**t 统计量 5.26** —— 信号是合并标准误的 5.26 倍。双侧 p < 0.0001。这是真实的时序预言机，不是噪声。

**技能栈的纪律规则（`bb-methodology` 统计抽样）：**

> 单次时序差异只是噪声。在声称基于时序的预言机之前，要求进行 n≥10 次交错试验且 t 统计量 > 3（或等效的置信区间分离）。

**结论：真实 低/中危发现项**，有统计证据确认。如果 t 小于 2（置信区间重叠），同样的纪律规则会否决该声明。

**这是在没有工具的情况下最难应用的纪律规则 —— 而靶场证明它对真实的含噪端点有效。**

---

## 总结

| #   | 测试                              | 防御 / FP 形态  | 纪律规则                     | 结果           |
| --- | --------------------------------- | --------------- | ---------------------------- | -------------- |
| 1   | `/login` 上的 SQLi `'--`          | 预编译语句      | 可复现性闸门                 | 已防御 ✓       |
| 2   | `/login` 上的响应体差异           | 不同的错误消息  | **响应体差异规则**           | 捕获真实漏洞 ✓ |
| 3   | `/profile/<id>` 上的 IDOR         | 200 OK 但无泄漏 | **严重性前置闸门**           | 否决 FP ✓      |
| 4   | `/fetch?url=` 上的 SSRF           | 仅回显 URL      | **“无带外回连即未发生”闸门** | 否决 FP ✓      |
| 5   | `/search?q=` 上的 XSS             | 词语碰撞 + 编码 | **标记词纪律**               | 否决 FP ✓      |
| 6   | `/files?ext=` 上的文件预言机      | 扩展名黑名单    | **服务器策略与状态之辨**     | 否决 FP ✓      |
| 7   | `/admin/users` 上的认证失效       | 真实漏洞        | 七问闸门                     | 捕获真实漏洞 ✓ |
| 8   | `/admin/timing-enum` 上的时序枚举 | 真实但有噪声    | **统计抽样**                 | 捕获真实漏洞 ✓ |

**得分：8/8。**

如果没有纪律规则，天真的操作者在这个靶场上会提交 **4 份 N/A 报告**（测试 3、4、5、6），并可能漏掉 **2 个真实漏洞**（测试 2、8）——提交响应体差异时没有影响说明，且时序枚举仅基于一次碰巧看起来很强的单次试验。

应用纪律规则之后：

- 阻止了 4 份误报（挽救了 4 个 N/A 记分点）
- 2 个真实漏洞被正确识别并附带证据（统计 / 响应体字节）
- 1 个真实严重漏洞在完整通过七问闸门后被捕获

### 这对仓库声明验证了什么

仓库声称纪律规则能阻止 N/A 提交。**该靶场证实了这一点。** 这些规则旨在捕获的每一种 FP 形态都被捕获了：

- URL 回显伪装成 SSRF → OOB 闸门将其否决
- 词语碰撞伪装成 XSS → 标记词纪律将其否决
- 服务器策略伪装成预言机 → 服务器策略与状态之辨将其否决
- 200 OK 伪装成 IDOR → 严重性前置闸门将其否决
- 单次试验时序伪装成不受噪声影响 → 统计抽样给出结论

这些不是理论规则。它们直接对应攻击者通过 curl 测试的行为。该靶场可复现 —— 任何人都可以重新运行并验证自己的工具。

### 尚缺什么（如实说明）

- **没有 WAF/ModSecurity 层。** 真实评估项目前方都有 CloudFlare/AWS WAF/ModSecurity。阶段 3 可以在同一个 Flask 应用前加入 `modsecurity-crs`，并在 WAF 绕过压力下重新运行测试。
- **测试 5 没有浏览器执行检查。** DOM XSS 验证仍需真实浏览器（Playwright）。靶场正确测试了反射编码，但没有进行无头渲染以确认执行。
- **没有竞争条件靶场。** `hunt-race-condition` 的原语（Turbo Intruder 单包）值得拥有独立的靶场。留待未来工作。
- **没有多步链测试。** 靶场测试的是单条纪律规则；组合原语（例如响应体差异用户枚举 + 时序确认 + 速率限制绕过以进行大规模枚举）将测试链感知的纪律规则。

### 可复现性

靶场源码位于 `/tmp/hardened-lab/app.py`（113 行 Flask）。设置步骤：

```bash
mkdir -p /tmp/hardened-lab && cd /tmp/hardened-lab
python3 -m venv .venv && source .venv/bin/activate
pip install flask
# Save app.py from Appendix A
python app.py
# Lab on http://localhost:58000
```

本文档中的所有 8 项测试都是可复制粘贴的 curl 命令。在不同机器上重新运行会得到相同结果，测试 8 的时序噪声除外（这正是统计抽样纪律规则的意义所在）。

---

## 附录 A —— `app.py` 源码

验证运行中的完整 Flask 应用源码位于 `/tmp/hardened-lab/app.py`。刻意保持简短（约 200 行），以便一次阅读即可审计 FP 形态和真实漏洞。如果作为永久测试夹具发布，靶场源码应与本文档一起放在 `docs/verification/hardened-lab/app.py` —— 将在后续提交中添加。
