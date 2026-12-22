---
name: bb-methodology
description: Use at the START of any bug bounty hunting session, when switching targets, or when feeling lost about what to do next. Master orchestrator that combines the 5-phase non-linear hunting workflow with the critical thinking framework (developer psychology, anomaly detection, What-If experiments). Routes to all other skills based on current hunting phase. Also use when asking "what should I do next" or "where am I in the process."
sources: community, public_research
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/bb-methodology/SKILL.md](../../../../skills/bb-methodology/SKILL.md)

# 漏洞赏金方法论：工作流 + 思维模式

漏洞挖掘会话的主编排器。将 5 阶段非线性工作流与批判性思维框架结合起来，后者正是顶尖 1% 漏洞挖掘者与其他人的区别所在。

---

## 第 0 部分：模式确认（置于一切之前）

**在决定什么算作发现项之前，先确认评估项目类型（engagement type）。** 同一目标会因适用模式不同而产出不同形态的报告。弄错这一点是此工作流中最大的时间浪费——请在进入阶段 0 前明确回答。

| 评估项目类型                                         | 什么算作发现项                                            | 什么会被拒绝                                                                        |
| ---------------------------------------------------- | --------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| **漏洞赏金**（H1 / Bugcrowd / Intigriti / 私有 VDP） | 仅限已证明影响的漏洞。完整链路直达攻击者可达成的危害。    | 卫生问题（仅 EoL 软件、仅宽松 CSP、堆栈跟踪、无具体影响的信息泄露、“最佳实践”违规） |
| **红队**（外部客户评估项目）                         | 卫生类发现项 + 侦察 + IoC + 防御态势观察都属于交付物      | 无——即使“此处无发现”也可作为正向防御观察报告                                        |
| **渗透测试**（已签署 SoW / WAPT）                    | 取决于 SoW。明确阅读范围。通常接受卫生问题 + 影响 + 侦察  | 范围外资产、未授权测试                                                              |
| **内部审计**                                         | 映射到合规要求的发现项（PCI / ISO / NIST / DPDPA / GDPR） | 没有控制措施映射的发现项                                                            |

**硬性规则：** 在阶段 0 运行之前，将评估项目类型写为你挖掘笔记的第一行。如果无法从用户指令中得出答案，就询问一次。不要假设——这个错误会让你和研判人员（triager）双方都付出代价。

**来自一次授权评估项目的教训：** 对该目标的首次处理产出了 5 个卫生类发现项（SP2013 EoL、宽松 CSP、堆栈跟踪），并以红队格式交付。该项目类型是漏洞赏金。这些发现项会被以“信息类，未证明影响”判为 N/A。在改为将卫生问题作为背景而非发现项进行修正处理后，同一目标产出了 11 个已证明影响的漏洞，其中包括 3 个严重（Critical）。

---

## 第 1 部分：思维模式（如何思考）

### 核心原则

漏洞挖掘不是“找到一个漏洞”——而是“证明一个攻击场景”。像一名有明确目标的攻击者那样思考，而不是像扫描器那样寻找模式。

### 日常纪律：定义、选择、执行

在碰任何工具之前：

1. **定义**：“今天我的目标是 [功能/域名]，以实现 [CIA 影响]”
2. **选择**：选择 1-2 类漏洞（IDOR、竞态条件等）
3. **执行**：只专注于选定的技术。不要游荡。

### 5 个终极目标（每个会话选一个）

1. **机密性**——窃取攻击者不应看到的数据
2. **完整性**——篡改攻击者不应更改的数据
3. **可用性**——中断服务（仅应用层 DoS）
4. **账户接管**——控制另一个用户的账户
5. **RCE**——在服务器上执行命令

### 4 个思维领域

#### 1. 批判性思维（深度分析）

**质疑信任边界：**

- 前端控件被禁用？通过代理直接发送请求
- `user_role=user` cookie？改为 `admin`
- `price=1000` 在 POST 中？改为 `1`
- `<script>` 被拦截？尝试 `<img onerror=...>`

**逆向推演开发者的心理：**

- 功能 A 有鉴权检查 -> 类似的功能 B（新添加的）大概没有
- 复杂流程（优惠券 + 积分 + 退款） -> 边界情况必有漏洞
- `/api/v2/user` 存在 -> `/api/v1/user` 是否仍以更弱的鉴权工作？

**假设实验（What-If）：**

- 跳过结账 -> 直接访问 `/checkout/success`
- 跳过 2FA -> 导航到 `/dashboard`
- 同时发送 10 次优惠券请求 -> 竞态条件？
- 在同类端点上将 `guid=f8a2...` 替换为 `id=100` -> IDOR？

#### 2. 多视角（多个角度）

| 视角               | 检查什么                                          |
| ------------------ | ------------------------------------------------- |
| 横向（相同角色）   | 用户 A 的令牌 + 用户 B 的 ID -> IDOR              |
| 纵向（不同角色）   | 普通用户 -> `/admin/deleteUser`                   |
| 数据流（代理视角） | JSON 中的隐藏参数：`debug=false`、`discount_rate` |
| 时间/状态          | 竞态条件、删除后的会话复用                        |
| 客户端环境         | 移动端 UA -> 鉴权更弱的旧版 API                   |
| 业务影响           | “如果这里被攻破，损失是多少美元？”                |

#### 3. 战术性思维（模式检测）

- **命名异常**：到处都是 `userId`，突然出现 `user_id` -> 不同开发者，安全更弱
- **报错差异**：同样是 403 但 JSON 结构不同 -> 不同的后端系统
- **环境差异**：生产 vs 开发/预发 -> 调试头、CSP 被禁用
- **版本差异**：更新前后的 JS 文件 -> 新端点、被移除的参数
- **供应链**：检查框架/库版本是否存在已知 CVE
- **第三方集成**：Stripe/Auth0/Intercom -> webhook 签名缺失？

#### 4. 战略性思维（总体视角）

- **不对称性**：防守方必须修复所有漏洞。你只需要一个。
- **直觉工程化**：记录下某处“感觉不对”的原因。之后再验证。更新心智数据库。
- **未知项管理**：无法理解的内容？加入“稍后调查”列表。即时学习（Just-in-Time Learning）。

### 业余者与专业人士对比：7 阶段对照

| 阶段   | 业余者               | 专业人士                        |
| ------ | -------------------- | ------------------------------- |
| 侦察   | 只看主域名           | 影子 IT、开发环境、所有资产     |
| 发现   | 寻找报错             | 寻找设计矛盾、业务逻辑缺陷      |
| 利用   | 被拦截就放弃         | 构造过滤器绕过 payload          |
| 升级   | 只报告现象           | 链接到真实危害（会话窃取、ATO） |
| 可行性 | 包含不现实的先决条件 | 将攻击前提最小化                |
| 报告   | 只陈述事实           | 量化业务风险                    |
| 复测   | 检查旧 PoC 是否失效  | 分析方法，寻找不完整的补丁      |

### 两条切入路线

- **路线 A（基于功能）**：“这个功能很复杂” -> 深入挖掘其输入处理 -> 找到漏洞
- **路线 B（基于漏洞）**：“我想要 IDOR” -> 找到带顺序 ID 的端点 -> 测试访问控制

### 反模式（别再做这些）

- **跳换项目**：至少在同一个目标上坚持 2 周 / 30 小时
- **只靠工具挖掘**：自动化发现的是重复项。手动测试才能找到独特的漏洞。
- **兔子洞**：每个参数最多 45 分钟。设置计时器。卡住就睡一觉再说。
- **没有目标**：“只是随便看看” = 浪费时间。永远先定义。

---

## 第 2 部分：工作流（做什么）

### 5 阶段非线性流程

```
+-------------------------------------------------+
|                                                 |
|  +----------+    +----------+    +----------+   |
|  | 1. RECON |---+| 2. MAP   |---+| 3. FIND  |  |
|  +----------+    +-----+----+    +-----+-----+  |
|       ^                |               |         |
|       |                v               v         |
|       |          +----------+    +----------+    |
|       +----------| 4. PROVE |---+| 5. REPORT|   |
|                  +----------+    +----------+    |
|                                                  |
|  Non-linear: stuck at any phase -> go back       |
|  New API found at phase 3 -> return to phase 2   |
|  WAF blocks at phase 4 -> origin IP from phase 1 |
+-------------------------------------------------+
```

**这不是线性的。** 在各阶段之间自由移动。卡住时，返回之前的阶段。

### 阶段 0：会话启动（每次都做）

**在碰任何工具之前，回答这些问题：**

1. **定义**：“今天我的目标是 [功能/域名]，以实现 [C/I/A/ATO/RCE]”
2. **选择**：选择 1-2 类漏洞（IDOR、XSS、SSRF 等）
3. **执行**：只专注于选定的技术

**路线选择——广还是深？**

| 信号                        | 广（侦察扫描） | 深（聚焦测试） |
| --------------------------- | -------------- | -------------- |
| 新项目，第一天              | X              |                |
| 通配符范围 `*.target.com`   | X              |                |
| 主 Web 应用，已经待了 >3 天 |                | X              |
| 范围更新（新增域名）        | X              |                |
| 发现有趣的子域名            |                | X              |

### 阶段 1：侦察

**目标**：最大化攻击面。找出他人遗漏之处。

**广撒网方式**（初始扫描）：

```
Subdomain enum -> DNS resolution -> HTTP probing -> Port scan -> Tech detect
```

**深耕方式**（定向）：

```
Google Dorks -> JS file download -> Hidden param discovery -> API mapping
```

| 你发现了什么                | 下一步动作                         |
| --------------------------- | ---------------------------------- |
| 带技术栈的存活子域名        | 阶段 2（测绘）                     |
| 已知软件（WordPress、Jira） | 立即检查 CVE + 默认配置            |
| 云资源（S3、Firebase）      | 测试权限（读/写/列目录）           |
| 在主机上 5 分钟仍无发现     | 跳过，尝试下一台主机（5 分钟规则） |

**命令**：`/recon target.com`

### 阶段 2：测绘与分析

**目标**：像开发者一样理解应用。

**清单：**

- [ ] 测绘所有端点（Burp/Caido sitemap + JS 分析）
- [ ] 识别鉴权模型（cookie、JWT、OAuth、SAML？）
- [ ] 找出业务关键流程（支付、注册、密码重置、数据导出）
- [ ] 下载并分析 JS 文件，寻找隐藏路由、密钥、逻辑
- [ ] 识别角色与权限（用户、管理员、API 密钥）
- [ ] 记录“怪异”行为（命名、报错、时序中的异常）

| 你发现了什么                 | 下一步动作                    |
| ---------------------------- | ----------------------------- |
| 含有趣代码的 JS 文件         | 污点分析（Sink -> Source）    |
| OAuth/SAML 认证              | OAuth/SAML 清单               |
| 带 ID 参数的 API             | 阶段 3，瞄准 IDOR             |
| 复杂业务逻辑（支付、优惠券） | 阶段 3，瞄准业务逻辑漏洞      |
| postMessage 监听器           | DOM 分析、postMessage-tracker |

### 阶段 3：漏洞发现

**目标**：找到漏洞。先用基于报错的方式，再用基于盲注的方式。

**根据所测内容决定流程：**

```
What input are you testing?
+-- ID parameter (user_id, order_id)
|   -> IDOR checklist
+-- Search/filter/sort field
|   -> SQLi, NoSQLi probing
+-- URL input / webhook / PDF gen
|   -> SSRF checklist
+-- Text field reflected in page
|   -> XSS (DOM or reflected)
+-- File upload
|   -> SVG XSS, web shell, path traversal
+-- Price/quantity/coupon
|   -> Business logic, race conditions
+-- Login / 2FA / password reset
|   -> Auth bypass
+-- Profile update API
|   -> Mass Assignment
+-- Template / wiki editor
|   -> SSTI
+-- Nothing obvious
    -> Fuzz with ffuf, try Error-based probing
```

**报错与盲注的决策：**

1. 先尝试基于报错的方式（发送 `'`、`"`、`{{7*7}}`、`${7*7}`）——留意 500 错误、堆栈跟踪
2. 没有报错？基于时间（`SLEEP(10)`、`; sleep 10;`）——留意响应时间
3. 没有时间差异？OOB（`curl attacker.com`、interactsh）——留意 DNS 回调
4. 仍然没有？布尔盲注（`AND 1=1` vs `AND 1=0`）——留意内容长度差异

| 你发现了什么                                | 下一步动作                  |
| ------------------------------------------- | --------------------------- |
| 低影响行为（重定向、self-XSS、cookie 注入） | 链接升级——寻找连接器 gadget |
| 已确认的漏洞（XSS、IDOR、SQLi）             | 阶段 4（证明与升级）        |
| 被 WAF/CSP/403 拦截                         | 绕过技术，然后重试          |
| 已知软件漏洞（CVE）                         | 1-day 快速工作流            |
| 该端点上 20 分钟仍无发现                    | 轮换（20 分钟规则）         |

### 阶段 4：证明与升级

**目标**：证明最大业务影响。将 Low 变成 Critical。

**升级决策：**

```
What did you find?
+-- XSS
|   +-- Can steal cookie/token? -> Session hijack -> ATO
|   +-- Cookie is HttpOnly? -> Force email change via XHR -> ATO
|   +-- Self-XSS only? -> Find CSRF to trigger it
+-- IDOR
|   +-- Can read PII? -> Automate scraping, show scale
|   +-- Can change password/email? -> Direct ATO
|   +-- UUID only? -> Find UUID leak source, then retry
+-- SSRF
|   +-- DNS only? -> DON'T REPORT. Try cloud metadata
|   +-- Can reach 169.254.169.254? -> Extract keys -> RCE
|   +-- Internal port scan? -> Find Redis/K8s -> RCE
+-- SQLi
|   +-- Error-based? -> Extract data (passwords, tokens)
|   +-- Can INTO OUTFILE? -> Web shell -> RCE
|   +-- Blind? -> Boolean/Time extraction
+-- Open Redirect
|   +-- OAuth flow? -> Token theft -> ATO
|   +-- javascript: scheme? -> XSS
+-- Blocked by defense
|   -> Bypass (WAF/CSP/proxy/sanitizer/2FA)
+-- Low-impact, can't escalate alone
    -> Find connector gadget for chain
```

**证明影响后，检查：**

- [ ] 攻击能否在 0-1 次点击内生效？（最小化前提条件）
- [ ] 它影响所有用户还是特定角色？
- [ ] 其业务损失是多少美元？

### 阶段 5：验证与报告

**目标**：拿到赏金。让研判人员的工作变轻松。

**报告前闸门：**

```
Run /validate (7-Question Gate)
+-- All 7 pass? -> Write report
+-- Any fail? -> KILL the finding. Don't waste time.
+-- Borderline? -> Run /triage for quick go/no-go
```

**多工具复现门槛（仅 Critical / High）：**

在将发现项标记为 **Critical** 或 **High** 之前，通过至少**两个独立工具**（不同技术栈、不同 HTTP 库）复现它。跨工具的一致性可以排除工具伪影类的发现项（例如只在 curl 中出现、在 Python `requests` 下消失的时序差异是伪影，不是漏洞）。

独立复现的示例：

- `curl` + Burp `send_http1_request`（不同的 TLS 栈、不同的头部规范化）
- Python `requests` + 通过 `ssl.wrap_socket` 的原始套接字（一个库做规范化，另一个不做）
- Burp Repeater + Python `urllib`（预期两者产生相同的线上结果）

复现命令在报告中必须可以直接粘贴到 shell 中运行——研判人员会原样复制它们。如果 curl 版本需要特殊参数或在某些系统上无法运行，请附上 Python 替代方案。

**来自一次授权评估项目的教训：** 全部三个 Critical 发现项（Authentication.asmx 暴力破解、TE.CL 请求走私、NTLM Type-2 泄露）都各自通过 curl + Python 原始套接字 + Burp 工具独立复现。正是跨工具的一致性说服了研判报告撰写者，这些发现项不是伪影。

**报告：**

```
Run /report
+-- Platform-specific format (H1/Bugcrowd/Intigriti/Immunefi)
+-- Title: [Bug Class] in [Endpoint] allows [role] to [impact]
+-- Impact-first summary (sentence 1 = what attacker CAN do)
+-- Exact HTTP requests in Steps to Reproduce
+-- Under 600 words
+-- CVSS 3.1 score that MATCHES actual impact
```

**提交之后：**

- [ ] 等待研判期间：尝试进一步升级（A->B 信号法）
- [ ] 如果修复已部署：重新测试绕过（不完整的补丁 = 新漏洞）
- [ ] 用 `/remember` 记录发现项，供挖掘记忆使用

---

## 第 3 部分：导航与时机

### 非线性导航速查

| 我卡住了，因为……             | 转到……                                                          |
| ---------------------------- | --------------------------------------------------------------- |
| 找不到任何子域名             | 阶段 1：尝试不同的侦察来源、Google Dorks                        |
| 找到了子域名但不知道该测什么 | 阶段 2：测绘应用、下载 JS、理解鉴权                             |
| 在测试但什么都不奏效         | 阶段 3：切换漏洞类别（20 分钟轮换规则）                         |
| 找到了漏洞但影响很低         | 阶段 4：升级路径或 gadget 链接                                  |
| WAF/CSP/403 拦截我的 payload | 绕过技术，然后返回当前阶段                                      |
| 在一个参数上卡了 45 分钟     | 停止。这是兔子洞。转向下一个端点。                              |
| 测试过程中发现新 API 端点    | 返回阶段 2：先测绘再攻击                                        |
| 找到了一个漏洞               | A->B 信号：同一个开发者还犯了更多错误。花 20 分钟寻找兄弟漏洞。 |

### 20 分钟轮换时钟

每 20 分钟问自己：**“我在取得进展吗？”**

- 是 -> 继续
- 否 -> 轮换到下一个：端点 -> 子域名 -> 漏洞类别 -> 目标
- 在同一目标上待了 2 周以上仍无发现？ -> 考虑切换项目

### 反驳协议（当用户说“再找找”时）

当用户不同意你的停止点时——例如“我已经发现了 10+ 个漏洞，你也应该找到同样多”，或者“再仔细找找”，或者“你漏了东西”：

**默认假设：用户是对的。你停得太早了。**

在以“我认为我们完成了，因为 X”进行反驳之前，先做这些：

1. **在已加载内容之外，再阅读 3 个 `hunt-*` 技能**。挑选与已观察到的攻击面相匹配的（例如自定义登录 -> `hunt-auth-bypass`；SOAP 端点 -> 寻找协议专用技能；URL 参数 -> `hunt-ssrf`）。
2. **用新技能的清单重新攻击同一攻击面**。逐步走完新技能中的每一步，即使感觉重复。
3. **记录阴性结果**——一个已确认的“此处无漏洞”本身就是给用户看的发现项（它证明了覆盖度）。
4. **只有在穷尽了 3 个新技能的清单之后**才提出反驳，并且附带一份具体的已测内容清单。

**来自一次授权评估项目的教训：** 首次处理只给出了 5 个弱发现项后，用户说“我有 10+ 个，去找出来”。加载 `hunt-auth-bypass`（它已被加载但没有被端到端走完）后，立即暴露了 `/_vti_bin/Authentication.asmx` 旧版 SOAP 登录——这是该评估项目中影响最高的漏洞。用户是对的；反驳会是错误的。

### 按阶段路由工具

| 阶段           | 工具                                                | 为什么是这个顺序                                       |
| -------------- | --------------------------------------------------- | ------------------------------------------------------ |
| 侦察：子域名   | `subfinder` -> `amass` -> `puredns` -> `httpx`      | 先被动（不触发检测） -> 解析 DNS -> 探测 HTTP + 技术栈 |
| 侦察：URL      | `gau` + `waymore` -> `katana` -> `uro`              | 归档（被遗忘的端点） -> 主动爬取（JS 渲染） -> 去重    |
| 侦察：JS       | `jsluice` + `mantra` + `trufflehog --only-verified` | 提取 URL/密钥 -> 查找 API 密钥 -> 验证密钥确实可用     |
| 侦察：端口     | `naabu`（广） -> `rustscan`（深）                   | 快速扫描 top-1000 -> 对有趣目标全量 65535              |
| 侦察：扫描     | `nuclei -tags cve` -> `nuclei -tags takeover`       | 先查已知 CVE -> 再查接管（立即行动）                   |
| 测绘：参数     | `arjun` + `paramspider` + ParamMiner                | 暴力发现隐藏参数 + 挖掘归档 + 缓存头                   |
| 测绘：JS 代码  | 下载 -> `jsluice` -> VS Code/Cursor grep            | 提取 -> 静态分析 -> AI 辅助污点分析                    |
| 测绘：Dork     | 手动 Google Dorks                                   | 每个目标定制的查询能发现自动化遗漏的内容               |
| 发现：模糊测试 | `ffuf -ac` + `cewl` 自定义词表                      | 自动校准过滤 + 目标专属词汇胜过通用列表                |
| 发现：XSS      | `kxss` -> `dalfox`                                  | 过滤（哪些参数会回显？） -> 扫描（只扫会回显的参数）   |
| 发现：SQLi     | `ghauri`                                            | 针对类 ID 参数的现代盲注 SQLi                          |
| 发现：SSRF     | `interactsh-client`                                 | 用于盲 SSRF/XXE/RCE 的自托管 OOB 监听器                |
| 发现：WAF      | `wafw00f` -> `whatwaf`                              | 识别 WAF 厂商 -> 测试绕过技术                          |
| 利用：403      | `byp4xx` 或 `nomore403`                             | 自动化 20+ 种绕过技术                                  |
| 利用：接管     | `subzy`                                             | 对照 70+ 个易受攻击的服务检查 CNAME                    |
| 利用：云       | `s3scanner` + `aws` CLI                             | 扫描 bucket 权限 -> 提取元数据凭据                     |
| 利用：密钥     | `trufflehog --only-verified`                        | 只保留已验证可用的密钥（无假阳性）                     |

### 会话结束清单

- [ ] 保存所有 Burp/Caido 项目文件
- [ ] 记录任何“怪异但尚不可利用”的行为（未来的 gadget）
- [ ] 用失败尝试更新笔记（不要用相同技术重复测试）
- [ ] 用 `/remember` 记录发现项

---

## 第 4 部分：方法论纪律（防止误报）

大多数被撤回的发现项都源于四个反复出现的流程缺陷。每一个都有硬性规则。

> **重要说明：** 这些纪律规则关乎*发现项的正确性*——而不是削减投入力度。它们告诉你哪些信号是真实发现项、哪些不是。它们**并不**告诉你要少发探测请求。如果你发现自己用这些规则来为过早停止辩护，那你误读了它们——加载 `redteam-mindset`（DO NOT STOP 首要指令）并继续。覆盖度纪律和发现项正确性纪律是彼此正交的两条轴；两者都要全力做到。

### 标记物纪律

在测试回显、缓存投毒、参数污染或 OOB SSRF 时，你注入的标记字符串必须是唯一且明确无误的。

**规则：**

- 标记物是随机字母数字字符串，**8+ 个字符**，不含英文单词，不含协议关键字。
- **绝不**使用 `test`、`marker`、`evil`、`attacker`、`payload`、`javascript`、`script`、`AAAA`、`BBBB`、你的域名，或任何可能自然出现在目标 HTML/JS/错误消息中的字符串。
- **好的标记物：** `cpmark987abc`、`x4hd2k9pq`，像 `dlsrcurl.<collab>.oastify.com` 这样的 Collaborator 子域名前缀，或 `__ZZ_MARKER_<random>_ZZ__`。
- 在声称存在回显之前：在**基线**（无标记）响应中搜索该标记字符串。如果它自然出现，就更换标记物。这一项检查就能抓住 80% 的误报回显问题。
- 对于 OOB 测试，给每个 Collaborator payload 打上子标签（例如 `dlsrcurl.<collab>`、`authsrc.<collab>`），以便回调能指明是哪个特定 sink 触发的。

**来自一次授权评估项目的教训：** 初始扫描将 `X-Forwarded-Proto: javascript` 标记为回显到多个 SharePoint 页面。所谓的“回显”其实是字面单词 `javascript` 自然出现在 SP 帮助链接的 href 中（`href="javascript:HelpWindowKey(...)"`）。误报源于使用了不唯一的标记物。

### 响应体差异规则

声称绕过需要响应**体**的差异，而不仅仅是状态码。

**规则：**

- 200 OK 且响应体与基线逐字节相同，不是绕过。
- 200 OK 但有 5 字节差异可能是——核实变更了什么（关联 ID？时间戳？真实内容？）。
- 在声称绕过之前，始终并排对比响应体：`diff <(curl ... baseline) <(curl ... bypass)`。
- 仅状态码的声称（例如“Host 头 X 返回了 200 而不是 403”）是漏洞赏金平台上最常见的被判 N/A 类别。

**来自一次授权评估项目的教训：** `Host: target.example:80@evil.example.com` 返回了 HTTP 200，而不是基线的 403。看起来像 Host 头绕过。但响应体逐字节相同（两者都是 8341 字节）——AWS ELB 将 Host 规范化为 `target.example:80`，丢弃了 `@evil` 部分。这不是绕过。

### 统计样本规则（针对基于时序的声明）

单个离群值不是信号。网络抖动经常产生 2× 的离群值。

**任何用户枚举 / 盲注 SQLi / 盲注 NoSQLi / 时序侧信道声明的规则：**

- 最小样本量：**每组 n ≥ 10 次交错试验**（对照组 + 测试组，随机顺序，不要连续执行）。
- 计算每组的均值、中位数、σ。
- 一个信号要求可疑组的均值比对照组均值**高出 ≥ 2σ**。
- n=1 测试中的单个 2× 离群值是抖动，不是信号。

**来自一次授权评估项目的教训：** 单次探测显示 `Administrator` 在 Authentication.asmx Login 上耗时 1527 ms，而对照组约 700 ms——看起来像明确的用户枚举信号。用 n=80 次交错试验、跨 8 个组复现后，所有组都收敛到均值 685-716 ms，σ=25-74 ms。那个 1527 ms 是网络抖动。发现项被撤回。

### 禁止 Shell 循环（>5 次迭代）

对于任何运行超过 5 次的迭代，**使用 Python（每次迭代带 try/except），不要用 shell 的 for 循环。**

**原因：** zsh 的数组展开在边界情况下会静默失败。像 `for x in "${arr[@]}"` 这样的循环如果数组没有被上一条命令填充，可能会产生零次迭代却没有任何报错。用户看到的输出看似完整，实际上却完全跳过了测试。

**规则：**

- 在 shell 中硬编码 ≤5 个条目的循环：可以。
- 任何遍历列表、文件或计算范围的迭代：用 Python。
- 始终统计结果。如果你预期有 100 次探测，但只得到 <50 行输出，那你的循环吞掉了东西。

**来自一次授权评估项目的教训：** 一个 zsh 数组迭代的 HTTP 方法篡改测试，在 20+ 次迭代中静默地没有产生任何 curl 调用（zsh 吞掉了数组）。输出看起来像每个探测都重复打印 "HIT [GET] /_api/web → "，但实际响应缺失。相当于浪费了约 50 次探测。将测试改为带显式逐次迭代日志的 Python 后，才暴露出真实结果。

---

## 相关技能与链路

- **`hunt-dispatch`** — 当第 0 部分模式已确认（redteam / wapt + blackbox|greybox）时。工作流原语：评估项目类型答案锁定后，移交给 `hunt-dispatch` 对目标进行指纹识别，并加载匹配的平台 + hunt-* 技能集；一旦 dispatch 打印其分类体系，本技能就不再是活动上下文。
- **`bug-bounty`** — 当用户提出泛泛的“我该做什么”或启动新目标时。工作流原语：`bug-bounty` 是编排器，负责按主题指明应加载哪些 `hunt-*` 技能；本技能（`bb-methodology`）提供该编排器所运行的 5 阶段工作流。
- **`triage-validation`** — 当发现项完成阶段 4 并即将被撰写时。工作流原语：阶段 5 明确调用 `/validate`（7-Question Gate）；只有通过全部 7 个问题的发现项才会移交给 `report-writing`。
- **`offensive-osint`** + **`web2-recon`** — 当阶段 1（侦察）处于活动状态时。工作流原语：阶段 1 的“广撒网方式”将资产武器库委托给 `offensive-osint`，将存活主机 + URL 流水线委托给 `web2-recon`。

---

## 操作者备注（Claude-BugHunter）

> 基于真实授权评估项目，以及横跨本仓库 31+ 个技能领域的实地测试中阶段 2 验证，对内置基础内容所做的补充经验。上游方法论覆盖的是“做什么”；这一层覆盖的是“何时真正有效”以及“失败模式”。

### 方法论没有告诉你的东西

内置的 5 阶段工作流是一份清单；真实的评估项目是即兴发挥。有时你完全跳过某些阶段——客户递给你一个 URL 和一个 JWT，侦察已经由他们的内部团队做完，阶段 1 就缩减为 10 分钟的指纹识别。有时你把评估项目 80% 的时间花在阶段 1，因为范围是一个拥有 200 个资产的金融服务母公司，而资产发现本身就是工作。方法论是一张在每次评估项目中都存在的地形图，而不是你必须匀速遍历的顺序。

### 模式确认的实践

第 0 部分（本文件顶部的漏洞赏金 vs WAPT vs 红队闸门）是一条硬性规则，但答案并不总是直接递到你手上。阅读范围措辞：

- **“in-scope assets”** + **“out-of-scope assets”** + **“safe harbor”** → 漏洞赏金纪律。重度验证、必须 OOB、禁止外带数据。
- **“kill chain”** + **“objectives”** + **“flag capture”** + **“adversary emulation”** → 红队。隐蔽、持久化、横向移动都允许。
- **“compliance”** + **“PCI”** + **“HIPAA”** + **“executive report”** + **“remediation timeline”** → WAPT。覆盖度驱动、交付物导向，所有发现项无论可利用性都算数。

当措辞混杂时（很常见——客户经常写出 WAPT 形态的 SoW 却称之为红队评估项目），默认采用漏洞赏金纪律，直到另有证明。它是最严格的验证模式；如果客户确认是红队，之后随时可以放宽。反过来——在实际上是 WAPT 时假设红队自由度——会在交付时导致发现项被撤回。

### 阶段优先级随目标类型变化

这 5 个阶段并非等权重。评估项目类型决定时间分配：

| 评估项目                  | 侦察 | 挖掘 | 验证+报告 |
| ------------------------- | ---- | ---- | --------- |
| SaaS 漏洞赏金（范围明确） | 10%  | 70%  | 20%       |
| 外部红队（范围广）        | 40%  | 30%  | 30%       |
| WAPT（已提供资产清单）    | 0%   | 60%  | 40%       |
| 企业本地部署（单一产品）  | 5%   | 50%  | 45%       |

如果你发现自己在一个 SaaS 漏洞赏金评估项目中把 50% 的时间花在侦察上，你是在以拖延代替挖掘。如果你在一个外部红队评估项目中只花 10% 的时间在侦察上，你已经输了——在那类项目中，攻击面地图本身就是交付物。

### 何时打破方法论

如果你在侦察的前 30 分钟内发现了一个 Critical，**停止侦察，完整验证这个 Critical，报告它，然后再回到侦察。** 方法论说“在继续之前完成一个阶段”——但单位时间价值曲线并不这么看。在评估项目开始后 24 小时内确认并拿到赏金的 Critical，比一份你永远没机会链接利用的全面资产清单更有价值。

反过来也适用：如果你已经挖掘一个候选漏洞 4+ 小时，而它无法在第二个账户上复现，这个候选就已经死了。不要再花 4 小时去让一个死掉的候选复现。放弃它，在笔记中记录撤回情况，然后继续前进。

### 纪律规则不可妥协

本文件中的纪律规则——OOB Gate、Marker Discipline、Body-Diff Rule、Statistical-Sample Rule、Server-Policy-vs-State、Pre-Severity Gate、Shell-Loop Ban——不是方法论。它们是质量闸门。方法论规定的是操作顺序；这些规则是每一步的验证保证。

在阶段 2D 的加固实验环境活动中已验证：8/8 条纪律规则都对伪装成漏洞的行为正确触发（URL 回显伪装成 XSS、单词碰撞伪装成回显、响应体逐字节相同却仅凭状态码声称的“绕过”、无实际泄露数据却在 200 OK 下声称泄露）。一旦跳过这些规则，验证率会急剧下降。摩擦本身就是功能——如果某条规则让你觉得碍事，那正是它在履行职责。它扼杀的那些发现项，正是一半本来就会以 N/A 回来的东西。

- **`evidence-hygiene`** — 当阶段 5 正在收集 PoC 截图 / HAR 时。工作流原语：在任何 cookie / PII 出现在截图之前，移交给 `evidence-hygiene` 执行脱敏协议。
