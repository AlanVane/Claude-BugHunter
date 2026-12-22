> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-idor.md](../../disclosed-reports/hunt-idor.md)

# hunt-idor — 模式库

> `hunt-idor` 背后的模式与可验证的公开示例。面向操作者的参考，并非完整枚举。这里引用的示例是泛化、广泛讨论的类别，而非具体报告编号，因为 IDOR 领域充斥着针对众多项目的数百篇几乎相同的报告——操作者价值在于*模式形态*，而不在于任何单一引用。

IDOR 是漏洞赏金的常备主力。它能稳定获得赏金，因为证明很直接（用自己的会话读取或修改他人的数据），而且影响可立即转化为 PII 暴露、金融欺诈或账户接管。下方的模式围绕真实披露中反复出现的原语聚类：可预测标识符、HTTP 方法替换、JSON 字段走私、数组包装以及 GraphQL resolver 缺口。每条条目都包含用于区分真正 IDOR 与“200 OK 但实际没泄露任何东西”的验证方法。

## 引用的公开示例

### 数字顺序 ID 的 IDOR（全行业类别）

- **来源：** 十多年来针对众多 HackerOne 项目披露的一类缺陷。引用该*类别*——操作者熟知，并在 OWASP 指南、OWASP API Security Top 10（其中称为 BOLA / Broken Object Level Authorization）以及多年来 AppSecUSA / DEF CON 的会议演讲中有所讨论。
- **模式形态：** 应用通过数值递增的标识符暴露对象（`/api/orders/12345`、`/invoices/87432.pdf`、`/messages/9821`）。访问控制在路由层面检查（“必须已认证”），但不检查对象层面（“用户必须拥有对象 12345”）。递增或猜测 ID 即返回其他用户的对象。
- **关键技巧：** 修复方法*始终*是“在 resolver 中增加所有权检查”。该缺陷反复出现，是因为默认 ORM 查询（`Order.find(params[:id])`）按主键返回，而开发者忘了用 `current_user` 限定作用域。
- **为何重要：** 这仍是最常见的 IDOR 模式。操作者绝不应接受“但 ID 是随机的”作为防御——随机性只提高枚举成本，并不消除缺陷的存在。

### GraphQL `node()` resolver IDOR（行业模式）

- **来源：** 众多项目中的 GraphQL Relay 规范实现。在针对多个大型 SaaS 项目的 HackerOne 已披露报告以及 GraphQL 安全会议演讲中均有讨论。
- **模式形态：** Relay 风格的 GraphQL API 暴露一个全局 `node(id: ID!)` resolver，接受 base64 编码的全局 ID 并返回匹配对象。解码后的 ID 形如 `TypeName:numeric_id`（例如 `T3JkZXI6MTIzNDU=` 解码为 `Order:12345`）。路由级认证仍然生效，但 resolver 不按查看者限定作用域。
- **关键技巧：** 即使应用的常规 API 通过其他 resolver（`viewer.orders`）强制所有权，`node()` resolver 仍是一个后门，可按全局 ID 返回任意类型的任意对象。
- **为何重要：** 审计 GraphQL 目标的操作者必须在宣布 schema 安全之前，始终用跨租户 ID 探测 `node()`（及其复数形式 `nodes()`）。

### 作为授权绕过的批量赋值（mass-assignment）

- **来源：** OWASP API Security Top 10（API3: Excessive Data Exposure / API6: Mass Assignment，视版本而定）。记录在众多已披露报告以及十多年来的 Rails / Django 安全公告中。
- **模式形态：** 应用在个人资料 / 设置 / 账户端点接受 JSON 请求体并将其合并到用户对象。预期字段是 `name`、`email`。攻击者添加 `role: "admin"`、`is_verified: true`、`email_verified_at: "2024-01-01"`、`owner_id: <victim>`。服务器盲目应用所有字段。
- **关键技巧：** 这是 IDOR 的一个变体，其中被非法修改的“对象”是*攻击者自己的*用户记录，但修改跨越了授权边界（角色、验证状态、组织成员关系）。
- **为何重要：** 处于 IDOR 与 API 错误配置的边界。它能获得赏金，因为该链在一次请求中即可到达权限提升。

### 通过基于时间戳的 UUIDv1 猜测 UUID

- **来源：** RFC 4122 公开记录了 UUID 结构；CVE-2025 披露以及若干漏洞赏金文章记录了 UUIDv1 的时间戳泄露特性。引用 RFC 4122 与该类别。
- **模式形态：** 目标使用 `UUIDv1`（时间戳 + 派生自 MAC 的节点 ID）。前 60 位以 100ns 分辨率编码生成时间；节点 ID 在应用主机间通常稳定。能观察到少量合法 UUID 的攻击者可缩小未见 UUID 的时间戳窗口，并用可控的搜索空间暴力破解。
- **关键技巧：** “UUID”并不等同于“随机”。UUIDv1、v2 以及某些自定义的“类 UUID”方案会泄露结构信息。只有 v4（随机）和 v7（时间戳 + 随机尾）默认安全，而 v7 仍会泄露创建时间。
- **为何重要：** 接手“ID 看起来随机”的目标时，操作者应始终解码几个 UUID 并检查版本半字节，然后再断定枚举不可行。

---

## 模式库

### 顺序数字 ID 枚举

- **何时怀疑：** URL / API 响应包含 `id=1234`、`order=5678`、`/users/9012`。连续多次操作显示连续整数。
- **测试：** 从自己的会话出发，GET `/api/orders/<your_id - 1>`、`/api/orders/<your_id + 1>`，用 Burp Intruder 或 curl 循环遍历该范围。比较响应体以寻找差异。
- **验证：** 响应包含与*另一用户*绑定的数据——姓名、邮箱、地址、支付方式，这些不可能是你自己写入的。开设第二个测试账户以确认跨账户读取。
- **赏金等级依据：** Medium 到 High。当泄露数据为 PII、财务数据，或与 PII 串联用于欺诈时更高。

### 通过可预测构造枚举 UUID

- **何时怀疑：** URL 中的“UUID”并非纯随机。解码版本半字节——规范 UUID 的第 14 个字符是 `1`（UUIDv1）、`4`（UUIDv4）、`7`（UUIDv7）等。
- **测试：** 从合法流程中收集约 20 个 UUID（你自己账户的创建过程、管理 UI 中可观察到的）。绘制时间戳以推导每实例计数器，并暴力破解相邻 UUID。
- **验证：** 成功获取未知 UUID 的对象，其中含有跨账户数据。
- **赏金等级依据：** Medium 到 High。

### HTTP 方法替换（GET ↔ POST ↔ PUT ↔ DELETE）

- **何时怀疑：** 应用使用 REST 风格 URL 方案，GET 有认证检查，但同一路径上的 PUT/DELETE 使用不同的中间件。
- **测试：** 对每个带 ID 的端点，也尝试针对同一 URL 发送 `OPTIONS`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`、`TRACE`。有些路由器按方法分派到不同处理程序，而并非所有处理程序都会经过认证中间件。
- **验证：** PUT/DELETE 对另一用户的资源成功（状态 200/204 且资源被修改）。用后续 GET 确认。
- **赏金等级依据：** High。写入型 IDOR 比读取型 IDOR 影响更大。

### `X-HTTP-Method-Override` 请求头

- **何时怀疑：** 框架支持该覆盖请求头（较旧的 Rails、某些 Java 栈、某些 Node 中间件）。
- **测试：** 发送 `POST /api/users/<victim>`，携带请求头 `X-HTTP-Method-Override: DELETE`（或表单体中的 `_method=DELETE`，或 `?_method=DELETE`）。
- **验证：** 尽管原始方法是 POST，资源仍被修改。
- **赏金等级依据：** 可触达时为 High。

### 数组包装参数（参数污染）

- **何时怀疑：** API 接受 ID 参数，且你怀疑所有权检查使用简单相等比较（`if record.user_id == current_user.id`）。
- **测试：** 发送 `id=<your_id>&id=<victim_id>`（HTTP 参数污染——last-wins 还是 first-wins 因技术栈而异）。或者如果端点接受 JSON，则使用 JSON `{"id": ["your_id", "victim_id"]}`。或在 URL 编码请求体中使用 `id[]=victim_id` 使参数成为数组。
- **验证：** 所有权检查通过（你首先提供了自己的 ID），但底层查询作用于第二个 ID。响应包含受害者数据。
- **赏金等级依据：** High。展示了 TOCTOU 风格的认证绕过。

### JSON 请求体中的隐藏数字字段

- **何时怀疑：** 端点接受一个在常规请求中省略 ID 字段的 JSON 请求体；服务器从会话推断所有权。怀疑添加显式 ID 字段会覆盖会话派生的所有者。
- **测试：** 在设置 / 个人资料 / 资源创建端点的 JSON 请求体中加入 `"owner_id": <victim>`、`"user_id": <victim>`、`"account_id": <victim>`、`"organization_id": <victim>`。
- **验证：** 操作作用于受害者的账户。
- **赏金等级依据：** 当触及角色/所有权状态时为 High 到 Critical。

### GraphQL `node()` / `nodes()` resolver

- **何时怀疑：** 遵循 Relay 约定（`__typename`、作为全局 ID 的 `id`、edge/connection 类型）的 GraphQL 端点。
- **测试：** 解码一个已知全局 ID（base64 → `TypeName:numeric`），修改数字，重新编码，并查询 `node(id: "<new>") { __typename ... on TypeName { sensitive_field } }`。
- **验证：** 尽管特定类型的 resolver 有正确的认证，仍通过全局 node resolver 返回另一用户的对象。
- **赏金等级依据：** High。

### 基于 GraphQL 别名的批处理枚举

- **何时怀疑：** 没有逐请求速率限制的 GraphQL 端点；你在单个 resolver 中发现了一个 IDOR。
- **测试：** 构建单个包含 N 个别名调用的查询——`q1: user(id: 1) { email } q2: user(id: 2) { email } ...`——在一次 HTTP 请求中枚举范围，绕过速率限制。
- **验证：** 单个查询返回 N 条记录。
- **赏金等级依据：** 放大底层 IDOR；因绕过而获得增量赏金。

### 路径遍历式 IDOR（`/users/me` → `/users/<id>`）

- **何时怀疑：** 应用有一个映射到当前用户的 `/me` 风格别名；怀疑它是 `/users/<id>` 之上使用会话派生 ID 的薄封装。
- **测试：** GET `/api/users/me`，观察重定向或响应。然后用你自己的会话直接 GET `/api/users/<victim_id>`。
- **验证：** 直接访问成功。
- **赏金等级依据：** Medium 到 High。

### 下载端点中的文件名 IDOR

- **何时怀疑：** `/invoices/download?file=invoice_12345.pdf`、`/exports/2024/report-<id>.csv`。
- **测试：** 递增、预测模式或枚举文件名。如果下载直接按文件名提供且无所有权检查，你就能读取其他用户的文件。
- **验证：** 下载到跨账户文件。
- **赏金等级依据：** High；通常包含大量 PII。

### 多租户 SaaS 中的租户 ID 替换

- **何时怀疑：** URL 包含租户 slug 或 ID（`/orgs/acme/users`、`/api/tenants/123/billing`）。租户 ID 来自 URL 而非会话。
- **测试：** 在 URL 中替换为另一租户的 slug/ID。某些应用检查你*已通过认证*，但不检查你*属于所请求的租户*。
- **验证：** 返回跨租户数据。
- **赏金等级依据：** 可触达时为 Critical。跨租户数据泄露是 SaaS 项目的首要关注点。

### 通过响应形态差异的 IDOR（时序或大小预言机）

- **何时怀疑：** 无论授权与否，端点始终返回 200 OK，但授权与未授权对象的响应*体大小*不同（一个返回 `{}`，另一个返回完整记录）。
- **测试：** 遍历 ID，比较响应大小。即使敏感字段被剥离，记录的存在/缺失本身就是信息。
- **验证：** 合法跨用户 ID 与无效 ID 的响应可区分。即使只是存在性披露，也可作为枚举报告。
- **赏金等级依据：** 单独看 Low 到 Medium；作为链原语有用。

### 通过 webhook / 回调端点触发的 IDOR

- **何时怀疑：** 应用用包含 ID 的 payload 调用用户提供的 webhook（通知、集成事件）。webhook 接收方可能由攻击者控制，但*触发的操作*仍作用于内部资源。
- **测试：** 在自己账户中配置一个 webhook，触发一个引用受害者资源 ID 的事件，观察系统是否针对受害者数据处理该事件。
- **验证：** webhook 触发且受害者侧状态改变。
- **赏金等级依据：** 可触达时为 High。

### 通过“分享”或“邀请”链接复用的 IDOR

- **何时怀疑：** 应用生成看起来随机但可猜测、顺序或永不过期的分享/邀请令牌。
- **测试：** 为自己的资源生成一个分享链接，观察令牌格式。暴力破解或预测其他令牌。测试授予对象 A 协作权限的令牌是否也授予同一租户中对象 B 的访问权。
- **验证：** 通过预测/泄露的令牌实现跨资源访问。
- **赏金等级依据：** Medium 到 High。

### 通过缓存层（代理 / CDN）的 IDOR

- **何时怀疑：** 响应被缓存在不考虑用户身份的层（缓存键省略了用户维度）。用户获取 `/api/profile`，响应被缓存，第二个用户获取同一 URL，得到第一个用户的数据。
- **测试：** 两个并发用户使用同一 URL，观察响应中的 `Cache-Control` 和 `Vary` 头。如果 `Vary` 缺少区分用户的头（`Authorization` 或会话 cookie），缓存可造成跨用户污染。
- **验证：** 第二个用户在没有认证上下文的情况下看到第一个用户的数据。
- **赏金等级依据：** 可复现时为 Critical。另见 `hunt-cache-poison`。

---

## 反模式（误报陷阱）

### 200 OK 但实际没有泄露数据

- **看起来像：** 你 GET `/api/orders/<victim_id>`，服务器返回 200。
- **实际是：** 许多 API 在授权失败时返回 200 及空响应或净化后的响应（`{"items": []}`、`{"error": "not found"}`）。仅状态码不是证明。
- **如何证伪：** 将响应体与授权响应对比。如果未授权响应不携带任何可识别受害者的数据，则不存在 IDOR——只是软失败 UX。开设第二个测试账户，写入独特数据，并确认你能跨会话读取它。

### 权限检查通过但实际上无法读取受害者数据

- **看起来像：** 你构造了 IDOR 请求，服务器返回 200 和数据，你假定数据是受害者的。
- **实际是：** 数据可能是*你自己的*，经由未清理参数提供，但按你会话的所有权解析。尽管接受攻击者提供的 ID，该端点在底层仍限定到你的会话。
- **如何证伪：** 使用一个数据带有唯一标记的新受害者账户（例如用户名 `victim-<uuid>`、个人资料字段 `marker-<uuid>`）。如果 IDOR 响应不含该标记，你读到的是自己限定范围内的数据，而非受害者数据。

### 来自你自己先前会话的缓存响应

- **看起来像：** 你浏览 `/api/users/<victim_id>` 并看到受害者数据。
- **实际是：** 你的浏览器或中间代理缓存了你在管理受害者时（例如在冒充测试期间）的*合法*响应，现在你看到的是缓存副本。
- **如何证伪：** 清除缓存，运行全新的隐身会话，并复现。如果 IDOR 不再复现，原始观察是陈旧缓存，而非实时 IDOR。

### “敏感字段”本就公开

- **看起来像：** 你读取另一用户的资料对象，看到其邮箱 / 用户名 / 显示名称。
- **实际是：** 许多平台有意公开用户名和显示名称。如果泄露字段已可在用户的公开资料页上发现，该“IDOR”只是公开 API 在做它该做的事。
- **如何证伪：** 将泄露字段与公开资料页对比。如果你能通过 IDOR 获取的一切都已是公开的，就没有越过隐私边界——该缺陷为 N/A。在报告前寻找额外字段（邮箱、电话、账单、内部标志）。

## 值得注意的已披露 IDOR 报告（具体）

上述类别模式是操作者价值；这些具体的高赏金披露将其锚定到真实、可验证的案例。

### 缺少对象级检查 → 删除 / 修改 / 读取另一用户的数据

- **来源：** 在媒体功能上远程删除任何人的内容（<https://hackerone.com/reports/1819832>, $15,000）；因缺少权限检查而删除全部约 4.4M 条私信（<https://hackerone.com/reports/1213237>, $5,000）；通过导入 ID 转移/窃取另一项目的 issue 和合并请求（<https://hackerone.com/reports/743953>, $20,000）；任意读取另一用户的私有仓库（<https://hackerone.com/reports/3124517>, $10,000）。
- **模式形态：** 读取或改变状态的操作接受对象标识符并强制认证，但不强制*所有权*——因此替换 ID 就能触达另一租户的对象。删除/修改变体影响最大（数据破坏）。
- **关键技巧：** 对每个对象作用域的操作（GET/PUT/DELETE、导入/转移），将 ID 替换为受害者的并确认真实效果（返回数据或状态改变），而不是只看 200。测试破坏性动词——DELETE IDOR 测试不足，且赏金最高。

### 账户管理上的 IDOR → 权限 / PII 暴露

- **来源：** 向另一所有者的企业账户添加带权限的次要用户（<https://hackerone.com/reports/415081>, $10,500）；通过构造的邀请查看任何用户的邮箱（<https://hackerone.com/reports/2032716>, $12,500）。
- **模式形态：** 账户/组织管理端点（添加成员、邀请、查看资料）通过 ID 引用目标账户/用户，却不验证调用者对其的权限——导致权限分配或跨租户 PII。
- **关键技巧：** 聚焦组织/团队/账单管理端点；对象是*账户*，因此那里的 IDOR 会升级为权限或 PII 暴露。当它把受控用户添加到受害者账户时，与 `hunt-ato` 重叠。

### 更多已公开披露报告（此类）

更多高信号的公开 IDOR 披露；请阅读原始来源获取完整技术。

- <https://hackerone.com/reports/767770> — $20000
- <https://hackerone.com/reports/1658418> — $5000
- <https://hackerone.com/reports/1145428> — $5750
- <https://hackerone.com/reports/1966006> — $3000
- <https://hackerone.com/reports/698579> — $0
- <https://hackerone.com/reports/762510> — $0
- <https://hackerone.com/reports/1250037> — $3000
- <https://hackerone.com/reports/2483666> — $2500
- <https://hackerone.com/reports/2442008> — $0
- <https://hackerone.com/reports/1392630> — $2500
- <https://hackerone.com/reports/1501611> — $0
- <https://hackerone.com/reports/2487889> — $0
- <https://hackerone.com/reports/876300> — $0
- <https://hackerone.com/reports/1581240> — $0
- <https://hackerone.com/reports/3154983> — $0
- <https://hackerone.com/reports/703058> — $0
- <https://hackerone.com/reports/2528293> — $1160
- <https://hackerone.com/reports/980511> — $1500
- <https://hackerone.com/reports/1475520> — $0
- <https://hackerone.com/reports/391092> — $0
- <https://hackerone.com/reports/1661113> — $0
- <https://hackerone.com/reports/915114> — $0
- <https://hackerone.com/reports/1751258> — $1730
- <https://hackerone.com/reports/514897> — $1500
- <https://hackerone.com/reports/974222> — $0
- <https://hackerone.com/reports/2633771> — $0
- <https://hackerone.com/reports/837400> — $0
- <https://hackerone.com/reports/1410498> — $1250
- <https://hackerone.com/reports/2868084> — $0
- <https://hackerone.com/reports/536853> — $0
- <https://hackerone.com/reports/1892200> — $1160
- <https://hackerone.com/reports/283014> — $1000
- <https://hackerone.com/reports/56511> — $1000
