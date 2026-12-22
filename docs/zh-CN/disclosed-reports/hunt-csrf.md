> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-csrf.md](../../disclosed-reports/hunt-csrf.md)

# hunt-csrf：模式库

> `hunt-csrf` 背后的模式与可验证的公开示例。这是操作者级别的参考，并非完整枚举。引用的示例是广泛讨论的公开案例，任何读者都可搜索并核实；未引用的模式是来自公开漏洞赏金披露、CVE、OWASP 指南和会议研究的通用操作者知识。

当受影响的操作具有真实的账户级或财务后果、攻击者只需受害者访问页面（无需点击）、且利用链达到账户接管或持久性数据破坏时，CSRF 才能带来回报。现代浏览器（默认 SameSite=Lax 的 Chrome 80+）改变了门槛：简单的“无令牌 POST CSRF”得手的情况已更少见，但攻击面已转向方法混淆、JSON 伪装为 text/plain 绕过、为跨站嵌入而覆盖 SameSite=None、子域信任，以及 OAuth `state` 参数处理不当。以下模式聚焦于在 2024-2026 年仍能获得赏金的操作者级原语。

## 引用公开示例

### Gmail 邮件过滤器 CSRF（2007）

- **来源：** 由 GNUCITIZEN 的研究人员于 2007 年披露，此后在 OWASP CSRF 参考资料和无数 Web 安全教材中广泛记载。该漏洞虽属历史，却是经典的“真金白银”CSRF 案例研究，因为它具有持久性、可在野利用，并具有明确的账户接管影响。
- **模式形态：** Gmail 的过滤器创建端点接受已认证的 POST 请求而不要求反 CSRF 令牌。恶意页面可以提交隐藏表单，创建新的邮件过滤器，将所有来信转发至攻击者控制的地址。受害者账户在实时被静默吸取，UI 上没有任何提示。
- **关键技巧：** 攻击者无需攻破密码或任何会话令牌。该操作会改变状态，跨源请求自动发送认证 cookie，而目标信任该 cookie 作为意图证据。转发规则操作还会跨登录持续存在：一次性 CSRF 就造成了无限期的邮箱外泄。
- **为何重要：** 正是因为此漏洞，2008 年之后的每个 Web 框架都默认附带某种形式的 CSRF 令牌中间件。审计旧式企业应用、本地部署邮件系统和内部管理控制台的操作者仍会发现完全相同的形态：POST 端点、无令牌、持久性状态变更。教训是“只要它会改变状态且仅要求 cookie，就是候选目标，无论目标多旧或多‘企业级’”。

### Chrome 默认 SameSite=Lax（2020）

- **来源：** Chromium 项目公告与 Chrome 80 发布说明，2020 年 2 月。随后被 Firefox 和 Edge 采用。记录于 Chromium 的 SameSite 默认值推出页面以及 SameSite cookie 属性的 IETF 草案中。
- **模式形态：** 在此变更之前，未显式设置 `SameSite` 属性的 cookie 被视为 `SameSite=None`，会在跨源请求中自动发送，包括经典 CSRF 依赖的简单表单 POST。在 Chrome 80（以及其他浏览器的同类后续版本）之后，缺少 `SameSite` 默认变为 `Lax`，这会在跨源 POST 中移除 cookie，但仍在顶层 GET 导航中发送。
- **关键技巧：** 这是防御方式的转移，而非消除防御。会改变状态的 GET 端点、转换为同源内 POST 的顶层导航重定向，以及为支持嵌入场景而显式设置 `SameSite=None` 的应用，仍都存在 CSRF 漏洞。操作者必须检查实际的 `Set-Cookie` 响应头，而不能假设浏览器默认值提供了保护。
- **为何重要：** 许多项目如今以“现代浏览器默认 SameSite=Lax”为由拒绝 CSRF 报告。当 cookie 显式为 `SameSite=None`、端点接受 GET，或利用链涉及顶层导航时，这种研判结果是错误的。在报告中引用实际的 `Set-Cookie` 响应头，并在最新稳定版 Chrome 中演示可用的 PoC 的操作者，可以挫败这种降级企图。

### Grafana CVE-2022-21703（反 CSRF 绕过）

- **来源：** Grafana 安全公告 `GHSA-xc3p-ff4j-pj7p`，2022 年 2 月。CVE-2022-21703。影响 7.5.15、8.3.5、8.4.3 之前的 Grafana 版本。
- **模式形态：** Grafana 提供的反 CSRF 保护依赖于请求的 `Content-Type` 头属于已知列表之一。使用不在列表中的 `Content-Type` 的跨源 POST（或用 `text/plain` 请求体夹带 JSON）在已认证 API 端点上完全绕过了 CSRF 检查，包括能够执行数据源插件操作和创建管理 API 密钥的端点。
- **关键技巧：** 该漏洞存在于一项本应*安全失败*的纵深防御检查中。遇到“我们有 CSRF 检查，你不可能有 CSRF”的操作者，应枚举允许的 Content-Type 并逐一尝试其他类型来验证该检查。框架常将 `application/json` 和 `application/x-www-form-urlencoded` 列入白名单，却忘记 `text/plain`、不含 boundary 的 `multipart/form-data` 或厂商特定的 MIME 类型。
- **为何重要：** Grafana 被部署在大多数现代工程组织的内部仪表盘中，且常在子域上对外暴露。版本侦察（`/api/health` 会返回版本）加上针对未修补实例的 CVE-2022-21703 PoC，是一种一级付费发现项模式。除 Grafana 本身之外，该漏洞的*形态*（有缺口的 Content-Type 白名单）可推广到许多内部管理控制台。

### PortSwigger CSRF 研究与 Burp CSRF PoC 生成器

- **来源：** PortSwigger Web Security Academy 的 CSRF 实验，多年工作成果记录在 portswigger.net/web-security/csrf。Burp Suite 的 CSRF PoC 生成器（右键 → Engagement Tools → Generate CSRF PoC）是操作者在报告中可复现地演示 CSRF 的标准工具。
- **模式形态：** PortSwigger 的研究编录了直接对应操作者探测手法的真实防御绕过：令牌绑定到会话而非用户、仅在存在时验证令牌（完全省略令牌）、令牌与 cookie 匹配（双重提交）、Referer 头检查绕过，以及通过 text/plain 发送 JSON 的技巧。每个实验都对应真实漏洞赏金项目中出现的发现项形态。
- **关键技巧：** 这些实验并非理论，它们复现了已披露漏洞的形态。未做过这些实验的操作者会完全错过“令牌验证过于宽松”这一类。
- **为何重要：** 在报告中引用实验/主题可表明该漏洞属于具有文档化影响的已知类别，从而缩短研判争论。这些训练也是针对真实 CSRF 挖掘中所用具体探测手法的操作者级动手实践。

---

### 敏感功能上的 CSRF 保护缺失/可绕过

- **来源：** 某企业服务器上的管理控制台 CSRF 保护绕过（通过令牌路径中的路径遍历）（<https://hackerone.com/reports/1497169>，$10,000）；一个缺少 CSRF 保护的集成设置流程（<https://hackerone.com/reports/170552>，$2,500）。
- **模式形态：** 改变状态的端点要么省略反 CSRF 令牌，要么接受请求而不验证令牌，或者令牌检查可被绕过（可预测、被反射，或可通过遍历/解析器怪癖触达）。攻击者托管的页面强制受害者已认证的浏览器执行操作。
- **关键技巧：** 对每个敏感 POST，移除 CSRF 令牌并重放；换成另一用户的令牌；更改 `Content-Type` 以绕过简单检查；测试令牌是否根本未验证。确认该操作可跨源执行。
- **为何重要：** 经典问题，但在影响较高的管理/集成/配置端点上仍能获得赏金。

### 移动端深度链接 / 跨应用 CSRF

- **来源：** 一个移动应用深度链接被用于执行 CSRF“关注”操作（<https://hackerone.com/reports/583987>，$1,540）。
- **模式形态：** 移动应用注册了深度链接/自定义 URL scheme 处理程序，会使用应用已认证的会话触发改变状态的操作，且没有源/intent 检查；网页或另一应用可调用该深度链接强制操作。
- **关键技巧：** 枚举应用的深度链接/intent 过滤器；构造一个执行敏感操作的链接并从网页触发。可与 `hunt-dom`/移动端红队技能配合。
- **为何重要：** CSRF 在移动端的对应形式，常被遗漏，因为 Web CSRF 防御不覆盖自定义 scheme。

### CSRF / XSSI 串联令牌或数据窃取 → ATO

- **来源：** 一个通过不充分的 URL 校验泄露访问令牌及其他第三方数据的问题（<https://hackerone.com/reports/1923672>，$2,450）；XSSI 使邮箱地址窃取和代表受害者发帖成为可能（<https://hackerone.com/reports/450796>，$3,500）。
- **模式形态：** 跨站请求读取包含秘密（OAuth 授权码、访问令牌或 PII）的响应，因为端点返回敏感 JSON 而没有反 XSSI 保护，或者重定向/校验缺陷跨源泄露令牌。
- **关键技巧：** 寻找返回秘密且缺少 `X-Content-Type-Options`/解析器防护的 JSON/JS 端点；测试其跨源可读性。当泄露值是认证令牌时可串联至 `hunt-ato`。
- **为何重要：** 将 CSRF/XSSI 从“强制操作”提升为“窃取会话”。

### 更多已公开披露报告（此类）

以下额外的高价值公开披露报告体现了上述模式；如需完整技术请阅读原始来源。

- <https://hackerone.com/reports/805073>：$2940
- <https://hackerone.com/reports/1493437>：$2500
- <https://hackerone.com/reports/1543234>：$2500
- <https://hackerone.com/reports/807924>：$0
- <https://hackerone.com/reports/103787>：$2500
- <https://hackerone.com/reports/994504>：$1900
- <https://hackerone.com/reports/463330>：$0
- <https://hackerone.com/reports/47472>：$2000
- <https://hackerone.com/reports/442901>：$0
- <https://hackerone.com/reports/1727221>：$0
- <https://hackerone.com/reports/1087436>：$1000
- <https://hackerone.com/reports/624645>：$1000
- <https://hackerone.com/reports/15412>：$1000

## 模式库

### 经典 POST CSRF：无令牌、仅 cookie 认证

- **何时怀疑：** 会改变状态的 POST 端点（修改邮箱、修改密码、添加好友、转账、更新设置）。表单中没有 CSRF 令牌。会话 cookie 未设置 `SameSite` 属性，或显式为 `SameSite=None`。
- **测试：** 在 Burp 中捕获合法请求。移除 `Origin`、`Referer` 及任何非 cookie 的认证头。仅携带 cookie 重放。若成功，构造 HTML PoC：`<form action="https://target/settings" method="POST"><input name="email" value="attacker@evil"></form><script>document.forms[0].submit()</script>`。
- **验证：** 将 PoC 托管在 attacker.tld 上。从登录着受害者测试账户的第二个浏览器访问 PoC URL。确认受害者账户中的状态已变更（邮箱字段现在显示 attacker@evil）。
- **赏金级别理由：** 通常为中危；当操作影响账户（修改邮箱、触发密码重置、禁用 MFA）并串联至 ATO 时为高危。

### 基于 GET 的状态变更 CSRF

- **何时怀疑：** 应用将 GET 用于本应为 POST/PUT/DELETE 的操作：`/account/delete?id=42`、`/transfer?to=x&amount=100`、`/admin/disable_user?u=victim`。常见于旧式管理面板和内部工具。
- **测试：** 使用 `<img src="https://target/account/delete?id=42">` 或 `<a href="https://target/transfer?to=attacker&amount=100">Click for prize</a>` 进行顶层导航。GET 请求在顶层导航时绕过 SameSite=Lax。
- **验证：** 从干净的受害者浏览器访问承载 `<img>` 标签的页面或点击链接。确认操作已执行。
- **赏金级别理由：** 高危。基于 GET 的状态变更也违反 HTTP 语义；许多项目将其视为比“缺少 CSRF 令牌”更高严重性的发现项，因为修复需要重新设计 API。

### 通过 `enctype="text/plain"` 的 JSON 请求体 CSRF

- **何时怀疑：** API 端点接受 `Content-Type: application/json` 并处理 JSON 请求体。使用 cookie 认证。服务器不强制自定义头检查（不要求 `X-Requested-With`，不触发预检）。
- **测试：** 构造一个 HTML 表单，使 input 名称与值在以 `text/plain` 提交时产生有效的 JSON 字符串。示例：`<form action="https://target/api/transfer" method="POST" enctype="text/plain"><input name='{"to":"attacker","amount":100,"x":"' value='ignore"}'></form>`。浏览器以 `Content-Type: text/plain` 发送请求体 `{"to":"attacker","amount":100,"x":"=ignore"}`，这是 CORS 简单请求，无需预检。
- **验证：** 服务器将请求体按 JSON 处理（因为大多数 JSON 解析器不依赖 content-type）并执行操作。
- **赏金级别理由：** 中危至高危。该漏洞类别反复出现，因为开发者假定强制 `application/json` content-type 就等同于 CSRF 防护。

### 带凭据的 CORS 错误配置 → 反射源 CSRF

- **何时怀疑：** 响应带有 `Access-Control-Allow-Origin: <reflected request origin>` 和 `Access-Control-Allow-Credentials: true`。端点敏感且接受 cookie。
- **测试：** 从 attacker.tld 发送 `fetch('https://target/api/secret', {credentials: 'include'})`。如果响应可读，攻击者就能跨源读取已认证内容。若用于状态变更，则改为发送 POST。
- **验证：** attacker.tld 的浏览器控制台记录响应体或操作的成功指示。
- **赏金级别理由：** 高危。带凭据的反射源是严格的策略违规；可同时串联数据外泄与 CSRF。

### 通过顶层导航 + GET 绕过 SameSite=Lax

- **何时怀疑：** Cookie 为 `SameSite=Lax`。状态变更端点接受 GET（或接受 POST 但通过 302 将 POST→GET 重定向）。
- **测试：** 将操作 URL 放入链接，或通过 `window.location = 'https://target/action?...'` 自动导航。SameSite=Lax 会在顶层导航（包括 GET）时发送 cookie。
- **验证：** 操作在受害者会话中执行。
- **赏金级别理由：** 中危。常被研判以“这是预期的 SameSite=Lax 行为”驳回；应引用 cookie 头并演示明确的状态变更来反驳。

### 通过攻击者控制的子域绕过 SameSite

- **何时怀疑：** 目标有子域通配 cookie（`Domain=.target.tld`），或在 `*.target.tld` 上存在任何子域接管、XSS 或开放重定向。SameSite=Lax/Strict 在 cookie 语境下将 `evil.target.tld` 视为同站。
- **测试：** 从受控子域（`takenover.target.tld` 或 `xss.target.tld`）执行 CSRF，cookie 会作为同站发送。
- **验证：** 操作执行。记录利用链：子域接管 → CSRF。
- **赏金级别理由：** 严重级别的利用链。单独的子域接管可能支付低至中危赏金；与仅凭 CSRF 即可的状态变更串联时达到高危。

### 未绑定会话的令牌复用

- **何时怀疑：** 应用包含 CSRF 令牌，但令牌看起来是确定性的、短时效的，或是按应用而非按会话生成的。
- **测试：** 在两个浏览器中登录两个测试账户。从表单中获取用户 A 的令牌。使用用户 A 的令牌提交用户 B 的状态变更请求。如果被接受，说明令牌未绑定会话。
- **验证：** 用户 B 的操作在用户 A 的令牌下执行。或者：从未认证页面（登录表单）获取令牌，用于已认证的状态变更。
- **赏金级别理由：** 中危。利用要求攻击者先获取有效令牌，但在许多设计中令牌会通过 HTML 泄露给匿名访客。

### 通过省略 Referer 绕过 Referer 头检查

- **何时怀疑：** 服务器验证 `Referer` 与源匹配。防御看似稳健，但实现在 `Referer` 缺失时可能“失败开放”。
- **测试：** 从会去除 Referer 的页面发送 CSRF 请求：`<meta name="referrer" content="no-referrer">`、`https→http` 重定向链，或在攻击者页面上设置 `Referrer-Policy: no-referrer`。
- **验证：** 请求在不带 Referer 的情况下成功，因为验证逻辑将缺失视为“内部请求”。
- **赏金级别理由：** 中危至高危。

### 通过 `null` 源绕过 Origin 头检查

- **何时怀疑：** 服务器验证 `Origin` 头。防御看似稳健，但可能接受 `Origin: null`。
- **测试：** 从沙箱 iframe 触发请求：`<iframe sandbox="allow-scripts allow-forms" src="data:text/html,<form>..."></iframe>`。沙箱 iframe 会发送 `Origin: null`。另外：`file://` 源在某些浏览器上也会发送 `Origin: null`，某些重定向链会丢弃 Origin 头。
- **验证：** 请求成功，因为验证器将 `null` 视为同源或特例绕过。
- **赏金级别理由：** 中危至高危。

### 方法覆盖走私（`X-HTTP-Method-Override`）

- **何时怀疑：** 后端框架支持方法覆盖头：Express、Rails（`_method` 查询参数）、Symfony（`X-HTTP-Method-Override`）。应用的 CSRF 中间件检查的是*接收到的* HTTP 方法，而不是被覆盖的方法。
- **测试：** 携带 `X-HTTP-Method-Override: DELETE` 发送 POST（或在表单体中传 `_method=DELETE`）；CSRF 中间件看到 POST 便放行，但框架将请求分派为 DELETE。Cookie 正常附加。
- **验证：** 敏感的 DELETE/PUT 通过 POST 请求执行。
- **赏金级别理由：** 高危。该漏洞是纵深防御缺口；应用以为 DELETE 因属于非简单请求而受保护，但方法覆盖重新启用了 CSRF。

### 用于账户劫持的登录 CSRF

- **何时怀疑：** 登录端点接受带凭据的跨源 POST 且没有 CSRF 令牌。攻击者可强迫受害者登录*攻击者的*账户。
- **测试：** 构造携带攻击者凭据发往 `/login` 的表单 POST。强制受害者浏览器提交。受害者现在以攻击者身份登录；其输入的任何数据（搜索查询、资料更新、支付信息）都会进入攻击者的账户，之后可被访问。
- **验证：** 受害者的浏览器会话显示攻击者的账户。与攻击者资料中的 self-XSS 结合，就成为针对受害者的 XSS。
- **赏金级别理由：** 单独为中危；与 self-XSS 或支付信息捕获串联时为高危。

### 登出 CSRF（DoS / 钓鱼链）

- **何时怀疑：** 登出端点可通过 GET 访问且没有 CSRF 保护。
- **测试：** 从任意跨源页面使用 `<img src="https://target/logout">`。使受害者登出。
- **验证：** 受害者会话被销毁。
- **赏金级别理由：** 单独为低危（骚扰）；串联时为中危：强制登出 + 在受控子域上对重新登录流程进行钓鱼。

### OAuth `state` 参数缺失或未验证 → 账户关联 CSRF

- **何时怀疑：** OAuth 回调端点 `/auth/callback?code=...&state=...` 接受缺少或未验证 `state` 参数的请求。身份提供方签发的授权码可被 SP 兑换，而未绑定到发起流程的用户。
- **测试：** 以攻击者身份发起 OAuth 关联流程，从 IDP 捕获授权码，然后伪造回调 URL `https://target/auth/callback?code=<attacker_code>` 并发送给受害者。受害者浏览器访问回调，目标兑换该码，将攻击者的 IDP 身份关联到受害者账户。
- **验证：** 受害者账户现在附着了攻击者的社交/SSO 身份。攻击者可通过 SSO 登录并访问受害者账户。
- **赏金级别理由：** 严重。通过 OAuth 关联流程实现账户接管。另见 `hunt-oauth`。

---

## 反模式（误报陷阱）

### 将“Bearer 令牌端点”声称为 CSRF

- **看起来像：** `/api/v1/account/delete` 的 API 端点接受 `Authorization: Bearer <jwt>`。没有 CSRF 令牌。操作者想声称这是 CSRF。
- **实际是：** Bearer 令牌不会由浏览器自动发送。攻击者需要先获取受害者的 JWT 才能伪造请求，这属于另一个漏洞类别（令牌窃取、XSS、拦截刷新）。CSRF 要求浏览器*自动附加*认证凭据。
- **如何证伪：** 构造 CSRF PoC 并跨源提交。如果请求缺少 `Authorization` 就会失败。如果你必须手动注入令牌，那就不是 CSRF，而是别的东西（例如窃取令牌后再伪造请求的 XSS）。

### 以“浏览器默认保护”为由驳回 SameSite=Lax

- **看起来像：** 研判以“Chrome 80+ 默认 SameSite=Lax，因此跨源 POST 不携带 cookie”关闭 CSRF 报告。
- **实际是：** 这种反驳在三种情况下是错误的。(1) Cookie 在 `Set-Cookie` 中显式为 `SameSite=None`，应引用该响应头。(2) 端点接受 GET，顶层 GET 导航在 Lax 下会携带 cookie。(3) 利用链涉及受控子域或 `null` 源，在 SameSite 规则下属于同站。记录适用的是哪种情况，并在最新稳定版 Chrome 中演示可用 PoC。
- **如何证伪：** 从在线服务器读取实际的 `Set-Cookie` 响应头。在默认设置的最新 Chrome 中复现。如果 PoC 有效，研判的反驳在经验上就是错误的。

### “固定 CSRF 令牌”：每个用户值相同

- **看起来像：** 应用在每个表单中嵌入 `<input name="csrf_token" value="STATIC_VALUE">`。该值在每个会话中都相同且从不变更。
- **实际是：** 常量不是令牌。操作者可能想将其报告为“弱 CSRF 保护”，但如果所有用户的值都相同，_任何人都能读取它_（它就在页面 HTML 中），攻击者只需将常量放入其 PoC 即可。该防御提供零安全性；问题*就是* CSRF，而不是“弱 CSRF”。
- **如何证伪：** 展示在两个不同浏览器会话和两个不同用户账户中值相同。在 CSRF PoC 中包含该常量。如果请求成功，项目应将其视为完整 CSRF，而非“令牌弱点”降级。

### 将失败的 CORS 预检声称为“CSRF 已被阻止”

- **看起来像：** 操作者用 `Content-Type: application/json` 探测跨源 `fetch()`，浏览器发出 OPTIONS 预检，服务器返回 403，操作者据此断定 CSRF 已被阻止。
- **实际是：** 预检仅在 CORS 非简单请求时触发。简单请求（GET、HEAD，以及使用 `text/plain`/`application/x-www-form-urlencoded`/`multipart/form-data` 的表单 POST）完全绕过预检。通过 HTML 表单提交的 CSRF 属于简单请求，无论服务器对 OPTIONS 返回什么，都绝不会触发预检。
- **如何证伪：** 从 `fetch` 改为 HTML 表单提交。如果表单 POST 在没有预检的情况下成功，CSRF 就可利用。预检的 403 只是误导。
