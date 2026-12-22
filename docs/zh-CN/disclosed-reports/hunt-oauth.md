> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-oauth.md](../../disclosed-reports/hunt-oauth.md)

# hunt-oauth — 模式库

> `hunt-oauth` 背后的模式与可验证的公开示例。面向操作者的参考，并非完整枚举。引用的示例是任何读者都能搜索并核实的广泛讨论公开案例；未引用的模式则来自公开漏洞赏金披露、IETF RFC、OAuth/OIDC 安全 BCP 文档以及会议研究的一般操作者知识。

OAuth 缺陷能带来顶级赏金，因为它们弥合了“一个小型客户端失误”与“永久账户接管”之间的差距。下方的模式围绕真实披露中反复出现的原语聚类：`redirect_uri` 解析器不一致、缺少 `state` 强制校验、隐式流令牌泄露、PKCE 降级、账户关联混淆代理，以及作用域蔓延。每条条目都包含具体的 HTTP 请求形态，因为 OAuth 是多步骤舞蹈，而缺陷通常位于构成流程的七个请求中的*某一个具体请求*里。

## 引用的公开示例

### PortSwigger OAuth 缺陷研究（Daniel Thatcher 等人）

- **来源：** PortSwigger Research，关于 OAuth/OIDC 漏洞的一系列研究。主题包括 redirect_uri 解析器不一致、OAuth 2.0 Authorization Server Issuer Identification 研究、mix-up 攻击以及 PKCE 降级。可在 portswigger.net/research 搜索；引用该研究项目。
- **模式形态：** 多部分研究证明 OAuth/OIDC 规范给实现留下了相当大的自由度——而*每一个*自由度点都至少成为过一个真实世界漏洞的来源。仅 redirect_uri 校验面就产生了数十种绕过变体，因为规范允许的规范化在不同库之间并不一致。
- **关键技巧：** 这些漏洞很少是密码学问题。它们位于 URL 解析、状态绑定、作用域处理以及 IdP 与依赖方之间的信任边界。审计 OAuth 流程的操作者从状态机转换检查清单中获益，多于从任何单个 payload 中获益。
- **为何重要：** 这一系列研究是 OAuth 漏洞挖掘操作者的实用手册。下方每个模式都可追溯到这条研究线中记录的原语。

### OAuth 2.0 安全最佳当前实践（RFC 9700）与威胁模型（RFC 6819）

- **来源：** IETF RFC 9700（2025）、RFC 6819，以及 OAuth 2.0 for Browser-Based Apps BCP。可在 ietf.org 公开获取。这些文档枚举了操作者应测试的威胁目录。
- **模式形态：** 每一 RFC 章节描述一类攻击及缓解措施。操作者可把 RFC 当作漏洞挖掘检查清单来读——对规范中的每个“MUST”或“SHOULD”，问“这个目标是否强制执行了它？”
- **关键技巧：** 反向阅读规范。BCP 中的每个“MUST”存在，都是因为有人曾因缺失该要求而受害。在尚未跟进的实现中，这些缺陷依然存在。
- **为何重要：** 权威参考。当研判质疑某项发现（“这真的是漏洞吗？”）时，引用被违反的 RFC 规范性要求是最干净的证明。

### CVE-2025 类 OAuth redirect_uri 绕过（行业模式）

- **来源：** 过去几年跨众多项目和 CVE 公开披露的 redirect_uri 绕过。该类别记录在主要 IdP（Google、Microsoft、Auth0、Okta）的 OAuth 安全公告中，以及 OWASP / Black Hat / DEF CON 的会议演讲中。引用该*类别*与规范措辞；具体报告编号各有不同。
- **模式形态：** 授权服务器接受与注册 URI 存在路径后缀、片段、查询字符串、子域或经由解析器怪癖（`@` userinfo、IDN 同形异义、大小写不敏感、尾斜杠）差异的 `redirect_uri` 参数。随后授权码被签发并重定向到攻击者控制的 URI。
- **关键技巧：** 符合规范的 redirect_uri *精确*匹配是唯一安全配置。任何更宽松的方式——前缀匹配、正则匹配、“以……开头”、子域通配——都产生过绕过类别。
- **为何重要：** 这是最常见的单一 OAuth 缺陷类别。操作者应始终枚举已注册的 redirect_uris（当 URI 畸形时，通常可在授权请求错误消息中看到），并测试每一种放宽原语。

### SAML XML 签名包装（XSW）攻击（含多个 CVE 的类别）

- **来源：** 波鸿鲁尔大学（Juraj Somorovsky 等）关于 XML Signature Wrapping 的原创研究；过去 15 年中记录在众多 SAML 实现的 CVE 中。SAML Raider Burp 扩展实现了八个 XSW 变体。交叉参考 `hunt-saml`。
- **模式形态：** SAML 断言是带签名的；签名通过引用覆盖特定 XML 元素。攻击者移动已签名的元素，同时插入应用逻辑会读取的修改版 Assertion，但签名验证器仍能找到其引用的元素并报告有效。
- **关键技巧：** 八个编目变体（XSW1–XSW8）的区别在于包装元素相对签名插入的位置，以及解析器如何遍历文档。SAML Raider 会迭代全部八个；顽固案例则手动编辑 XML。
- **为何重要：** OAuth 流程在企业侧常委托给 SAML；当 IdP 是 SAML 提供方时，理解 XSW 是必需的。该链（XSW → 篡改 NameID → 依赖方上的 ATO）已有充分记录，且能稳定获得赏金。

---

### redirect_uri 操纵 → 授权码 / 令牌窃取

- **来源：** OAuth `redirect_uri` 中的路径遍历将授权码泄露到攻击者控制的目的地（<https://hackerone.com/reports/1861974>, $2,000）；在重定向流程中通过 `postMessage` 窃取 OAuth 授权码/访问令牌（<https://hackerone.com/reports/1567186>）。
- **模式形态：** 授权服务器对 `redirect_uri` 校验宽松——前缀匹配、路径遍历、子域通配或 `postMessage` 中继——因此授权码/令牌被投递到攻击者控制的 URL。拿到授权码后，攻击者完成流程并接管账户。
- **关键技巧：** 测试每一种 `redirect_uri` 变形（追加路径、`../`、`.attacker.com`、`@attacker.com`、允许主机上的开放重定向），并观察 `code`/`access_token` 落在何处。可与 `hunt-open-redirect` 串联。
- **为何重要：** 主导性的 OAuth ATO 原语——一次宽松校验 = 完全账户接管。

### OAuth 流程 SSRF（授权 / 回调抓取 URL）

- **来源：** OAuth 授权控制器的 `access_token` 端点中的盲 SSRF（<https://hackerone.com/reports/398799>, $4,000）。
- **模式形态：** OAuth 授权/回调/令牌端点会抓取由攻击者影响的输入构建的服务端 URL（元数据文档、JWKS、提供方发现、头像）——可在认证前触达，使其成为高价值 SSRF 入口点。
- **关键技巧：** 将提供方发现/JWKS/`request_uri` 参数指向内部主机和 OOB 协作器。与 `hunt-ssrf` 重叠；此处记录是因为 OAuth 端点通常未认证且容易被忽视。
- **为何重要：** 认证前 SSRF 触达云元数据 → 基础设施沦陷。

### OAuth 授权绕过验证 / 权限检查

- **来源：** 通过 OAuth 流程绕过邮箱验证要求（<https://hackerone.com/reports/922456>, $3,000）；无应用权限的员工通过 OAuth 配置错误访问应用（<https://hackerone.com/reports/740989>）。
- **模式形态：** OAuth 授权路径跳过了常规流程所强制的控制——邮箱验证、作用域/权限检查或账户状态门控——因为提供方信任 OAuth 确立的身份而未重新检查。攻击者利用 OAuth 达到直接注册所禁止的状态。
- **关键技巧：** 对比直接注册强制的检查与 OAuth 路径强制的检查（邮箱已验证？已授予作用域？已检查角色？）。缺陷就是一条路径有而另一条路径缺失的检查。
- **为何重要：** 把“使用 X 登录”变成控制绕过；可与 `hunt-auth-bypass` 配对。

### 更多已公开披露报告（此类）

更多体现上述模式的高信号公开披露；请阅读原始来源获取完整技术。

- <https://hackerone.com/reports/294911> — $4000
- <https://hackerone.com/reports/65825> — $5000
- <https://hackerone.com/reports/392106> — $3000
- <https://hackerone.com/reports/202781> — $0
- <https://hackerone.com/reports/434763> — $2940
- <https://hackerone.com/reports/905607> — $0
- <https://hackerone.com/reports/397497> — $3000
- <https://hackerone.com/reports/3489490> — $2500
- <https://hackerone.com/reports/821896> — $1200
- <https://hackerone.com/reports/110293> — $0
- <https://hackerone.com/reports/861940> — $0
- <https://hackerone.com/reports/168116> — $0
- <https://hackerone.com/reports/168538> — $2100
- <https://hackerone.com/reports/3734676> — $2000
- <https://hackerone.com/reports/488269> — $0
- <https://hackerone.com/reports/3423013> — $1000
- <https://hackerone.com/reports/46485> — $1260

## 模式库

### `redirect_uri` 主机注入

- **何时怀疑：** OAuth 授权端点接受 `redirect_uri` 且对已注册 URI 的强制校验宽松。
- **测试：** 针对已注册 URI `https://app.target.com/cb` 迭代以下替代形式：
  - 子域：`https://attacker.app.target.com/cb`。
  - 后缀：`https://app.target.com.attacker.com/cb`。
  - Userinfo：`https://app.target.com@attacker.com/cb`。
  - 路径后缀：`https://app.target.com/cb/../@attacker.com/`。
  - 开放重定向链：`https://app.target.com/redirect?to=https://attacker.com/`。
  - 片段：`https://app.target.com/cb#@attacker.com/`。
- **验证：** 授权码或访问令牌被投递到攻击者控制的源。用该授权码在 `/oauth/token` 获取受害者的令牌。
- **赏金等级依据：** Critical。账户接管。

### 缺少 `state` 参数（OAuth CSRF）

- **何时怀疑：** 授权请求省略 `state`，或者 `state` 存在但未绑定到用户会话。
- **测试：** 在你的攻击者会话中发起 OAuth 流程。捕获授权码重定向 URL。将该 URL 发送给受害者（通过 XSS、钓鱼、图片嵌入）。受害者浏览器访问回调，_攻击者的_ OAuth 账户被关联到*受害者的*应用账户——或反之，取决于流程方向。
- **验证：** 跨账户绑定成功。PoC：登出，通过攻击者的 OAuth 账户登录，看到受害者的数据。
- **赏金等级依据：** 取决于账户关联方向为 High 到 Critical。当受害者账户关联到攻击者的 IdP 时为 Critical（攻击者获得对受害者应用账户的永久 SSO 访问）。

### `state` 参数未绑定到会话

- **何时怀疑：** `state` 存在但其值是常量、全局 nonce，或仅从 URL 派生。
- **测试：** 发起流程，捕获 `state`，在不同会话中重放回调。
- **验证：** 回调被接受；CSRF 成功。
- **赏金等级依据：** High。

### 通过 Referer 泄露隐式流令牌

- **何时怀疑：** 应用使用隐式流（`response_type=token`）。访问令牌在 URL 片段中返回。任何同页资源请求都会发送 Referer。
- **测试：** 在回调页面上放置第三方资源（图片、链接、iframe）。捕获发送到你源的 Referer 头。
- **验证：** Referer 包含访问令牌。
- **赏金等级依据：** Critical。令牌窃取 = ATO。

### PKCE 降级攻击

- **何时怀疑：** 公共客户端（移动端 / SPA）使用 PKCE。授权服务器仍接受没有严格 PKCE 强制的 `code_verifier=` 请求。
- **测试：** 使用 PKCE 发起流程（在 `/authorize` 中提供 `code_challenge`）。在令牌端点省略 `code_verifier`。如果被接受，则 PKCE 未被强制执行。或者，发送 `code_challenge_method=plain` 和一个容易猜到的 verifier。
- **验证：** 令牌端点在没有正确 PKCE 绑定的情况下兑换授权码。
- **赏金等级依据：** High。降低了授权码拦截攻击的门槛。

### 账户关联混淆代理

- **何时怀疑：** 应用有“添加另一个 SSO 提供方”功能，接受来自第二个 IdP 的授权码并将其关联到当前会话。
- **测试：** 以攻击者 A 身份发起关联流程。捕获关联发起 URL（其中包含攻击者的会话令牌）。将该 URL 发送给受害者。受害者在自己已登录应用账户的情况下完成关联——现在攻击者 A 的 IdP 账户被绑定到受害者的应用账户。攻击者通过该 IdP 登录并访问受害者账户。
- **验证：** 通过受害者浏览器执行账户绑定；随后攻击者的 SSO 登录可访问受害者数据。
- **赏金等级依据：** Critical。通过 SSO 关联实现 ATO。

### 作用域升级攻击

- **何时怀疑：** 令牌端点在刷新令牌流程中接受 `scope`，且新作用域可超过原始授权范围。
- **测试：** 获取一个 `scope=read` 的令牌。提交带有 `scope=read write admin` 的刷新请求。如果被接受，新令牌携带了提升后的作用域。
- **验证：** 新令牌可访问管理端点。
- **赏金等级依据：** High。

### 刷新令牌重放

- **何时怀疑：** 刷新令牌长期有效且使用后不轮换。
- **测试：** 使用一次刷新令牌获取新访问令牌。重放同一刷新令牌。如果第二次使用成功并产生额外访问令牌，则重放可行。被窃取的刷新令牌（例如通过 XSS）实际上变成永久访问。
- **验证：** 第二次使用成功；OAuth 2.1 / RFC 9700 要求刷新令牌轮换。
- **赏金等级依据：** Medium 到 High。与另一个暴露刷新令牌的原语串联时更高。

### 授权码复用

- **何时怀疑：** 令牌端点两次接受同一授权码。
- **测试：** 在 `/oauth/token` 兑换一次授权码；重放兑换。如果第二次兑换返回令牌，则授权码不是一次性的。
- **验证：** 第二次兑换成功。
- **赏金等级依据：** Medium 到 High。授权码拦截（通过 Referer 泄露、日志泄露、浏览器历史窃取）变成 ATO。

### Mix-up 攻击（多 IdP 应用）

- **何时怀疑：** 应用支持多个 IdP（Google、Facebook、Apple）。授权响应不包含 `iss` 参数或可靠的签发者标识符。
- **测试：** 诱使依赖方相信授权码来自 IdP A，而实际上来自 IdP B（攻击者通过恶意客户端注册控制 IdP B）。依赖方在 IdP A 的令牌端点兑换授权码，但该授权码在那里无效——或者，攻击者已设置了让依赖方信任错误 IdP 身份声明的场景。
- **验证：** 在错误签发者下账户绑定或登录成功。
- **赏金等级依据：** 取决于应用信任模型为 High 到 Critical。

### 允许主机上的开放重定向链

- **何时怀疑：** `redirect_uri` 被正确校验为应用自身的源，但应用在别处*确实*有一个开放重定向缺陷。
- **测试：** 设置 `redirect_uri=https://app.target.com/redirect?to=https://attacker.com/`。授权服务器批准（主机匹配已注册源）。浏览器跟随重定向，将授权码带到攻击者处。
- **验证：** 在 attacker.com 捕获授权码。
- **赏金等级依据：** Critical。通过该链实现 ATO。

### 通过 OAuth 注册实现预账户接管

- **何时怀疑：** 应用同时支持密码和 SSO。SSO 注册创建账户时不验证邮箱所有权。
- **测试：** 攻击者在合法受害者注册*之前*为 `victim@target.com` 注册一个 SSO 账户。当受害者稍后注册时，应用合并账户或授予攻击者访问受害者数据的权限。
- **验证：** 账户合并让攻击者获得对受害者数据的会话。
- **赏金等级依据：** 取决于合并语义为 High 到 Critical。

### OIDC ID 令牌中未校验 `iss` / `aud` 声明

- **何时怀疑：** 依赖方接受 OIDC ID 令牌但不检查 `iss` 是否匹配预期签发者，或 `aud` 是否匹配依赖方的 client_id。
- **测试：** 从另一个依赖方的流程伪造或重放 ID 令牌。如果被接受，应用存在缺陷。
- **验证：** 令牌跨签发者/受众边界被接受。
- **赏金等级依据：** Critical。

### OIDC ID 令牌上的 `alg=none`

- **何时怀疑：** OIDC ID 令牌是 JWT。服务器库存在 `alg=none` 漏洞（较旧版本的 `jsonwebtoken`、`pyjwt` 等）。
- **测试：** 构造一个携带受害者 `sub` 声明、使用 `alg=none` 的无签名 JWT。提交给任何消费 ID 令牌的端点。
- **验证：** 令牌被接受。
- **赏金等级依据：** Critical。

### 未设置 HttpOnly 的 cookie 绑定状态

- **何时怀疑：** OAuth state 存储在客户端非 HttpOnly cookie 或 localStorage 中；可被 XSS 读取。
- **测试：** 与任何同源 XSS 串联，读取 state 值并伪造匹配的回调。
- **验证：** 尽管存在 state，OAuth CSRF 仍成功。
- **赏金等级依据：** 自我放大；作为链的一部分获得赏金。

---

## 反模式（误报陷阱）

### `redirect_uri` 校验接受仅片段修改

- **看起来像：** 你发送 `redirect_uri=https://app.target.com/cb#@attacker.com/`，授权服务器返回了授权码。
- **实际是：** 浏览器导航时忽略 `#` 之后的一切，因此授权码落在 `https://app.target.com/cb`——合法源——而不是 `attacker.com`。片段对*合法应用的 JavaScript 可见*，但本身并不会外泄给 attacker.com。
- **如何证伪：** 沿实际浏览器导航走一遍。授权码最终到达 attacker.com 还是合法源？如果停留在合法源，就没有发生令牌窃取——解析器差异存在，但利用并未落地。只有能通过后续链（例如 app.target.com 上读取片段的 XSS）证明授权码外泄时才报告。

### State 参数“存在”但未针对会话校验

- **看起来像：** 授权请求有 `state=abc123`，回调包含相同的值。看起来没问题。
- **实际是：** 某些实现因为 IdP 要求而包含 `state`，但从不校验回调时的值。要证明缺陷，你必须证明*伪造的* state 值会被接受。
- **如何证伪：** 用*不同的* state 值或完全不带 state 重放回调。如果被接受，该参数只是装饰——未绑定会话。如果被拒绝，绑定是真实的。

### 实为 OIDC 的“OAuth”流程，缓解措施不同

- **看起来像：** 应用自称“OAuth 集成”。你套用 OAuth 攻击模式，但无法复现。
- **实际是：** OIDC 形态类似 OAuth，但携带额外声明（`iss`、`aud`、`nonce`、ID 令牌签名）。某些攻击（省略 `state`、redirect_uri 技巧）直接适用；其他（`alg=none`、声明操纵）仅适用于 ID 令牌分支。反之亦然——OIDC 专属攻击不适用于纯 OAuth 2.0。
- **如何证伪：** 检查授权请求。`scope=openid` ⇒ OIDC。`response_type=code id_token` 或 `response_type=id_token` ⇒ OIDC。仅为 `response_type=code` 且无 `openid` 作用域 ⇒ 纯 OAuth 2.0。据此调整攻击集。

### 剥离片段的 302 上的“开放重定向”

- **看起来像：** 应用有一个发出 `Location: <user-supplied>` 的端点。看起来像开放重定向，看起来可串联到 OAuth 授权码窃取。
- **实际是：** 浏览器在 302 重定向到新源时按规范剥离片段。如果 OAuth 回调在片段中投递授权码，串联的重定向会丢弃该授权码。攻击者什么也收不到。
- **如何证伪：** 用浏览器开发工具端到端追踪重定向链。如果 attacker.com 上的最终 URL 没有 `code=` 参数或片段，该链就无法到达令牌窃取。开放重定向本身仍是一项发现（严重性较低），但 OAuth 链不成立。
