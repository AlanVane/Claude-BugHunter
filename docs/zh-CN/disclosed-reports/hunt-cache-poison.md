> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-cache-poison.md](../../disclosed-reports/hunt-cache-poison.md)

# hunt-cache-poison：模式库

> `hunt-cache-poison` 背后的模式与可验证公开示例。面向操作者的参考，并非完整枚举。引用的示例是广泛讨论的公开案例，任何读者都可以搜索核实；未引用的模式是来自公开赏金披露、CVE、OWASP 指南和会议研究的通用操作者知识。

缓存投毒是杠杆率最高的 HTTP 漏洞类别：一个被存入共享缓存的请求会到达之后每一位访问者，直到该条目过期。其经济形态很独特：几乎所有其他漏洞类别按受害者付费，而缓存投毒按 CDN 边缘付费。下方模式聚焦于 James Kettle 研究中反复出现的未键控头（unkeyed-header）原语、Omer Gil 命名的路径扩展缓存欺骗（Cache Deception）原语，以及确认真实跨用户投毒而非误读私有缓存所需的操作规范。

## 引用的公开示例

### James Kettle："Practical Web Cache Poisoning"（PortSwigger，2018-2024）

- **来源：** James Kettle，PortSwigger 研究总监。原始的 "Practical Web Cache Poisoning" 研究发表于 2018 年，并在 Black Hat USA 2018 / DEF CON 上演讲。后续的 "Web Cache Entanglement" 发表于 2020 年，"Smashing the State Machine" 将攻击路线扩展到考虑缓存键的利用，延续至 2023 年。所有论文均在 portswigger.net/research 公开，引用作者/主题即可。
- **模式形态：** 请求头（`X-Forwarded-Host`、`X-Original-URL`、`X-Forwarded-Scheme`、`X-Host` 或厂商特定等价物）被反射到响应体中（canonical link 标签、JS 源 URL、重定向 Location 头、CSP `report-uri` URI），却*不*是缓存键的一部分。缓存仅以 URL 为键存储被投毒的响应。下一个访问该 URL 的正常访问者收到的就是被反射为同源脚本来源的攻击者 payload。
- **关键技巧：** Kettle 的 Burp 扩展 Param Miner 系统性地对目标缓存的头名称做模糊测试，观察在改变未键控输入时响应体是否变化。“缓存破坏器”（cache buster）技术，即附加一个缓存视为键控但应用忽略的随机查询字符串，让操作者能够安全测试，而不会为真实用户投毒生产缓存。
- **为何重要：** 这项研究确立了整个未键控输入缓存投毒类别，并给了操作者系统性发现它的工具（Param Miner）。在 2024-2026 年，任何 CDN 前置的目标仍是候选，因为每次框架升级都会出现新的头反射。在报告中引用这项研究可缩短研判，因为这说明该漏洞类别是已知的，且主要项目（Mozilla、Red Hat、GitHub、US-CERT 跟踪的 CVE）为此付费。

### Omer Gil："Web Cache Deception"（2017）

- **来源：** Omer Gil，安全研究员。原始博客文章和 Black Hat USA 2017 演讲题为 "Web Cache Deception Attack"。该技术在 OWASP Web Security Testing Guide 中有记录，并有自己的 CWE 条目（邻近 CWE-444 家族）。
- **模式形态：** 对动态、已认证 URL（`/account/profile`、`/api/me`、`/dashboard`）的请求被附加伪造的静态扩展名（`.css`、`.jpg`、`.png`、`.js`）重写。Web 框架规范化路径并提供同样的已认证、用户特定 HTML。CDN 看到 `.css`（或其他静态扩展名）并应用激进缓存规则，包括无视 `Cache-Control: private` 头公开缓存响应。随后攻击者未认证地获取同一路径，就收到受害者的账户数据。
- **关键技巧：** 该欺骗之所以有效，是因为两个系统对请求的理解不一致：源站把 `/account/profile/x.css` 当作 `/account/profile`（路径规范化），而 CDN 把它当作静态资产。操作者通过从攻击者会话和受害者会话获取欺骗 URL，再从干净的第三客户端重新获取来确认：如果第三客户端看到受害者的数据，缓存欺骗即被证实。
- **为何重要：** Gil 的研究命名了这一原语，并使其可提交给项目。2024-2026 年，在采用 CDN 缓存却未审计源站路径规范化行为的平台上仍能发现它。许多项目将缓存欺骗评为 Critical，因为其影响是直接向任何知道该 URL 的人泄露 PII/令牌。

### Varnish HTTP/2 缓存投毒（VSV00013，2022）

- **来源：** Varnish Software 安全公告 VSV00013，2022 年 10 月。影响处理 HTTP/2 请求时的 Varnish Cache 和 Varnish Enterprise。公开公告位于 varnish-cache.org。
- **模式形态：** Varnish 前置的 HTTP/2 端点错误处理了某些伪头组合，允许请求走私者注入第二个请求，Varnish 会将其视为属于另一个客户端。下游效果是缓存键混淆：对一个用户请求的响应可能被存储到另一个用户的缓存键下。
- **关键技巧：** 漏洞位于协议边界（HTTP/2 前端 → HTTP/1.1 后端），Varnish 解析伪头的方式与上游 Apache/Nginx 不一致。通过 `Via:` 和 `X-Varnish` 头对 Varnish 版本做指纹识别的操作者可以将已知易受影响的版本对应到公告。
- **为何重要：** 这是可核实的 CDN 层 CVE，而不仅仅是框架配置错误。它说明缓存投毒可以来自*缓存软件本身*，而不仅是源站配置错误。在 CDN 前置项目上工作的操作者应先对缓存层版本做指纹识别并检查已知 CVE，再假设缺陷一定在应用层。

### Apache Traffic Server CVE-2021-37150（头走私 → 缓存投毒）

- **来源：** Apache Software Foundation 安全公告，2021 年 10 月。CVE-2021-37150。影响 8.1.2 和 9.0.2 之前的 Apache Traffic Server (ATS) 版本。
- **模式形态：** ATS 处理某些畸形请求头的方式允许攻击者向上游请求注入额外的头。与会把那些头反射进响应的上游结合时，攻击者可以用自选内容投毒缓存。
- **关键技巧：** 该原语是“缓存层接受了源站视为权威的头模式”。操作者通过 `Server: ATS/x.y.z` 或 `Via: ats/x.y.z` 识别 ATS 并检查版本。
- **为何重要：** 这种形态的缓存层 CVE 在技术栈包含受影响版本的漏洞赏金项目中会有赏金。对缓存层版本做侦察成本低且收益高。

---

### 未键控输入投毒缓存 → 持续 DoS

- **来源：** 用无效的 `Transfer-Encoding` 头替换缓存内容并影响核心功能（<https://hackerone.com/reports/622122>，$9,700）；通过缓存投毒持续阻止所有重定向（<https://hackerone.com/reports/409370>，$2,500）；一个 WP-JSON 端点因缓存投毒而不可用（<https://hackerone.com/reports/591302>）。
- **模式形态：** **不属于缓存键**（未键控）的请求头或输入影响响应，因此攻击者发送一个投毒请求，损坏/恶意响应就会从缓存提供给该 URL 之后的所有访问者，造成拒绝服务或内容替换。
- **关键技巧：** 使用 Param Miner 查找未键控输入（头、查询参数）。用独特标记投毒一个无害路径，然后确认*第二次*干净请求从缓存中收到该标记。对于 DoS，原语是源站会报错但缓存会存储的超大/无效头。
- **为何重要：** 一个请求影响某个被缓存路径的所有用户；通过缓存实现的 DoS 是反复出现的高投票类别。

### 缓存/源站规范化不一致（主机/反斜杠/路径）

- **来源：** 缓存服务器对反斜杠的处理与源站不同，可在 CDN 域上实现 Web 缓存投毒（<https://hackerone.com/reports/1695604>，$3,800）；Host 头 Web 缓存投毒（<https://hackerone.com/reports/1096609>，$2,900）。
- **模式形态：** 缓存与源站对请求的规范化方式不同：反斜杠 vs 斜杠、大小写、尾随字符，或它们作为键的 Host/X-Forwarded-*，因此构造的请求被缓存在正常用户会命中的键下，向他们提供攻击者的响应。
- **关键技巧：** 探测分隔符/规范化差异（`\`、`;`、`%2f`、重复 Host）并检查缓存键是否与请求的键不同。与 `hunt-host-header` 配合。
- **为何重要：** 将解析器差异转化为 CDN 前置资产上的大规模响应控制。

### 更多已公开披露报告（本类别）

体现上述模式的其他高价值公开披露；完整技术请阅读原文。

- <https://hackerone.com/reports/1181946>：$0
- <https://hackerone.com/reports/84601>：$0
- <https://hackerone.com/reports/977851>：$1000

## 模式库

### 未键控的 `X-Forwarded-Host` 反射

- **何时怀疑：** 响应带有 `Cache-Control: public` 或 `Age:` 头。响应体或响应头包含请求的 `Host` 值（canonical link、JS src、CSP report-uri）。
- **测试：** 发送一个缓存破坏请求：`curl -H 'X-Forwarded-Host: evil.attacker.tld' 'https://target/page?cb=$(uuidgen)'`。检查响应：`evil.attacker.tld` 是否出现在响应体中？现在去掉该头但保留同样的 `cb=` 值：被投毒的响应体是否持续存在？
- **验证：** 来自*不同* IP 的*干净* curl（无头，相同 `cb=` 值）在缓存 TTL 窗口内返回被投毒的响应。攻击者 payload 出现在 script 标签、link 标签或重定向中。
- **赏金等级依据：** High 到 Critical。持久的 JS 源投毒可直接串联到大规模 XSS。

### 未键控的 `X-Original-URL` / `X-Rewrite-URL`

- **何时怀疑：** 应用是 .NET 或 Java，位于 IIS / nginx / Apache 重写层之后。服务器遵从这些头在内部覆盖请求路径，但不将它们纳入缓存键。
- **测试：** `curl -H 'X-Original-URL: /admin' 'https://target/public-page?cb=...'`。观察响应体是否包含管理员页面内容。然后干净地获取 `/public-page?cb=...`。
- **验证：** 干净请求从缓存中返回管理员页面内容。
- **赏金等级依据：** 当管理员内容暴露给未认证访问者时为 Critical。

### `X-Forwarded-Scheme` / `X-Forwarded-Proto` 重定向循环 / SSL 剥离

- **何时怀疑：** 应用基于 `X-Forwarded-Scheme` 生成绝对 URL。在 HTTPS 请求上设置 `X-Forwarded-Scheme: http` 会产生到 `http://target/...` 的内部重定向。
- **测试：** `curl -H 'X-Forwarded-Scheme: http' 'https://target/login?cb=...'`。检查缓存响应中的 Location 头。
- **验证：** 干净请求返回指向 `http://target/login` 的 301/302，将任何受害者的连接降级到 HTTP，并在不安全传输上促成 MITM 或 cookie 暴露。
- **赏金等级依据：** Medium 到 High：DoS 加凭据暴露链。

### 通过附加静态扩展实现 Web 缓存欺骗

- **何时怀疑：** 已认证、用户特定的端点（`/account`、`/api/me`、`/dashboard`）。源站使用宽松的路径路由（Rails、Express、FastAPI）。CDN 将静态扩展视为可缓存。
- **测试：** 以受害者身份认证。`curl -b "session=VICTIM" 'https://target/account/x.css'`。检查响应：它是否是带有 `Content-Type: text/html` 的受害者账户 HTML？现在从干净会话未认证地获取 `https://target/account/x.css`。
- **验证：** 干净获取返回受害者的账户 HTML：PII、令牌、会话指示符均可见。
- **赏金等级依据：** Critical。直接向任何猜到或被给予该 URL 的人泄露 PII/会话令牌。

### 通过扩展名中的路径遍历实现缓存欺骗

- **何时怀疑：** 源站在 URL 解码后将 `/account/profile/..%2F..%2Fadmin` 视为 `/admin`。CDN 按字面处理路径并按字面键缓存。
- **测试：** `curl -b "session=ADMIN" 'https://target/public-asset.css/..%2F..%2Fadmin'`。检查内容。然后干净地获取同一 URL。
- **验证：** 干净获取返回缓存在看似公开资产的 URL 下的管理员内容。
- **赏金等级依据：** Critical。

### HTTP 参数污染 → 缓存键绕过

- **何时怀疑：** 应用使用多个 `?param=` 实例之一；缓存使用完整查询字符串作为键。
- **测试：** `?param=safe&param=<payload>`：后端读取最后一个值，缓存以完整字符串为键。或者 `?param=<payload>&utm_source=x`：缓存将 UTM 参数规范化掉，键丢弃了 payload，但后端仍然能看到它。
- **验证：** 对 `?param=safe` 的干净请求返回缓存的受 payload 污染的响应。
- **赏金等级依据：** High。

### 缓存键规范化不匹配（尾随斜杠、大小写）

- **何时怀疑：** 缓存将 `/Account` 和 `/account` 视为不同键；源站规范化大小写。尾随斜杠、编码斜杠（`%2F`）和 Unicode 等价物同样如此。
- **测试：** 用头攻击投毒 `/Account?cb=x`。受害者导航到 `/account?cb=x`，要么收到投毒（源站返回该用户的账户页；缓存可能提供缓存的响应），要么收不到。该不匹配也可以反向利用：通过诱使缓存将大小写变体视为同一键，投毒受害者可能命中的路径。
- **验证：** 确认在规范化变体上出现缓存 HIT 并返回被投毒的响应体。
- **赏金等级依据：** Medium 到 High，取决于被投毒的内容。

### 通过未清理头反射中的换行注入实现缓存投毒

- **何时怀疑：** 头值被反射进响应头（Location、Link）而未经 CRLF 过滤。较旧的代理和某些自定义服务器未能过滤头值中的 `\r\n`。
- **测试：** `curl -H $'X-Forwarded-Host: evil.tld\r\nSet-Cookie: attacker=1; Path=/' 'https://target/page'`。如果代理将头反射进 Set-Cookie 或其他头，缓存会存储被注入的头。
- **验证：** 干净获取返回附着在缓存响应上的被注入 Set-Cookie 或其他头。
- **赏金等级依据：** High。缓存中的 CRLF 注入是会话固定的力量倍增器。

### 内容类型混淆（缓存的 JSON 被当作 HTML 提供）

- **何时怀疑：** 端点对一种请求类型返回 JSON，对另一种返回 HTML。缓存仅以 URL 为键存储响应；下一次请求得到错误的 content-type。
- **测试：** 发送触发 HTML 的请求（例如 `Accept: text/html` 加一个会报错的路径）；缓存存储它。发送应得到 JSON 的请求（Accept: application/json）：缓存可能提供 HTML，其中可能包含 polyglot XSS payload。
- **验证：** 期待 JSON 的客户端干净获取返回带内嵌脚本的 HTML。
- **赏金等级依据：** 如果错误 content-type 导致脚本执行，则为 Medium 到 High。

### 通过缓存错误响应实现缓存 DoS

- **何时怀疑：** 源站对某些畸形输入（坏头、超大头部、无法解析的 cookie）返回 4xx 或 5xx。CDN 没有“不要缓存错误”的规则。
- **测试：** `curl -H 'X-Forwarded-Host: $(python -c "print(\"A\"*8192)")' 'https://target/critical-asset.js?cb=...'`。后端返回 502；CDN 缓存它。现在干净地获取 `https://target/critical-asset.js?cb=...`。
- **验证：** 干净获取从缓存返回 502，对所有经由该边缘路由的用户破坏该资产。
- **赏金等级依据：** Medium 到 High。服务拒止范围限定在 CDN 边缘。

### Vary 头遗漏导致跨租户泄漏

- **何时怀疑：** 多租户应用根据 `Host`、自定义租户头或 cookie 提供租户特定内容。缓存在 `Vary` 中不包含租户键。
- **测试：** 从缓存获取租户 A 的页面。用租户 B 的主机/头获取同一 URL。如果缓存向租户 B 返回租户 A 的响应体，则缓存跨租户泄漏。
- **验证：** 租户 B 的用户收到租户 A 的账户数据。
- **赏金等级依据：** Critical。

### 通过反射的 Set-Cookie 实现 Cookie 投毒

- **何时怀疑：** 应用将来自 cookie 的值反射进响应，且该值也出现在缓存响应的 `Set-Cookie` 中。
- **测试：** 用恶意 cookie 值访问 `/page`。响应的 Set-Cookie 或响应体反射该 cookie。如果被缓存，后续访问者会收到被缓存的 Set-Cookie 或反射内容。
- **验证：** 第二个客户端干净获取得到被投毒的 Set-Cookie 或反射的 payload。
- **赏金等级依据：** High。

### 持久缓存与会话缓存的区分

- **何时怀疑：** 部分 CDN 按边缘存储响应（Cloudflare PoPs、Akamai 边缘）。投毒可能只影响一个边缘。
- **测试：** 使用路由技术将投毒请求发送通过某个目标 PoP（`curl --resolve target.tld:443:<edge-ip>`）。通过从经由同一 PoP 路由的第二个客户端获取来确认。
- **验证：** 同一 PoP 的受害者收到投毒；不同 PoP 的受害者收不到。准确记录影响范围。
- **赏金等级依据：** 随影响范围缩放：单一边缘为 Medium，全局为 Critical。

### 通过静态资产规则绕过 `pragma: no-cache` / `Cache-Control: private`

- **何时怀疑：** 应用在用户页面设置 `Cache-Control: private`，但 CDN 有一条全局规则：“无论 Cache-Control 如何，缓存 `.css` 1 小时。”
- **测试：** 将 Web 缓存欺骗路径技术与静态资产规则结合。
- **验证：** 已认证内容无视 `private` 头被缓存。
- **赏金等级依据：** Critical。

---

## 反模式（误报陷阱）

### 将下一次请求的 Cache HIT 误认为投毒成功

- **看起来像：** 第一个请求包含投毒头，返回 200。不带该头的第二个请求返回 `X-Cache: HIT`。操作者声称投毒有效。
- **实际是：** 缓存可能提供的正是操作者投毒尝试之前存储的*干净*响应，而不是被投毒的响应。HIT 只证明发生了缓存，不证明投毒。
- **如何证伪：** 检查缓存的响应体。它是否包含攻击者 payload（唯一标记字符串）？如果响应体是原始的干净响应，则没有投毒。使用缓存破坏器（`?cb=$(uuidgen)`）强制生成新的缓存条目，发送投毒请求，然后验证对同一 `cb=` 值的下一次请求返回该 payload。

### Param Miner 发现未键控头但没有跨用户影响

- **看起来像：** Param Miner 高亮显示 `X-Forwarded-Host` 对响应体有影响。操作者想将其作为缓存投毒上报。
- **实际是：** 许多端点会在响应体中反射头，但完全未被缓存，或仅被私有（按用户）缓存。如果没有存储被投毒响应的公共缓存，就没有跨用户影响。
- **如何证伪：** 确认 `Cache-Control: public` 且 `Age:` 在后续请求中递增。确认一个*独立*客户端（不同 IP、不同 cookie）收到被投毒的响应。如果只有你的会话能看到它，你拥有的是一个头反射发现项（仍可能是 XSS），而不是缓存投毒。

### 缓存欺骗“成功”但文件以 `attachment` 提供

- **看起来像：** `curl -b "session=VICTIM" 'https://target/account/x.css'` 返回受害者的 HTML，攻击者获取也得到 HTML。
- **实际是：** 验证响应以攻击者可读取和利用的 content-type 提供。如果响应带有 `Content-Disposition: attachment` 和 `Content-Type: application/octet-stream`，浏览器会下载而不是渲染。仍然是 PII 泄露，但没有 XSS 链。
- **如何证伪：** 检查头。如果以 `text/html` 提供且可渲染，则是完整的缓存欺骗。如果强制下载，降级为“通过缓存的已认证内容泄露”：仍有赏金，但影响的措辞不同。

### 将单边缘投毒声称为全局投毒

- **看起来像：** 操作者投毒法兰克福的一个 Cloudflare PoP，测试客户端（也在法兰克福）看到投毒。报告为“全局缓存投毒”。
- **实际是：** Cloudflare 及类似 CDN 维护按 PoP 的缓存。投毒可能只影响那一个 PoP。真实影响范围限定在经由该边缘路由的人。
- **如何证伪：** 使用 `--resolve` 将验证请求路由到不同的 PoP（例如东京的 Cloudflare DNS）。如果替代 PoP 返回干净响应，则投毒是单边缘的。准确报告：单边缘仍是影响，但属 Medium 级别，不是 Critical。
