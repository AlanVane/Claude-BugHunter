> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-http-smuggling.md](../../disclosed-reports/hunt-http-smuggling.md)

# hunt-http-smuggling — 模式库

> `hunt-http-smuggling` 背后的模式与可验证的公开示例。面向操作者的参考，而非完整枚举。引用的示例是任何读者都可搜索并验证的知名公开案例；未引用的模式是来自公开赏金披露、CVE 和会议研究的通用操作者知识。

HTTP 请求走私赏金高，且在所有现代 Web 漏洞类别中重复率最低，因为发现它需要大多数扫描器不具备的协议层理解。该漏洞存在是因为两个系统（前端代理与后端服务器，或 HTTP/2 前端与 HTTP/1.1 后端）对一个请求在哪里结束、下一个请求在哪里开始存在分歧。下面的模式将攻击组织为四个经典原语（CL.TE、TE.CL、TE.TE、H2-downgrade），以及区分真实 desync 与无害延迟所需的操作确认技术。

## 引用的公开示例

### James Kettle — “HTTP Desync Attacks”（PortSwigger，2019 年）

- **来源：** James Kettle，“HTTP Desync Attacks: Request Smuggling Reborn”，Black Hat USA 2019 / DEF CON 27。发表于 portswigger.net/research，是有关该主题的经典现代论文。后续有“HTTP/2: The Sequel is Always Worse”（2021）、“Browser-Powered Desync Attacks”（2022）和“Smashing the State Machine”（2023）。所有论文均为公开；引用作者和主题，而非编造 URL。
- **模式形态：** 链中的两台 HTTP 服务器（前端负载均衡器 + 后端源站，或 CDN + 应用服务器）以不同方式解析同一请求。经典 CL.TE：前端遵循 `Content-Length`，后端遵循 `Transfer-Encoding: chunked`。在一个请求中同时发送两个头，会导致一台服务器看到一个请求，另一台看到两个请求。“第二个”请求就是被走私的请求，它被前置到 keep-alive 连接上的下一个合法请求。
- **关键技巧：** Kettle 的研究将走私框定为一种*desync*现象——两个解析器在连接边界上失去同步，该连接上的每个后续请求都会被污染，直到连接关闭。检测依赖时间延迟技术：走私请求请求耗时 30 秒的内容，keep-alive socket 上的*下一个*合法请求被延迟，因为后端仍在等待走私请求的请求体。
- **为什么重要：** 每个现代 HTTP 走私发现都可追溯到这项研究。Burp HTTP Request Smuggler 扩展直接实现了探测方法论。项目通常支付 $5K-$30K，因为利用链（缓存投毒、凭证捕获、认证绕过）将漏洞提升至严重。在报告中引用该研究可证明该类是已知且有赏金的。

### HAProxy CVE-2021-40346

- **来源：** HAProxy 安全公告，2021 年 9 月。CVE-2021-40346。影响 2.0.25、2.2.17、2.3.14、2.4.4 之前的 HAProxy 版本。
- **模式形态：** HTTP/1.1 头长度解析中的整数溢出。攻击者发送一个 `Content-Length` 头值经过精心构造大小的请求，使 HAProxy 的内部长度计算溢出。结果是 HAProxy 处理比后端预期更长的请求体，允许攻击者将第二个请求隐藏在第一个请求体内走私。
- **关键技巧：** 该 CVE 是解析器级整数溢出，而非 CL.TE 配置问题。对 HAProxy 版本进行指纹识别（响应 `Server:` 头、特定边缘情况下的行为）可映射到已知易受攻击的版本。
- **为什么重要：** 一层反向代理产品中的可验证 CVE。HAProxy 广泛部署在漏洞赏金项目前方。版本侦察成本低；映射到此 CVE 产出高。

### Apache mod_proxy_ajp CVE-2022-26377

- **来源：** Apache Software Foundation 安全公告，2022 年 6 月。CVE-2022-26377。影响 2.4.54 之前带 mod_proxy_ajp 的 Apache HTTP Server。
- **模式形态：** Apache mod_proxy_ajp 接受不一致的 `Transfer-Encoding` 头并将其转发到 AJP 后端（Tomcat）。前端 Apache 与后端 Tomcat 对遵循哪个 TE 头存在分歧，使请求走私从外部 HTTP 进入内部 AJP——绕过 Apache 层访问控制。
- **关键技巧：** 攻击跨越协议边界（HTTP → AJP），使走私请求对大多数 WAF 不透明。内部 AJP 端点（管理路径、状态页、配置接口）通常缺少外部 HTTP 层强制执行的认证控制。
- **为什么重要：** Apache + Tomcat 是最常见的 Java 企业部署之一。该 CVE 为任何发现 mod_proxy_ajp 行为异常的操作者提供可验证引用。通常串联到直接管理路径访问。

### James Kettle — “HTTP/2: The Sequel is Always Worse”（2021 年）

- **来源：** James Kettle，Black Hat USA 2021。公开研究位于 portswigger.net/research。引入了专门针对 HTTP/2 前端 / HTTP/1.1 后端部署的 H2.CL 和 H2.TE 走私向量——正是当今大多数 CDN 使用的拓扑。
- **模式形态：** CDN 终止来自客户端的 HTTP/2，并将请求重新编码为 HTTP/1.1 发往源站。HTTP/2 规范禁止在其传递的消息中使用 `Content-Length` 和 `Transfer-Encoding`，但未规定如何降级。CDN 实现各异：有些透传 HTTP/2 消息中的 CL/TE 头，允许攻击者注入 HTTP/2 前端信任但 HTTP/1.1 后端以不同方式解释的 `Content-Length` 或 `Transfer-Encoding`。结果是经典 CL.TE / TE.CL desync——但入口向量是 HTTP/2，大多数防御不会检查其中的走私原语。
- **关键技巧：** H2-downgrade 走私无法通过纯 HTTP/1.1 测试；操作者必须直接发送 HTTP/2 帧（Burp Repeater HTTP/2 标签页、`h2csmuggler` 或底层 `nghttp2` 客户端）。
- **为什么重要：** CDN + 源站拓扑（Cloudflare、Akamai、Fastly、AWS CloudFront 位于 nginx/Apache/Java 应用前方）是 2024-2026 年漏洞赏金项目的主导部署形态。H2-downgrade 走私是现代攻击面；纯 HTTP/1.1 上的 CL.TE 大多已修补。

---

### Desync → 缓存投毒 → 存储型 XSS（支付项目，$20,000）

- **来源：** 前端缓存层上的请求走私 desync 被用于将页面请求转化为携带登录页面存储型 XSS 的受污染缓存响应（<https://hackerone.com/reports/488147>，$18,900），以及后续绕过重新启用了同一存储型 XSS（<https://hackerone.com/reports/510152>，$20,000）。
- **模式形态：** 走私请求使前端缓存 desync，使攻击者控制的响应体被缓存到面向受害者的 URL（登录/登录页）。缓存体携带脚本 → 向缓存路径的每个访问者提供存储型 XSS，直到被驱逐。走私提供了普通缓存投毒（`hunt-cache-poison`）无法触及的投毒原语。
- **关键技巧：** 串联，不要停在 desync。一旦确认 CL.TE/TE.CL，将走私请求瞄准可缓存路径，并检查你的响应体是否被提供给*第二个*请求——那就是投毒落地。绕过报告表明修复往往不完整：修复后重新测试。
- **为什么重要：** 将协议层 desync 转化为高流量已认证页面上的持久客户端妥协——这就是走私通常支付 $15K–$30K 的原因。与 `hunt-cache-poison` 和 `hunt-xss` 配合。

### CL.TE 请求劫持 → 邻近用户令牌捕获 / 大规模 ATO

- **来源：** SaaS 项目上的 CL.TE desync 劫持了 keep-alive 连接上邻近客户的请求，促成大规模账户接管（<https://hackerone.com/reports/737140>）；通过 CDN 到达的 desync 在外卖配送项目上批量捕获了其他用户的 `X-Access-Token` 头（<https://hackerone.com/reports/771666>）。
- **模式形态：** 走私前缀导致后端将*下一个*合法请求的头/请求体归因于攻击者的响应——因此受害者的 `Cookie`/`Authorization`/`X-Access-Token` 被反射回攻击者。在繁忙 socket 上重复，即可从任意用户收获实时凭证 → 大规模 ATO。
- **关键技巧：** 使用“收集器”gadget——走私一个后端处理器回显完整请求的请求（反射头的搜索/重定向），然后从自己的响应中读取捕获的受害者令牌。即使通过 CDN（Akamai/Cloudflare）在 CDN↔源站跳 desync 时也有效。
- **为什么重要：** 影响最高的走私结果——无需逐用户交互，规模化收获凭证。串联到 `hunt-ato`。

### HTTP/2 降级与现代 desync 变体（H2.CL / TE.CL / 编码）

- **来源：** HTTP/2 请求走私（<https://hackerone.com/reports/1211724>，$7,500）；消息项目上的 TE.CL desync（<https://hackerone.com/reports/740037>）；边缘平台上 Transform-Rules 十六进制编码走私（<https://hackerone.com/reports/1478633>，$6,000）；以及 Apache HTTP Server desync 类别（CVE-2022-22720，<https://hackerone.com/reports/1667974>）。
- **模式形态：** 除了经典 CL.TE，现代 desync 源于 HTTP/2→HTTP/1.1 降级（H2 前端为源站重新序列化为 H1，重新引入 CL/TE 歧义）、边缘重写但源站重新解析的编码技巧（十六进制/大小写规范化），以及服务器漏洞（Apache CVE-2022-22720）。所有都会产生相同的连接边界分歧。
- **关键技巧：** 当前端使用 HTTP/2 时，始终测试降级路径——在 H2 请求中发送 `content-length`，观察源站是否遵循走私请求体。对边缘平台，探测重写函数（lower/concat/hex-decode）是否改变边缘与源站之间的头解析。
- **为什么重要：** 随着 CL.TE 被修补，H2-downgrade 和编码规范化是 2024–2026 年走私仍能落地之处。使该技能与现代表露保持同步，而非仅停留在 2019 年 CL.TE 时代。

### 更多已公开披露报告（本类）

更多体现上述模式的高信号公开披露；请阅读来源以了解完整技术。

- <https://hackerone.com/reports/2280391> — $4660
- <https://hackerone.com/reports/2327341> — $4660
- <https://hackerone.com/reports/867952> — $0
- <https://hackerone.com/reports/726773> — $750

## 模式库

### 经典 CL.TE 走私

- **何时怀疑：** 前端是较旧的 nginx / Apache / Squid；后端是 keep-alive 连接后的 Java/Node。使用 Burp HTTP Request Smuggler 的“CL.TE”探测进行探测。
- **测试：**
  ```http
  POST / HTTP/1.1
  Host: target.tld
  Content-Length: 13
  Transfer-Encoding: chunked

  0

  SMUGGLED
  ```
  前端遵循 CL=13，看到一个请求。后端遵循 TE，看到 `0\r\n\r\n` 块终止符，然后开始一个以 `SMUGGLED` 开头的新请求。`SMUGGLED` 字节被前置到 keep-alive socket 上的下一个合法请求。
- **验证：** 使用时间延迟确认——将走私请求设为后端较慢的 GET（例如会超时的路径）。发送走私探测，紧接着发送普通请求。如果普通请求耗时约 30 秒（后端正在等待前端已转发过的请求体），则确认 desync。
- **赏金级别理由：** $5K-$30K，取决于利用链（缓存投毒、凭证窃取、认证绕过）。

### TE.CL 走私（反向）

- **何时怀疑：** 前端遵循 TE，后端遵循 CL——较少见，但见于某些自定义反向代理和较旧的 WebSphere/IBM HTTP Server。
- **测试：**
  ```http
  POST / HTTP/1.1
  Host: target.tld
  Content-Length: 3
  Transfer-Encoding: chunked

  8
  SMUGGLED
  0

  ```
  前端看到 TE，处理块，在 `0` 后完成请求。后端看到 CL=3，只读取 `8\r\n`，并将剩余部分视为新请求。
- **验证：** 与 CL.TE 相同的时间延迟技术。
- **赏金级别理由：** 与 CL.TE 同一层级。

### TE.TE — 混淆 Transfer-Encoding 制造解析器分歧

- **何时怀疑：** 前端和后端都遵循 TE，但一方剥离或规范化另一方接受的混淆 TE 头。
- **测试：** 注入一个带有空白/分隔符混淆的 TE 头，只有一方解析器识别：
  ```
  Transfer-Encoding: chunked
  Transfer-Encoding : chunked       # space before colon
  Transfer-Encoding:  chunked       # extra space
  Transfer-Encoding:chunked         # no space
  Transfer-Encoding: xchunked       # custom encoding name
  Transfer-Encoding: chunked\r\nContent-Length: 6   # newline injection
  ```
- **验证：** 与之前相同的时间延迟确认。
- **赏金级别理由：** 同一层级。

### H2.CL — HTTP/2 前端透传 CL

- **何时怀疑：** 目标响应 HTTP/2（`curl --http2 -I https://target/`）。CDN 前端拓扑。
- **测试：** Burp Repeater 的“HTTP/2”标签页。添加一个 `Content-Length` 伪头或 CDN 转发的常规头。后端 HTTP/1.1 服务器解释 CL，而 CDN 以自己的帧格式将 HTTP/2 帧流重新编码为 HTTP/1.1。
  ```http2
  :method POST
  :path /
  :authority target.tld
  content-length 4

  XYZA
  SMUGGLED
  ```
  CDN 将其重新帧化为 HTTP/1.1，请求体长度由 HTTP/2 流结束决定；后端按自己的 CL 只读取 `XYZA`，然后将 `SMUGGLED` 视为新请求。
- **验证：** 时间延迟确认。使用 `h2csmuggler` 进行自动探测。
- **赏金级别理由：** 一层项目上 $10K+；H2-downgrade 是现代原语，支付最高，因为大多数团队尚未审计它。

### H2.TE — HTTP/2 携带走私的 Transfer-Encoding

- **何时怀疑：** 与 H2.CL 相同，但后端遵循 TE。
- **测试：** HTTP/2 请求带有 `transfer-encoding: chunked` 和块编码格式的请求体。CDN 可能按 HTTP/2 规范剥离 TE，但如果它透传，后端看到 TE 并重新帧化。
- **验证：** 时间延迟或 socket 重用确认。
- **赏金级别理由：** 与 H2.CL 相同。

### Connection 头混淆（逐跳走私）

- **何时怀疑：** 前端根据 `Connection: header-list` 剥离某些头。攻击者通过列出与安全相关的头（`Connection: X-API-Token`）滥用，使其在后端看到之前被剥离。
- **测试：** 以用户 A 身份认证发送请求，但带上 `Connection: Cookie`——前端可能在转发前剥离 Cookie。或使用 `Connection: X-Real-IP` 剥离 IP 匿名化头。与走私结合，这允许攻击者移除或注入安全上下文。
- **验证：** 后端行为变化与头缺失一致。
- **赏金级别理由：** 中到高，取决于被剥离头控制的内容。

### 携带攻击者控制 `Host` 的走私请求访问内部 vhost

- **何时怀疑：** CDN 根据 Host 头路由到多个源站 vhost。内部 vhost（`internal.target.tld`、`admin.target.tld`）未公开暴露，但存在于同一后端池上。
- **测试：** CL.TE 走私一个带有 `Host: admin.target.tld` 和管理端点路径的请求。走私请求继承 keep-alive socket 并在内部 vhost 上到达后端。
- **验证：** 响应体是通常无法从公开 DNS 名称到达的管理页面。
- **赏金级别理由：** 当管理端点暴露时为严重。

### 通过走私的 X-Forwarded-For 覆盖捕获凭证

- **何时怀疑：** 应用误将下一个用户的请求体记录日志。或应用将*下一个*请求的一部分回显给攻击者。
- **测试：** 走私一个后端将其视为下一个合法请求前半部分的请求——合法请求的其余部分（cookie、请求体、敏感数据）被附加到走私请求体并被存储/回显。
- **验证：** 攻击者可到达的端点收到走私请求体中的受害者 cookie 或凭证。
- **赏金级别理由：** 严重。

### 通过走私的 Web 缓存投毒

- **何时怀疑：** 缓存层位于走私边界之后。
- **测试：** 走私一个获取缓存将存储的关键 URL 的请求。通过走私头将响应设置为缓存的攻击者 payload。随后对关键 URL 的请求提供受污染的缓存。
- **验证：** 干净的第三方获取返回受污染内容。
- **赏金级别理由：** 严重。结合走私 + 缓存投毒。

### 时间延迟确认技术

- **何时怀疑：** 你怀疑走私，但无法在不污染真实流量的情况下证明。
- **测试：** 发送一个携带后端将挂起的走私请求体的 CL.TE 探测——例如后端将等待 30 秒以获取额外字节的走私请求。紧接着在同一连接上发送普通 HTTP 请求。
- **验证：** 后续请求耗时约 30 秒而非毫秒。后端正在等待走私请求的请求体，才处理下一个。
- **赏金级别理由：** 这是*确认*，而非影响——但该测试是在报告中安全演示走私而不影响真实用户的基础。

### Burp HTTP Request Smuggler 扩展工作流

- **何时怀疑：** 你有任何带 keep-alive 和代理链的 HTTP 目标。
- **测试：** 右键任何请求 → Extensions → HTTP Request Smuggler → “Smuggle probe”。扩展运行 CL.TE、TE.CL 和 TE.TE 探测，并使用基于超时的检测。
- **验证：** 扩展将端点标记为走私候选并附时间证据。随后通过 Repeater 手动确认。
- **赏金级别理由：** 标准操作者工作流；在报告中引用该扩展以获得可复现性。

### 用于 H2-downgrade 的 `nghttp2` 与 `h2csmuggler`

- **何时怀疑：** 目标接受来自客户端的 HTTP/2。可能有 CDN 拓扑。
- **测试：** 使用 `h2csmuggler.py` 或原始 `nghttp2` 客户端发送携带走私 CL/TE 头的 HTTP/2 帧。Burp Repeater HTTP/2 标签页也可用于手动探测。
- **验证：** 在 HTTP/1.1 源站上进行时间延迟或 socket 前置确认。
- **赏金级别理由：** 高，因为 H2-downgrade 在大多数项目中测试不足。

### 通过 ALB + nginx 或 CloudFront + nginx 走私

- **何时怀疑：** 侦察识别出拓扑——`Server: awselb` 或 `Via: cloudfront` 加上源站 nginx 指纹。
- **测试：** AWS ALB 和 CloudFront 历史上都有与走私相关的怪癖。专门针对已记录怪癖测试 CL.TE 和 H2-downgrade（例如 ALB 在不同版本中对混淆 TE 的处理方式不同）。
- **验证：** 标准确认技术。
- **赏金级别理由：** 高。AWS 前端的项目很多。

---

## 反模式（误报陷阱）

### 服务器对 CL+TE 返回 400——已加固，不可绕过

- **看起来像：** 你发送 CL.TE 探测，服务器返回 HTTP 400 Bad Request。操作者想寻找绕过。
- **实际上是：** 现代 Nginx 1.21+、Caddy 2.x、Envoy 1.20+ 以及近期 HAProxy 版本都拒绝同时包含 `Content-Length` 和 `Transfer-Encoding` 的请求。400 响应意味着解析器捕获了歧义并拒绝处理。不存在走私原语。
- **如何证伪：** 对前端和后端进行指纹识别。如果两个版本都处于加固后状态，转向 H2-downgrade 攻击（仅剩的走私向量）。不要浪费时间在已加固的 HTTP/1.1 栈上尝试混淆 TE 变体——它们自 2019 年以来已被广泛审计。

### 声称“走私请求被执行”但无 OOB 确认

- **看起来像：** 操作者发送一个携带走私 GET 到管理路径的 CL.TE 探测。响应显示管理页面正文。操作者声称走私成功。
- **实际上是：** 操作者收到的响应体可能只是前端回显走私字节（某些代理在错误响应中会这样做），或者操作者在同一会话中已认证为管理员，请求被正常处理——而非走私。
- **如何证伪：** 在声称利用前使用时间延迟技术*确认 desync*。另外：对应该接收前置字节的后续请求使用*不同*会话（或未认证）。证明必须显示单独请求受到走私字节影响，而非攻击者自己的请求产生管理响应。

### 仅将延迟增加视为证据

- **看起来像：** 操作者发送走私探测，后续请求耗时 4 秒（对比 50ms 基线）。声称走私。
- **实际上是：** 后端负载、网络抖动、垃圾回收暂停，或巧合的延迟增加。4 秒尖峰不是确凿证据。真实时间延迟确认应可靠地、重复地显示配置的 30 秒挂起，并与基线清晰区分。
- **如何证伪：** 运行探测 10 次。如果其中 8-9 次显示 30 秒挂起而基线从不如此，那是可靠证据。如果时序可变，延迟无关。另外：改变走私请求超时（10s、30s、60s），观察后续延迟是否线性跟随——该模式唯一地证明 desync。

### “CDN 剥离 TE，所以走私不可能”

- **看起来像：** 操作者注意到 CDN 剥离 Transfer-Encoding。假设走私不可能。
- **实际上是：** 现代走私由 HTTP/2 驱动。CDN 从 HTTP/1.1 请求中剥离 TE，但在 HTTP/2 到 HTTP/1.1 降级时可能透传它（或未能规范化）。停止测试 HTTP/1.1，转向 HTTP/2 探测。一些 2023-2024 CVE 正是针对主要 CDN 产品中的这种模式。
- **如何证伪：** 运行 `h2csmuggler` 或 Burp HTTP/2 探测。如果 H2-downgrade 走私也失败，目标可能确实已加固——进行指纹识别并对照范围内版本检查已知 CVE。

### 将单个 502 响应视为可通过走私利用的缓存 DoS

- **看起来像：** 走私探测导致响应中出现单个 502。操作者声称走私造成拒绝服务。
- **实际上是：** 任何 HTTP 解析器分歧都会导致 502。单个 502 不是影响。通过走私实现真实缓存 DoS 需要*缓存*存储该 502 并在缓存 TTL 期间向其他用户提供它。
- **如何证伪：** 验证响应被缓存（`Age:` 头、`X-Cache: HIT`），并且其他客户端获取相同 URL 并收到缓存的错误。如果只有你的会话看到 502，你遇到的是请求异常，而非可利用的缓存 DoS。
