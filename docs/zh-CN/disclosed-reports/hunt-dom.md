> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-dom.md](../../disclosed-reports/hunt-dom.md)

# hunt-dom：模式库

> `hunt-dom` 背后的模式与可验证公开示例。面向操作者的参考，并非完整枚举。目标已泛化；报告 URL 已引用。提炼自已公开披露的 HackerOne 报告。重点：客户端 DOM 汇点，即相对于服务端反射型 XSS（`hunt-xss`）的差异部分。

客户端 DOM 漏洞之所以有回报，是因为它们完全绕过服务端 XSS 过滤器：汇点在浏览器中执行服务端从未看到的数据（URL 片段、`postMessage`、`window.name`）。下方披露集中在两个主要来源：缺少来源校验的跨窗口消息传递，以及源自 URL 的数据流入 DOM 汇点。

## 引用的公开示例

### postMessage 处理器缺少/不完整来源校验 → DOM XSS

- **来源：** 登录页面上的 `message` 处理器来源校验不完整，导致基于 DOM 的 XSS（<https://hackerone.com/reports/603764>）；来自任意远程源的 `window.postMessage` 在某个 SaaS 平台的所有店铺中触发 XSS（<https://hackerone.com/reports/231053>，$3,000）；一个营销表单页面（<https://hackerone.com/reports/398054>）和一个支付子域（<https://hackerone.com/reports/900619>）都错误地处理了 `postMessage`。
- **模式形态：** 页面注册 `window.addEventListener('message', ...)` 并使用 `event.data`（写入 `innerHTML`、传给 `eval` 或构造脚本/URL），却**未针对允许列表校验 `event.origin`**。任何能够打开该目标或将其嵌入 iframe 的页面都可以发送构造好的消息，从而在目标的源中注入脚本。
- **关键技巧：** 在 JS 打包文件中搜索 `addEventListener("message"` / `onmessage`，并追踪 `event.data` 到汇点。确认处理程序要么省去了 `event.origin` 校验，要么使用了可绕过的校验（`indexOf`、`endsWith`、无锚点的正则）。托管一个 PoC 页面，用 iframe 嵌入目标并发送 payload。
- **为何重要：** 尽管存在服务端 XSS 防御仍可执行；可跨源触达。现代 DOM-XSS 的典型类别。

### URL 派生数据流入 DOM 汇点（片段/查询 → innerHTML/eval）

- **来源：** 一个广告端点上的设置参数导致反射型 DOM XSS（<https://hackerone.com/reports/1549451>）；一个搜索参数流入 DOM 汇点（<https://hackerone.com/reports/868934>）。
- **模式形态：** 客户端 JS 读取 `location.hash`/`location.search`/查询参数并将其写入 DOM 汇点（`innerHTML`、`document.write`、`$(...).html()`、`eval`、动态 `<script src>`）而不做编码。payload 从不到达服务端，因此 WAF/服务端过滤器不生效。
- **关键技巧：** 首先在 URL _片段_（`#` 之后）中测试 payload：片段从不发送给服务端，可证明汇点纯属客户端。使用浏览器调试器在汇点（`innerHTML` setter）处下断点，确认污点路径。
- **为何重要：** 这是服务端测试完全漏掉的那一半 XSS；与 `hunt-xss` 配合可覆盖完整攻击面。

### 更多已公开披露报告（本类别）

体现上述模式的其他高价值公开披露；完整技术请阅读原文。

- <https://hackerone.com/reports/481472>：$250
- <https://hackerone.com/reports/474656>：$500
- <https://hackerone.com/reports/1439552>：$1680
- <https://hackerone.com/reports/2007093>：$1000
- <https://hackerone.com/reports/1081167>：$1600
- <https://hackerone.com/reports/826394>：$1000
- <https://hackerone.com/reports/381356>：$0
- <https://hackerone.com/reports/207042>：$0
