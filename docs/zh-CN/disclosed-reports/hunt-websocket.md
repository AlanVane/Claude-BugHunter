> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-websocket.md](../../disclosed-reports/hunt-websocket.md)

# hunt-websocket — 模式库

> `hunt-websocket` 背后的已引用公开示例。下方**引用的 8 篇**是可点击、经内容核验的 HackerOne 披露；操作者运行的方法论位于 `skills/hunt-websocket/SKILL.md`。本技能此前断言 `report_count: 11`，但本目录并无支撑语料库；现已按本目录 README 的约定与实际引用的数量（8）核对一致。

## 引用的公开示例

### 跨站 WebSocket 劫持（缺少 Origin 校验）

- **来源：** 一个文档产品接受跨源 WebSocket 握手，让攻击者的页面借用受害者的会话（<https://hackerone.com/reports/535436>, $800）。同类问题还出现在某实时框架的默认部署（<https://hackerone.com/reports/931197>）、一个易受 CSRF 攻击并泄露 XSRF 令牌和敏感流数据的握手（<https://hackerone.com/reports/915541>），以及两份较早的经典报告（<https://hackerone.com/reports/211283>, <https://hackerone.com/reports/178990>）。
- **模式形态：** 浏览器不会对 WebSocket 握手强制执行同源策略。如果服务器通过 cookie 认证升级请求且从不检查 `Origin`，受害者访问的任何站点都能以受害者身份打开 socket 并读取回传的所有数据。
- **关键技巧：** 从你控制的页面利用受害者的 cookie 跨源重放握手；若 socket 打开，读取帧并截图数据。CSWSH 是最常获得赏金的 WebSocket 缺陷，因为默认几乎从不添加 Origin 校验。

### socket 内部的授权与数据暴露

- **来源：** 某网约车应用在 WebSocket 响应中向司机暴露行程标识符（<https://hackerone.com/reports/2209750>）。某电商平台的内部事件 socket 让无权限的员工账户订阅会话（<https://hackerone.com/reports/1023669>）。GraphQL 内省通过未经认证的 WebSocket 连接运行（<https://hackerone.com/reports/862835>）。
- **模式形态：** HTTP 路由会接受授权审查；socket 的订阅/发布通道往往不会。逐消息授权、租户隔离和内省门控都必须在 WS 路径上重新实现，而通常并没有。
- **关键技巧：** 从 JS 包中枚举通道和消息类型，然后以低权限或匿名用户订阅应用提供的所有内容。socket 上的 IDOR 与 REST 上的 IDOR 表现形式完全相同：递增订阅帧中的标识符。
