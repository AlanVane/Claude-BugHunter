> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-aspnet.md](../../disclosed-reports/hunt-aspnet.md)

# hunt-aspnet：模式库

> `hunt-aspnet` 背后的引用公开示例。**以下引用的 5 篇**均为可点击、内容经核实的 HackerOne 披露报告；操作者执行的方法论位于 `skills/hunt-aspnet/SKILL.md`。本技能此前声称 `report_count: 1` 且本目录中没有支撑语料库；现按本目录 README 的约定，核对为实际引用的数量（5）。

## 引用公开示例

### ASP.NET 信息泄露（trace.axd 及相关）

- **来源：** 一个在线的 `trace.axd` 泄露请求详情、会话数据和应用内部信息，并有公开文章（<https://hackerone.com/reports/519418>）；一个在公开 URL 上启用了应用跟踪功能（<https://hackerone.com/reports/2928785>）。
- **模式形态：** ASP.NET 的诊断跟踪会完整记录最后 N 个请求（请求头、cookie、表单字段），并且常在生产环境中通过一个隐蔽但无需认证的路径保持启用。
- **关键技巧：** 在每个 ASP.NET 主机上请求 `/trace.axd`（寻找 `X-AspNet-Version`、`.aspx`、`__VIEWSTATE`）。他人的会话 cookie 就躺在跟踪日志中，因此这是 ATO 原语，而不只是信息泄露。

### ViewState 与框架层攻击

- **来源：** 预生成 `__VIEWSTATE` 绕过类 CAPTCHA 检查（<https://hackerone.com/reports/496219>），以及通过 ASP.NET 的 `ResolveUrl` 辅助方法形成的五份报告反射型 XSS 集群，此处引用其最清晰的两个实例（<https://hackerone.com/reports/3166585>、<https://hackerone.com/reports/3166579>）。
- **模式形态：** ViewState 的安全性完全依赖于 machineKey；在较旧的框架版本中，像 `ResolveUrl` 这样的辅助方法会将路径数据反射到页面中而不进行编码。
- **关键技巧：** 测试 ViewState 是否进行校验（翻转一个字节，观察是否出现 MAC 错误）、是否根本不加密，以及路径片段是否经由 `ResolveUrl`/`ResolveClientUrl` 回显到属性中。泄露或弱 machineKey 可通过 ViewState 反序列化直接转化为 RCE。
