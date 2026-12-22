> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-clickjacking.md](../../disclosed-reports/hunt-clickjacking.md)

# hunt-clickjacking：模式库

> `hunt-clickjacking` 背后的模式与可验证的公开示例。这是操作者级别的参考，并非完整枚举。引用的示例是广泛讨论的公开披露；目标已泛化（价值在于技术，而非具体受害者）。提炼自已披露的 HackerOne 报告；每个条目都链接其来源。

只有当被框定的操作具有真实后果（账户状态变更、资金转移、权限授予）且缺少防框定措施（`X-Frame-Options` / `frame-ancestors`）时，点击劫持才有意义。证明在于敏感操作在你的 iframe 内完成，而不是仅仅缺少该响应头。

## 引用公开示例

### 框定敏感操作 → 账户接管 / 状态变更

- **来源：** 多个项目中的公开披露（<https://hackerone.com/reports/2119892>、<https://hackerone.com/reports/643274>、<https://hackerone.com/reports/85624>）。
- **模式形态：** 有实际后果的操作（修改邮箱、OAuth 授权、连接账户、删除）可在没有 frame-ancestors 策略的情况下通过框架加载。UI 重绘覆盖层诱骗受害者完成操作。
- **关键技巧：** 将敏感端点嵌入框架，覆盖诱饵 UI，并确认受害者点击触发了状态变更。静态页面上缺少 `X-Frame-Options` 只是信息级；在会改变已认证状态的操作上才是漏洞。展示已完成的动作。
- **为何重要：** 将“缺少响应头”的信息级问题升级为真实的 ATO/状态变更。被框定操作的后果决定了严重性。

### 更多已公开披露报告（此类）

- <https://hackerone.com/reports/591432>
- <https://hackerone.com/reports/921709>
- <https://hackerone.com/reports/2964441>
