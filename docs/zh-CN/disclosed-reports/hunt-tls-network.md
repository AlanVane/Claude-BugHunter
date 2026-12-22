> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-tls-network.md](../../disclosed-reports/hunt-tls-network.md)

# hunt-tls-network：模式库

> `hunt-tls-network` 背后的模式与可验证公开示例。面向操作者的参考，并非完整枚举。引用的示例是广泛讨论的公开披露；目标已泛化（价值在于技术，而不在于具体受害者）。提炼自已公开披露的 HackerOne 报告；每条记录都链接其来源。

邮箱认证与传输加固缺口：缺失/`+all` SPF、`p=none` DMARC、缺失或可绕过的 HSTS。单独来看通常是 Low，但邮箱伪造（无 SPF/DMARC 强制）会促成钓鱼和重置投毒链，HSTS 缺口会促成降级。

## 引用的公开示例

### 缺失/宽松的 SPF + DMARC → 邮箱伪造

- **来源：** 在多个项目中都有披露（<https://hackerone.com/reports/1030042>，<https://hackerone.com/reports/629087>，<https://hackerone.com/reports/120>）。
- **模式形态：** 该域未发布 SPF、发布 `+all` SPF，或发布 `p=none` DMARC，因此来自该域的邮件无法被认证：攻击者可以以该组织的名义发送伪造邮件（钓鱼、重置链接注入、发票欺诈）。
- **关键技巧：** `dig TXT domain`、`dig TXT _dmarc.domain`。`+all` 或缺失 SPF，以及 `p=none`/缺失 DMARC = 可伪造。向受控收件箱发送一封看似已认证的伪造邮件来证明。串联到 `hunt-forgot-password` 的重置投毒。
- **为何重要：** 是商业邮件欺诈和钓鱼的促成因素；当它串联到账户找回或内部信任时影响更高。

### HSTS 缺失/可绕过 → 降级

- **来源：** 在多个项目中都有披露（<https://hackerone.com/reports/221955>，<https://hackerone.com/reports/2279759>）。
- **模式形态：** 没有 `Strict-Transport-Security`、重复/冲突的 HSTS 头（部分浏览器会忽略），或长文件名边界情况会清除该策略，留下 TLS 降级/SSL-strip 窗口。
- **关键技巧：** 检查根域和子域上的 HSTS 以及重复的头。确认浏览器实际遵循它。上报时附带具体的降级场景，而不仅仅是缺少头。
- **为何重要：** 可在首次/再次访问时启用主动 MITM 降级；在认证和支付源上影响最大。

### 更多已公开披露报告（本类别）

- <https://hackerone.com/reports/461780>
