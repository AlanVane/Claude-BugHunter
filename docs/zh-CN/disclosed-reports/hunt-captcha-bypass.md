> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-captcha-bypass.md](../../disclosed-reports/hunt-captcha-bypass.md)

# hunt-captcha-bypass：模式库

> `hunt-captcha-bypass` 背后的模式与可验证公开示例。面向操作者的参考，并非完整枚举。引用的示例是广泛讨论的公开披露；目标已泛化（价值在于技术，而不在于具体受害者）。提炼自已公开披露的 HackerOne 报告；每条记录都链接其来源。

CAPTCHA/反自动化绕过只有在解锁*有后果的*滥用时才算发现项：OTP/凭据爆破、批量账户创建，或挑战令牌泄露。漏洞在于该控制可被跳过（令牌重用、响应遗漏、竞态），并通过受保护操作在未有效完成验证的情况下成功来证明。

## 引用的公开示例

### 挑战令牌重用/遗漏 → 保护被跳过

- **来源：** 在多个项目中都有披露（<https://hackerone.com/reports/206653>，<https://hackerone.com/reports/210417>，<https://hackerone.com/reports/246801>）。
- **模式形态：** 验证码/挑战响应令牌可重复使用、验证一次后可再次使用，或者移除/置空令牌参数后请求仍然成功，导致受保护操作（登录、注册、OTP）不受限地继续执行。
- **关键技巧：** 验证一次后重放令牌 N 次；也尝试删除令牌参数并发送空值。如果操作仍然完成，则该控制已被绕过。串接到 `hunt-brute-force`。
- **为何重要：** 重新开启了验证码本应阻止的爆破/批量滥用；严重性等于被解锁操作的严重性。

### 更多已公开披露报告（本类别）

- <https://hackerone.com/reports/739737>
- <https://hackerone.com/reports/1655629>
- <https://hackerone.com/reports/236398>
