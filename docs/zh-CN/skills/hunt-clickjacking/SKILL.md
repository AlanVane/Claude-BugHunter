---
name: hunt-clickjacking
description: "Hunt Clickjacking — missing X-Frame-Options / CSP frame-ancestors lets an attacker embed the target page in an invisible iframe and trick victims into clicking buttons they cannot see (UI redressing). Targets: login flows, money transfers, account settings, OAuth confirmation pages. Confirm by fetching the page, then PROVE it frames in a real browser and a sensitive state-changing action survives the cross-site context (SameSite cookies / framebusting JS can defeat it) — header-absence alone is not a finding."
sources: hackerone_public, public_research
report_count: 6
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-clickjacking/SKILL.md](../../../../skills/hunt-clickjacking/SKILL.md)

## 什么是点击劫持

点击劫持（UI Redressing，界面伪装）允许攻击者将目标页面加载到恶意网站上的透明 iframe 中。受害者看到的是攻击者的诱饵 UI，但点击的却是其下方隐藏的目标 UI。目标站点不需要任何 JavaScript。

**价值最高的目标：**

- 登录 / 身份认证页面：强制使用攻击者的凭据登录
- 资金转账 / 结账 / “确认支付”按钮
- 账户设置（更改邮箱、更改密码、禁用 2FA）
- OAuth / 社交登录的“授权应用”确认对话框
- 管理操作（删除、提升用户权限、更改角色）

## 防护响应头

有两种机制可防止页面被嵌入框架：

```
X-Frame-Options: DENY              # strongest — blocks all framing
X-Frame-Options: SAMEORIGIN        # allows same-origin frames only
Content-Security-Policy: frame-ancestors 'none'     # CSP equivalent of DENY
Content-Security-Policy: frame-ancestors 'self'     # CSP equivalent of SAMEORIGIN
```

如果两者都不存在，则该页面可以从任意源被嵌入框架。

## 如何测试

响应头缺失是**调查的触发条件，而不是发现项本身**。分两步：

**第 1 步 — 响应头检查（筛选）。** 获取目标页面并检查响应头：

```
curl -sI https://target.example/account/transfer | grep -iE 'x-frame-options|content-security-policy'
```

如果 `X-Frame-Options` 和 CSP `frame-ancestors` 都不存在，该页面就是一个*候选目标*。如果其中任一存在且具有限制性（`DENY`/`SAMEORIGIN`/`frame-ancestors 'none'|'self'`），停止，它已受保护。

**第 2 步 — 证明页面确实能被嵌入并能触发点击（真实发现项的必要条件）。** 构建一个最小 PoC 并在真实浏览器中加载：

```html
<!doctype html>
<h1>Win a prize — click below</h1>
<iframe src="https://target.example/account/transfer"
        style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
```

确认以下全部条件，否则不可利用：

- 页面**确实在 iframe 内渲染**（没有会将其清空/重定向的防嵌入（framebusting）JS，例如 `if(top!==self)` 跳出，或 `Sec-Fetch-Dest`/JS 框架检查）。
- **敏感操作在被嵌入框架时仍然可用**，关键在于，该操作必须在*跨站*情况下成功。如果它依赖设置为 `SameSite=Lax` 或 `SameSite=Strict`（现代默认值）的会话 cookie，那么在跨站框架请求中该 cookie **不会**被发送，点击劫持就会失败。验证受害者的已认证状态能够带入框架中。
- 目标是**改变状态的操作**（转账、更改设置/邮箱/密码、禁用 2FA、OAuth 授权、管理操作），而不是只读页面。

**策略：** 优先选择最敏感的操作页面，严重性直接随受害者被诱导执行的操作而变化。

## 误报

- 缺少框架保护的公开只读页面（首页/营销页）属于低危/信息级，没有可供界面伪装的敏感操作。
- API 和非 HTML 端点（JSON、图片）不是点击劫持目标。
- **仅响应头缺失并不构成发现项。** SameSite cookie、防嵌入 JS，或缺少任何可在框架中利用的敏感操作，任何一项都能完全使其失效，这就是第 2 步必不可少的原因。

## 证明要求

一份有效的点击劫持报告需展示：(1) 目标页面在真实浏览器中于攻击者控制的 iframe 内渲染；(2) 在受害者已认证时，可通过框架内点击触达的敏感改变状态操作（cookie 能在跨站上下文中存活）；以及 (3) 覆盖层的截图/录屏。仅报告响应头缺失而没有可用的框架 PoC，属于文档质量问题，而非漏洞。
