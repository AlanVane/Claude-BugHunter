> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/verification/phase3-playwright-browser-execution.md](../../verification/phase3-playwright-browser-execution.md)

# 验证 — 阶段 3.1：Playwright 浏览器执行运行框架（harness）

> 补齐阶段 2F 中“仅源码验证”的缺口。真实无头 Chromium 执行 payload，我们读取 DOM / 导航链以确认。三个浏览器侧测试、三个诚实的结果 — 其中包括对阶段 2F 一处源码验证未能发现的过度声称的**更正**。

## 为什么重要

阶段 2F 测试 3（Juice Shop 搜索中的 DOM XSS）通过阅读 Angular 源码验证了 SINK 形态 — 但从未在浏览器中执行 payload。阶段 2F 测试 14 攻击 B（OAuth `@`-userinfo 绕过）验证了服务器接受该 URL — 但从未确认浏览器实际执行跨源导航。

两个缺口在原始验证文档中都被点出。阶段 3.1 通过 Playwright + 无头 Chromium 补齐它们。

## 目标

`/tmp/phase3-playwright/target_app.py` — 最小 Flask 应用，包含：

| 端点                   | 漏洞                                                                           |
| ---------------------- | ------------------------------------------------------------------------------ |
| `GET /dom-xss`         | `location.hash` → `innerHTML` sink。典型的 DOM XSS 模式。                      |
| `GET /oauth/authorize` | redirect_uri 通过前缀匹配（`http://localhost:58020`）校验 — 与阶段 2F 相同形态 |

收录于 `docs/verification/phase3-playwright/`。

```bash
mkdir -p /tmp/phase3-playwright && cd /tmp/phase3-playwright
python3 -m venv .venv && source .venv/bin/activate
pip install flask playwright
playwright install chromium
python target_app.py &   # Flask target on :58020
python harness.py         # Run the Playwright tests
```

---

## 测试 28a — 通过 alert 对话框的 DOM XSS

```python
payload = '<img src=x onerror="alert(\'xss-via-playwright-2026\')">'
page.on("dialog", lambda d: alerts.append(d.message))
page.goto(f"http://localhost:58020/dom-xss#{payload}")
```

### 结果

```
✓ ALERT FIRED — message: xss-via-playwright-2026
```

Chromium 执行了 `onerror` 并触发了 `alert()`。DOM XSS 在**执行时**得到确认，而不仅仅是在 sink 处。

### 结论

**PASS — 浏览器层面的 DOM XSS 已确认。**

---

## 测试 28b — 通过 window 变量的 DOM XSS

当 CSP、弹窗拦截器或沙箱模式抑制对话框时，这是更稳健的原语。

```python
payload = '<img src=x onerror="window.bughunter_xss_executed=true">'
page.goto(f"http://localhost:58020/dom-xss#{payload}")
executed = page.evaluate("window.bughunter_xss_executed === true")
```

### 结果

```
✓ window.bughunter_xss_executed === true — JS executed in DOM
```

### 结论

**PASS — 通过持久 JS 副作用确认 DOM XSS。**

这是用于存储型 XSS 验证的运行框架模式 — window 变量在同一源内的多次导航之间持续存在。

---

## 测试 29 — OAuth `@`-userinfo 绕过 + 阶段 2F 更正

阶段 2F 测试 14 攻击 B 声称：对前缀为 `https://acme.example/`（注意尾部斜杠）的服务器提交 `redirect_uri=https://acme.example/@evil.attacker.example/`，授权码会落到 `evil.attacker.example`。

**浏览器验证推翻了这一具体声称，并识别出正确的攻击形态。**

### 阶段 3.1 尝试 1 — 针对带尾斜杠前缀的阶段 2F 形态

```python
# Server prefix:   http://localhost:58020/legit/
# Attacker URL:    http://localhost:58020/legit/@evil.attacker.example/x
```

捕获的浏览器导航：

```
host=localhost  port=58020  path=/legit/@evil.attacker.example/x
```

**浏览器把 `@` 当作路径字符保留。** 按 WHATWG URL 规范，userinfo 仅在 authority 段中解析 — 即在 `://` 之后第一个 `/` **之前**。一旦 URL 为 `://host/`，`/` 之后的所有内容都是路径。路径后面出现的 `@` 不会使其成为 userinfo。

因此原始阶段 2F 声称**对该特定实验环境而言是错误的**：服务器端前缀检查接受了该 URL，但浏览器从未到达 `evil.attacker.example`。

### 阶段 3.1 尝试 2 — 正确的攻击形态（无尾斜杠前缀）

该绕过确实存在，但仅针对不强制尾斜杠边界的前缀检查：

```python
# Server prefix:   http://localhost:58020   (NO trailing slash)
# Attacker URL:    http://localhost:58020@evil.attacker.example/attacker-callback
```

现在 `@` 位于 authority 段（在任何 `/` 之前）。浏览器解析为：

- scheme: `http`
- userinfo: `localhost:58020`（`@` 之前的部分）
- **host: `evil.attacker.example`**
- path: `/attacker-callback`

服务器端 `redirect_uri.startswith("http://localhost:58020")` 返回 `True` — 字符串检查通过。服务器向同一 URL 发出 302。

浏览器导航到 `evil.attacker.example`。DNS 失败（该域名不存在），但失败请求捕获确认浏览器尝试到达 `evil.attacker.example`：

```
Failed (DNS-blocked):
  host=evil.attacker.example  path=/attacker-callback  err=net::ERR_NAME_NOT_RESOLVED

✓ PROVEN — browser navigated cross-origin to evil.attacker.example
  The OAuth auth code would have been transferred to attacker.
```

### 结论

**该漏洞类别确实存在，但具体的实验环境配置决定了 `@` 绕过是否为正确的工具。**

| 服务器端前缀形态                  | 可用的绕过                                                                          |
| --------------------------------- | ----------------------------------------------------------------------------------- |
| `http://acme.example`（无斜杠）   | `@`-userinfo：`http://acme.example@evil/`                                           |
| `http://acme.example/`（尾斜杠）  | `@`-userinfo 在浏览器中不起作用；需要路径穿越、开放重定向链、子域名接管或反斜杠技巧 |
| `http://acme.example`（子串匹配） | 子域名扩展：`http://acme.example.evil.com/`                                         |

**阶段 2F 测试 14 攻击 B 已据此更正。**

---

## 阶段 2F 更正 → `docs/verification/phase2f-ssti-oauth-fileupload.md`

添加到阶段 2F 的攻击 B 说明中：

> **阶段 3.1 更正：** 浏览器执行验证（`docs/verification/phase3-playwright-browser-execution.md` 测试 29）确认，针对 `https://acme.example/`（带尾斜杠）前缀，浏览器将 `@` 解析为路径字符 — 授权码落到 `acme.example`，而非攻击者处。`@`-userinfo 绕过要求前缀没有尾斜杠（或者服务器检查为子串匹配而非 `startswith`）。该漏洞类别确实存在，但原阶段 2F 实验环境配置在真实浏览器中不会如最初声称的那样可被利用。
>
> 操作层面：当服务器端前缀检查对 `@` 形态 URL 通过时，在将发现项写为 ATO 链之前，运行 Playwright（或 curl 等价）检查实际浏览器导航 — 服务器端接受与浏览器端导航是两个不同的闸门。

## 技能内容更新 → `hunt-oauth/SKILL.md`

添加一个“浏览器解析 vs 服务器解析（Browser-parse vs server-parse）”小节，说明：

> 当服务器的 `redirect_uri` 校验器使用前缀匹配时，以下所有 URL 都能通过服务器端检查，但在浏览器中行为不同：
>
> | 攻击 URL                                  | 服务器 `startswith()` 检查                    | 浏览器实际 host                              |
> | ----------------------------------------- | --------------------------------------------- | -------------------------------------------- |
> | `https://acme.example/x`                  | 通过                                          | acme.example ✓                               |
> | `https://acme.example.attacker.com/x`     | 通过（子串匹配！）— 严格 startswith 失败      | acme.example.attacker.com — **可利用**       |
> | `https://acme.example@attacker.com/x`     | 通过（前缀为 `https://acme.example`，无斜杠） | attacker.com — **可利用**                    |
> | `https://acme.example/@attacker.com/x`    | 通过（前缀为 `https://acme.example/`）        | acme.example（路径归一化）— **不可利用**     |
> | `https://acme.example/../@attacker.com/x` | 通过（通过 startswith）                       | acme.example（路径穿越归一化）— 通常不可利用 |
> | `https://acme.example/\@attacker.com/x`   | 通过                                          | 取决于各浏览器对反斜杠的处理 — 有时可利用    |
>
> 操作规则：服务器端前缀匹配缺陷是浏览器层面 ATO 的必要条件，但非充分条件。在声称 OAuth 链 → ATO 发现项时，始终对最终导航进行无头测试。

---

## 总结 — 阶段 3.1

| #   | 测试                          | 结果                                                           |
| --- | ----------------------------- | -------------------------------------------------------------- |
| 28a | 通过 alert 对话框的 DOM XSS   | PASS — 无头 Chromium 中 alert 触发                             |
| 28b | 通过 window 变量的 DOM XSS    | PASS — JS 在 DOM 中执行                                        |
| 29  | OAuth `@`-userinfo 浏览器导航 | **针对无斜杠前缀的真实漏洞已确认；阶段 2F 的过度声称已更正。** |

**3 / 3 诚实结果。** 两个干净的执行 PASS + 一处使文档更准确的阶段 2F 更正。

运行框架（`harness.py`）已收录 — 任何人都可以重新运行并验证。

## 运行框架为后续验证赋能的内容

- **存储型 XSS 确认**：通过 API 提交 payload，然后导航到展示页面，检查 window 变量
- **开放重定向链**：访问链式 URL，检查最终目标 host
- **CSRF + 令牌绑定测试**：访问攻击者页面，拦截浏览器发送的跨源请求，检查 Origin / SameSite 行为
- **DOM clobbering / DOMpurify 绕过测试**：同样的 window 变量读取模式
- **Cookie 罐 / XSS 后会话测试**：从已执行 payload 内部读取 `document.cookie`

## 清理

```bash
pkill -9 -f "phase3-playwright/target_app"
```
