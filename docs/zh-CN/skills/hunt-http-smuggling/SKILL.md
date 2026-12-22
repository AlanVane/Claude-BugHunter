---
name: hunt-http-smuggling
description: "Hunt HTTP request smuggling (CL.TE, TE.CL, H2.CL, H2.TE). Cause: front-end proxy and back-end server disagree on where one request ends and the next begins (Content-Length vs Transfer-Encoding header parsing inconsistency). CL.TE: front-end uses CL, back uses TE → smuggle by sending TE: chunked but with body that fits CL count. TE.CL: opposite. H2.CL: HTTP/2 downgrade, smuggle CL into HTTP/1.1 back-end. Detection tools: Burp HTTP Request Smuggler extension, smuggler.py, h2csmuggler. Confirm: time-delay technique (smuggled GET with 30s timeout) — if front-end returns slow on next victim request, smuggling works. Validate: cache poisoning chain (smuggle request that gets cached for victim), credential theft (smuggle X-Forwarded-For override that captures next user's cookies), bypass auth (smuggled internal-path request). Real paid examples from major CDN deployments. Use when hunting H1 paid programs running CDN+origin stacks, when targeting load balancer / WAF bypass."
sources: hackerone_public, cve_database, portswigger_research, public_research
report_count: 12
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-http-smuggling/SKILL.md](../../../../skills/hunt-http-smuggling/SKILL.md)

## 17. HTTP 请求走私

> 重复报告率最低。$5K–$30K。James Kettle 的 PortSwigger 研究。

### CL.TE（前端 Content-Length，后端 Transfer-Encoding）

```http
POST / HTTP/1.1
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

### 检测

```
1. Burp extension: HTTP Request Smuggler
2. Right-click request → Extensions → HTTP Request Smuggler → Smuggle probe
3. Manual timing: CL.TE probe + ~10s delay = backend waiting for rest of body
```

### 影响链

```
Poison next request → access admin as victim
Steal credentials → capture victim's session
Cache poisoning → stored XSS at scale
```

---

## 目标适用性矩阵（2026 年现实检验）

经典的 CL.TE / TE.CL payload 在 2026 年并非普遍可利用。现代代理默认严格遵循 RFC 9112。在投入时间之前先对前端做指纹识别。

| 前端                                 | CL.TE   | TE.CL   | H2.CL                 | H2.TE   | 备注                                                                                                                                                                                                                       |
| ------------------------------------ | ------- | ------- | --------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Nginx ≥ 1.21**                     | NO      | NO      | partial（H2 ingress） | partial | 严格遵循 RFC；对 CL+TE 返回 HTTP 400 拒绝。在本地 Nginx 1.27 上验证——所有 9 个有记录的变体都被前端拦截（[docs/verification/phase2h-smuggling-cachepoison.md](../../../verification/phase2h-smuggling-cachepoison.md)）。 |
| **Caddy 2.x**                        | NO      | NO      | —                     | —       | 默认即已加固                                                                                                                                                                                                               |
| **Envoy ≥ 1.20**                     | NO      | NO      | partial               | partial | 大多数路径已加固                                                                                                                                                                                                           |
| **HAProxy ≤ 2.4**                    | ✓       | ✓       | —                     | —       | **易受攻击**，见 CVE-2021-40346                                                                                                                                                                                            |
| **AWS ALB + 特定上游**               | partial | partial | ✓                     | ✓       | 2022-2024 年有若干已披露的付费报告                                                                                                                                                                                         |
| **Cloudflare → S3 / Lambda 链**      | —       | —       | ✓                     | ✓       | H2 降级攻击仍然可行                                                                                                                                                                                                        |
| **较旧的 F5 BIG-IP（TMM < 16）**     | ✓       | —       | —                     | —       | 厂商公告                                                                                                                                                                                                                   |
| **Citrix ADC / NetScaler（旧固件）** | ✓       | ✓       | —                     | —       | 2020-2022 年披露                                                                                                                                                                                                           |
| **Squid 3.x**                        | ✓       | —       | —                     | —       | 较旧部署                                                                                                                                                                                                                   |
| **Apache Traffic Server（较旧）**    | ✓       | ✓       | ✓                     | ✓       | PortSwigger 研究                                                                                                                                                                                                           |
| **Apache mod_proxy_ajp → Tomcat**    | —       | —       | —                     | —       | 跨协议 HTTP→AJP 不同步（CVE-2022-26377）；走私的请求对 WAF 不透明，并到达缺少外部认证控制的内部 AJP 管理/状态路径                                                                                                          |
| **自定义 Python / Go 代理**          | ✓       | ✓       | —                     | —       | 常常遗漏 RFC 强制要求                                                                                                                                                                                                      |

### 操作者指纹快检

```bash
curl -sI https://target/ | grep -i "Server:"
```

- `nginx/1.21+`、`Caddy`、`envoy` → 经典 CL/TE 已失效——如果前端支持 HTTP/2，转向 H2.CL/H2.TE，或者寻找上游的旧式代理
- `HAProxy`、请求头指向 AWS/CDN → 运行完整 payload 矩阵
- 没有 Server 头 → 假定已加固，但仍运行一次快速的 `space-before-colon` 探测；如果它不返回 400，再深入挖掘

### H2.CL / H2.TE（现代占主导地位的向量）

H2 降级走私攻击依赖前端与客户端说 HTTP/2、与源站说 HTTP/1.1。这种降级引入了 CL/TE 混淆，因为 HTTP/2 的帧长度头在转换过程中无法干净地保留下来。2024-2026 年的大多数 CDN+源站链都使用这种确切拓扑。

发送原始 HTTP/2 帧的工具（Burp Pro 的 HTTP Request Smuggler 扩展、`h2csmuggler`、`smuggler.py`）是面对 CDN 前置目标时的正确起点。避免对 H2 前置目标使用仅支持 HTTP/1.1 的测试客户端（curl、原始套接字）——你会在完全错误的协议上发送请求。

### 大规模凭据收集——“收集器小工具”

影响最大的走私结果不需要与每个受害者交互。不必盲目地投毒队列，而应走私一个针对**回显完整请求的后端处理程序**的请求——一个反射请求头的搜索端点，或一个镜像请求行的重定向。下一个受害者的请求头（`Cookie`、`Authorization`、`X-Access-Token`）会被归属到你的走私请求上，而反射处理程序会**在你读取的响应中**返回它们。在一个繁忙的 keep-alive 套接字上反复执行，即可大规模收集任意用户的实时凭据——而且即使经过 CDN（Akamai/Cloudflare），只要 CDN↔源站这一跳发生不同步，它也能生效。可与 `hunt-ato` 串联。

---

## 相关技能与利用链

- **`hunt-cache-poison`** — 走私 + 缓存是典型的严重利用链；一个走私请求会变成后续每个受害者的缓存响应。利用链原语：CL.TE 走私一个响应正文包含攻击者 HTML/JS 的请求 → 前端缓存将其存储在一个热门 URL（`/`、`/login`）下 → 不同步投毒，走私请求成为接下来 N 个受害者的缓存响应，并在缓存 TTL 内持续存在。
- **`hunt-auth-bypass`** — 走私可到达前端 WAF/认证代理会过滤掉的仅限内部的路由。利用链原语：走私 `GET /admin/users HTTP/1.1` 绕过阻止外部 `/admin/*` 的前端 ACL → 后端将走私请求视为来自可信内部源处理 → 通过走私内部路由的请求绕过前端认证 → 响应队列中出现管理员数据。
- **`hunt-idor`** — 走私将下一个用户的会话 Cookie 附加到攻击者控制的请求路径上。利用链原语：走私不带 Cookie 的 `GET /api/me HTTP/1.1` → 后端将其与下一个合法用户传入连接的 Cookie 配对 → 受害者的会话 Cookie 被附加到攻击者走私的请求上 → 攻击者读取包含受害者 PII/token 的响应。
- **`hunt-xss`** — 走私把 XSS payload 注入下一个受害者的响应流，而无需出现在 URL 参数中。利用链原语：走私请求正文包含反射 payload，后端将其渲染进队列中的下一个响应 → 下一个访问 `/` 的访客收到内联的攻击者 HTML → 每个访客都遭受反射型 XSS，而他们和日志中看不到任何 URL 参数。
- **`security-arsenal`** — 在手动十六进制编辑之前，先取用走私 payload 库（CL.TE / TE.CL / TE.TE 混淆、H2.CL 降级探测、h2csmuggler 单行命令、Burp HTTP Request Smuggler 扩展配置）以及时间延迟确认模板。
- **`triage-validation`** — 在声称 Critical 之前先运行 Pre-Severity Gate：走私请求的影响必须落在由不同客户端/会话发出的请求上，而不是你自己的后续请求。仅你自己浏览器中的时间差只是解析器分歧，不是可利用的走私。
