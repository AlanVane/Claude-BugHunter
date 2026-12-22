---
name: hunt-shadow-api
description: "Hunt shadow / zombie / undocumented API surface (OWASP API9 Improper Inventory Management) — enumerate the full API version history (v1/v2/beta/legacy paths, header- and subdomain-based versioning), pull and diff every reachable OpenAPI/Swagger spec (including ones only findable via the Wayback Machine), and behaviorally diff old vs. current versions for auth/rate-limit/validation regressions rather than just response-shape differences. Distinct from hunt-api-misconfig, which owns exploitation once you have a spec or endpoint (mass assignment, JWT, OData, Swagger-chain attacks); distinct from hunt-subdomain, which owns host-level discovery. This skill owns the version-inventory and behavioral-diff workflow itself. Use when the target has versioned API paths, multiple specs, a changelog referencing deprecated endpoints, or a mobile app whose hardcoded backend calls look older than the current web app's."
sources: owasp_api_top10_2023, portswigger_research, public_research
report_count: 0
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-shadow-api/SKILL.md](../../../../skills/hunt-shadow-api/SKILL.md)

## OWASP API9 —— 不恰当的清单管理（影子 / 僵尸 API）

随着 API 演进，旧版本和内部/预发路由往往仍保持可达，却不会获得当前版本同等的安全修复 —— 因为没人追踪它们仍然存在。漏洞很少出在单个端点上；它出在旧版本对同一操作所执行的控制与当前版本所执行的控制之间的**差异**之中。

### 何时使用

在以下情况触发：

- 版本化路径可见（`/v1/`、`/v2/`、`/api/2023-01-01/`），或 `Accept`/`X-API-Version` 头在起作用。
- 变更日志、发布说明或弃用通知提及已移除/旧 API 行为。
- 移动应用 APK/IPA（通过 `apk-redteam-pipeline` / `ios-redteam-pipeline`）硬编码的端点看起来比当前 Web 应用调用的后端版本更旧。
- 可发现多个 OpenAPI/Swagger 规范，或某个规范中的 `info.version` 暗示还存在其他版本。

不要用于没有版本历史的单版本 API —— 没有可差异比较的内容；直接转到 `hunt-api-misconfig` 对唯一存在的攻击面进行利用。

---

## 阶段 1 —— 枚举完整版本面

```bash
# Path-based versioning
for v in v1 v2 v3 v4 beta alpha internal legacy old 2022-01-01 2023-01-01 2024-01-01; do
  curl -s -o /dev/null -w "%{http_code} /api/$v/\n" "https://$TARGET/api/$v/"
done

# Header-based versioning
curl -s -H "X-API-Version: 1" https://$TARGET/api/users
curl -s -H "Accept: application/vnd.company.v1+json" https://$TARGET/api/users

# Subdomain-based versioning
for sub in api api-v1 api-v2 apiv1 apiv2 legacy-api old-api internal-api staging-api; do
  curl -s -o /dev/null -w "%{http_code} $sub\n" "https://$sub.$TARGET/"
done
```

旧版本路径返回 `200`/`401`/`403`（除 `404`/连接被拒之外的任何响应）意味着该版本仍在线，值得带入阶段 3，即使它要求认证。

---

## 阶段 2 —— 拉取每一个可到达的规范，而不只是被链接的那个

```bash
for path in openapi.json swagger.json v1/swagger.json v2/swagger.json v3/api-docs \
            api-docs.json swagger/v1/swagger.json .well-known/openapi.json; do
  curl -s -o /dev/null -w "%{http_code} /$path\n" "https://$TARGET/$path"
done

# Wayback Machine — a DEPRECATED version's spec often stays indexed after the live link is removed
curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*swagger*&output=json&collapse=urlkey"
curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*openapi*&output=json&collapse=urlkey"
```

当解析出不止一个规范（一个当前的、一个归档/旧的）时，直接对比端点清单：

```bash
jq -r '.paths | keys[]' v1-swagger.json | sort > /tmp/v1_paths.txt
jq -r '.paths | keys[]' v2-swagger.json | sort > /tmp/v2_paths.txt
comm -23 /tmp/v1_paths.txt /tmp/v2_paths.txt   # in v1 only — candidates for "still live but forgotten"
```

对于该差异中的每个路径，确认它针对 v1 基础 URL 仍然可达。仅在旧规范中记录、但仍返回 `404` 以外响应的路由是僵尸端点候选 —— 将其带入阶段 3。

---

## 阶段 3 —— 旧版本与当前版本之间的行为差异

对于在**两个**版本中都存在的每个操作，比较安全相关行为，而非响应结构。响应结构差异属于 Informational；行为上的安全回退才是发现项。

- **认证强度。** 旧版本是否接受无 token、过期 token 或当前版本拒绝的较低权限 token？
  ```bash
  curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v1/users/me -w '\n%{http_code}\n'
  curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v2/users/me -w '\n%{http_code}\n'
  ```
- **速率限制。** 对两个版本的等价端点突发相同数量的请求；旧版本缺少 `429` 意味着速率限制是后来加上的且从未回移植。
- **输入校验。** 向两者发送完全相同的注入/超大/畸形 payload；旧版本接受而新版本拒绝意味着加固只向前实施了 —— 串联到该 payload 所针对的任一注入类（`hunt-sqli`、`hunt-idor` 等）。
- **字段暴露。** 旧版本的响应体是否包含当前版本后来已脱敏的字段 —— 内部 ID、其他用户的数据、内部备注、PII？

---

## 阶段 4 —— 当前 UI 从未引用的废弃 / 内部路由

- 在 JS 打包文件中 grep 无可见 UI 流程触发的 API 调用（`/internal/`、`/admin/`、`/debug/`、`/_internal/`、`/test/`、`/staging/`）—— 为此专门复用 `hunt-source-leak` 的 JS 打包文件 grep 模式。
- 检查 `robots.txt` / `sitemap.xml` 中禁止的 API 路径 —— 一种自找的信息泄露。
- 移动应用的端点清单（通过 `apk-redteam-pipeline` / `ios-redteam-pipeline`）经常引用比当前 Web 应用调用的后端版本更旧的版本。将每个源自 APK/IPA 的端点视为针对在线 Web API 的版本差异候选。

---

## 误报闸门

- 仅版本差异（响应结构不同、字段表面性重命名）属于 Informational。发现项是**安全相关的回退** —— 认证、速率限制或校验在版本历史中往回走时变弱了。
- 在声称行为差异之前，确认旧端点不是当前实现的简单别名/代理 —— 发送一个在旧逻辑与新逻辑下行为确实不同的 payload，而不只是比较响应体中的版本字符串。
- 路径返回 `200` 但只提供静态的“此 API 版本已弃用，请使用 v2”消息，不是发现项 —— 确认底层操作仍会执行。

---

## 严重性表

| 发现项                                         | 严重性                                    |
| ---------------------------------------------- | ----------------------------------------- |
| 旧版本完全绕过认证，而当前版本要求认证         | Critical                                  |
| 旧版本缺少当前版本已有的速率限制               | Medium–High（经 `hunt-brute-force` 串联） |
| 旧版本泄露比当前版本更多的字段（PII、内部 ID） | Medium–High                               |
| 旧版本接受当前版本现已校验/清洗的 payload      | High（串联到对应注入类）                  |
| 版本可到达但行为与当前版本完全相同             | Informational                             |

---

## 相关技能与利用链

- **`hunt-api-misconfig`** —— 一旦手里有了规范或端点，就由它负责利用（mass assignment、JWT 攻击、OData、Swagger 链攻击）。本技能给它更锐利的目标：“这里有个校验比当前版本更弱的僵尸端点。”
- **`hunt-subdomain`** —— 负责主机/子域级发现（`api-v1.target.com` 作为独立主机、潜在接管）。本技能负责进入某个主机的版本面之后的事情。
- **`hunt-source-leak`** —— 针对内部/未记录调用的 JS 打包文件 grep；此处专门复用为版本差异比较而非秘密提取。
- **`apk-redteam-pipeline`** / **`ios-redteam-pipeline`** —— 移动构建经常硬编码较旧的 API 版本；每个源自移动端的端点都是版本差异候选。
- **`hunt-brute-force`** —— 此处发现的速率限制回退只有串联到实际可暴力的影响（登录、OTP、枚举）后才是完整发现项。
