> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/recon-manifest.md](../recon-manifest.md)

# 侦察 → 挖掘清单（Manifest）

`manifest.json` 是**侦察（recon）**阶段（[Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) · `offensive-osint` · `cbh recon`）与**挖掘（hunt）**阶段（Claude-BugHunter · `hunt` · `cbh surface` · `/hunt`）之间的数据契约。该文件写入 `recon/<target>/manifest.json`，由挖掘一侧读取，使侦察输出可以直接流入评估项目，而无需重新录入。

JSON Schema：[`recon-manifest.schema.json`](../recon-manifest.schema.json)。

## 生产者：谁负责写入

清单是一个**共享容器**；每个生产者填充自己发现的部分：

| 生产者                                   | 填充字段                                                       |
| ---------------------------------------- | -------------------------------------------------------------- |
| `cbh recon <target>`                     | `target`、`generated_at`、`counts`、`assets`、`ranked_surface` |
| `offensive-osint` 技能：`secret_scan.py` | 追加 `secrets[]`                                               |
| `offensive-osint` 技能的身份织体探测     | 填充 `identity_fabric{}`                                       |

未发现某个区段的生产者会将其留空（`[]` / `{}`），绝不能缺失该字段。

## 消费者：谁负责读取

| 消费者                          | 用途                                                                |
| ------------------------------- | ------------------------------------------------------------------- |
| `cbh surface <target>`          | 打印来自 `ranked_surface` 的排序 **P1 / P2 / Kill** 攻击面          |
| `hunt <target> [manifest.json]` | 为 `scope.md`（存活主机）+ `notes.md`（排序后的攻击面）提供初始内容 |
| `/hunt`、`/surface` 斜杠命令    | 同样的数据，由 LLM 驱动                                             |

`hunt` 按以下顺序解析清单：第二个参数 → `$HUNT_MANIFEST` → `./recon/<target>/manifest.json`。

## 结构定义（Schema，v1.0）

| 字段              | 类型       | 说明                                                                                                                                         |
| ----------------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `schema_version`  | 字符串     | `"1.0"`                                                                                                                                      |
| `target`          | 字符串     | 根域名                                                                                                                                       |
| `generated_at`    | 字符串     | UTC ISO-8601                                                                                                                                 |
| `producers`       | 字符串数组 | 例如 `["cbh-recon/2.1.0"]`                                                                                                                   |
| `counts`          | 对象       | `{subdomains, resolved, live}`                                                                                                               |
| `assets`          | 对象数组   | `{host, ips[], url, status, server, title, tech[], source}`（仅 DNS 的资产中 `url`/`status` 为 null）                                        |
| `ranked_surface`  | 对象数组   | `{url, host, bug_classes[], priority, rationale}` · priority ∈ `P1`/`P2`/`KILL`                                                              |
| `secrets`         | 对象数组   | `{pattern, severity, category, source, match?}` — 来自 `secret_scan.py`；`cbh diff` 使用 `match`（若存在）来区分轮换后的密钥和它替换的旧密钥 |
| `identity_fabric` | 对象       | `{idp, tenant, domains[], ...}` — 来自身份织体探测                                                                                           |

## 示例

```json
{
  "schema_version": "1.0",
  "target": "acme.com",
  "generated_at": "2026-06-25T12:00:00+00:00",
  "producers": ["cbh-recon/2.1.0"],
  "counts": { "subdomains": 47, "resolved": 31, "live": 12 },
  "assets": [
    { "host": "api.acme.com", "ips": ["1.2.3.4"], "url": "https://api.acme.com",
      "status": 200, "server": "nginx", "title": "API", "tech": [], "source": "crtsh+httpx" }
  ],
  "ranked_surface": [
    { "url": "https://api.acme.com", "host": "api.acme.com",
      "bug_classes": ["hunt-api-misconfig", "hunt-idor"], "priority": "P1",
      "rationale": "high-value surface (api/auth/admin/non-prod)" }
  ],
  "secrets": [],
  "identity_fabric": {}
}
```

## 往返流程

```bash
cbh recon acme.com                 # → recon/acme.com/manifest.json   (producer)
cbh surface acme.com               # ranked P1/P2/Kill                 (consumer)
hunt acme.com recon/acme.com/manifest.json   # seeds scope.md + notes.md (consumer)
```
