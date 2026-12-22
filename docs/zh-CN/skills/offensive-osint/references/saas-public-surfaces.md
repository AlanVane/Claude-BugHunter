> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/saas-public-surfaces.md](../../../../../skills/offensive-osint/references/saas-public-surfaces.md)

# 公开 SaaS 协作表面

> `offensive-osint` 技能的参考内容。原为单块 SKILL.md 的 §24 + §25 + §26（为体积/加载效率于 2026-05-02 重构）。

## 24. Postman 公开工作区通用搜索

Postman 的公开搜索端点无需认证，并索引每个标记为公开的工作区。

**已验证的端点形态（2025 年中以来）：**

```bash
curl -sk -m 15 \
  "https://www.postman.com/_api/ws/proxy" \
  -H 'Content-Type: application/json' \
  -H 'X-Entity-Team-Id: 0' \
  -d '{
    "service":"search",
    "method":"POST",
    "path":"/search-all",
    "body":{
      "queryIndices":["collaboration.workspace","runtime.collection","runtime.request"],
      "queryText":"acme.com",
      "size":100,
      "from":0,
      "clientTraceId":"",
      "queryAllIndices":false,
      "domain":"public"
    }
  }' | jq '.data[]'
```

这会通过 Postman 的 Web 应用代理到其内部搜索服务。通过 `from` 分页（0, 100, 200, ...）。

**如果代理形态发生变化**（历史上发生过）：检查从 Postman Web UI 发出的真实搜索请求：

1. 在浏览器中打开 `https://www.postman.com/explore`。
2. 打开 DevTools → Network 选项卡。
3. 搜索任意词。
4. 找到发往 `_api/...` 的请求——复制为 cURL——调整后使用。

**逐工作区遍历：**

对每个匹配的工作区 ID：

```bash
WS_ID="<workspace-id>"
# Workspace metadata (name, description, team, visibility)
curl -sk -m 10 "https://www.postman.com/_api/workspace/$WS_ID" | jq .

# List collections + environments + monitors in workspace
curl -sk -m 10 "https://www.postman.com/_api/workspace/$WS_ID/collection" | jq '.[].id'
curl -sk -m 10 "https://www.postman.com/_api/workspace/$WS_ID/environment" | jq '.[].id'

# Per-collection: full content (requests, headers, scripts, env vars)
COL_ID="<collection-id>"
curl -sk -m 10 "https://www.postman.com/_api/collection/$COL_ID" | jq '.collection.item[]'
```

**归属评分信号：**

- 创建者/团队名称提及目标域名或品牌 → 强。
- 工作区名称/描述提及目标 → 强。
- 请求 URL 包含 `*.target.com` → 最强信号（该工作区正被积极用于针对目标的 API）。

**对从请求、环境变量、预请求脚本和测试脚本中提取的每个文本块运行密钥目录（§17）。**

---

## 25. Stack Exchange OSINT 扫描

Stack Exchange 及其姊妹站点收集开发者的代码粘贴——许多包含密钥、内部主机名和专有代码片段。

**要查询的站点（信号最强的 8 个）：**

```
stackoverflow.com
serverfault.com
dba.stackexchange.com
devops.stackexchange.com
security.stackexchange.com
superuser.com
sharepoint.stackexchange.com
salesforce.stackexchange.com
```

**API：**

```
GET https://api.stackexchange.com/2.3/search/advanced
   ?site=<site>
   &q=<target>
   &filter=withbody
   &pagesize=100
```

**代码块提取正则：**

```regex
<pre><code>([\s\S]*?)</code></pre>
```

（Stack Exchange 将代码包裹在 `<pre><code>` HTML 中。）

**流水线：**

1. 在每个站点搜索目标名称、品牌、根域名。
2. 从 `body` HTML 中提取代码块。
3. 对每个代码块运行密钥目录（§17）。
4. 将帖子作者邮箱（在个人资料中暴露时）与 email_osint 发现交叉引用——确认是员工发布了目标的内部代码。
5. 从代码块中提取主机名 → 作为 `subdomain` 资产 upsert。

**配额：** Stack Exchange API 无密钥允许 30 请求/天；使用免费密钥则为 10,000/天。每次调用之间以 2 秒最小间隔节流。

---

## 26. 公开 SaaS 协作表面

许多 SaaS 协作工具允许公开分享。像搜索引擎一样对它们使用 dork。

**事故率高的平台：**

```
trello.com
notion.so / notion.site
*.atlassian.net           (Jira / Confluence)
miro.com
asana.com
clickup.com
airtable.com
```

**Dork 模板：**

```
site:{platform} "{target-keyword}"
```

**通过搜索引擎适配器运行**（默认 DDG；可选 Bing / Brave / Yandex / SerpAPI）。§18.7 中的相同分类逻辑适用。

**常见发现项：**

- 公开的 Trello 看板，卡片标题或附加的配置文件中含有凭据。
- 公开的 Notion 页面，含内部 SOP、代码块中的 API 密钥、客户数据。
- 公开的 Confluence 空间，含包含初始凭据的入职文档。
- 公开的 Miro 看板，架构图揭示内部主机名。

---
