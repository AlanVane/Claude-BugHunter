> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/superpowers/plans/2026-11-20-h1-report-body-fetch.md](../../../superpowers/plans/2026-11-20-h1-report-body-fetch.md)

# H1 报告正文获取（`get_report`）实现计划

> **致代理执行者：** 必需子技能：使用 superpowers:subagent-driven-development（推荐）或 superpowers:executing-plans 逐任务实施本计划。使用复选框（`- [ ]`）语法跟踪进度。

**目标：** 添加一个公开、无需密钥、只读的 `get_report` MCP 工具，实时且临时地获取已公开披露的 HackerOne 报告正文（外加白名单元数据子集），并将其接入可选的漏洞挖掘路径。

**架构：** 在 `mcp/hackerone/server.py` 中新增 REST GET 辅助函数 `_report_json(rid)`（沿用现有 `_graphql` 的错误处理），由注册在 `PUBLIC_TOOLS` 中的新工具 `get_report(args)` 调用。该工具仅返回经过审查的白名单，绝不返回原始 51 键对象。使用方式为添加到 `commands/hunt.md` step-4 的搜索驱动说明：`search_disclosed_reports` → `get_report(url=<top result's url>)` → 读取正文 → 仿照技术手法，正文过短时回退到提炼后的模式。不存储、不提交任何内容。

**技术栈：** 兼容 Python 3.9，仅使用标准库（`urllib`、`json`），使用带 `urllib.request.urlopen` mock 的 `unittest`。

**规格：** `docs/superpowers/specs/2026-11-19-h1-report-body-fetch-design.md`

## 全局约束

- 兼容 Python 3.9，仅使用标准库（`urllib`）；不新增依赖。（runtime-tests 同时运行 3.9 **和** 3.12。）
- 复用现有 `HEADERS`、`TIMEOUT` 和 `_graphql` 的错误映射风格。
- 工具注解为 `_RO`（`{"readOnlyHint": True, "openWorldHint": True}`）。
- `get_report` 注册在 `PUBLIC_TOOLS`（无密钥）中，绝不放入 `AUTH_TOOLS`。
- 只返回白名单。绝不返回 `reporter`、`team`、`voters`、`is_triager?`、`can_view_report`、`abilities`、`attachments`、`relationships` 或原始对象（这些均已确认存在于实时的 51 键 `.json` 中）。
- 在信任边界进行输入校验：报告 id 在接触 URL 之前必须解析为整数。无效输入 → `InvalidParams`（映射为 JSON-RPC `-32602`）。
- leak-guard：新增文本/测试不包含客户标识符。公开报告 id（例如 `826361`）是通用信息，可以保留。
- `commands/hunt.md` 的修改仅为说明文字，不得改动任何带计数的行（doc-count-check.yml）。
- 提交以 `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>` 结尾。在基于 `main` 的分支上工作，绝不直接提交到 `main`。

## 审查重点

- **白名单泄漏**——未来向 `.json` 新增的字段绝不能自动暴露；`get_report` 返回固定的字典字面量，而非过滤后的副本。由 Task 1（敏感键排除测试）覆盖。
- **非数字 / 注入输入**（`id="../../etc"`、无尾部数字的 `url`）——必须 `InvalidParams`，绝不能到达 URL。由 Task 1（错误输入测试）覆盖。
- **`id` 和 `url` 同时缺失/同时提供**——有歧义 → `InvalidParams`。由 Task 1（错误输入测试）覆盖。
- **过短/空正文**（实时覆盖不完整：观察到 0–4576 字符）——必须返回 `note` 表示回退，而不是报错。由 Task 1（空正文测试）覆盖。
- **报告 id 缺失**（404）——必须干净地 `ToolError`，不得崩溃。由 Task 1（404 测试）覆盖。

---

### 任务 1：`_report_json` 辅助函数 + `get_report` 工具

**文件：**

- 修改：`mcp/hackerone/server.py`（在 `_graphql` 附近 ~L64 添加 `_report_json`；添加 `get_report` 函数；在 `PUBLIC_TOOLS` ~L289 添加一项）
- 测试：`tests/test_hackerone_mcp.py`（新增 `GetReportTests` 类；更新 ~L70 和 ~L76 处两条门控断言）

**接口：**

- 消费：现有 `HEADERS`、`TIMEOUT`、`ToolError`、`InvalidParams`、`_RO`、`GRAPHQL_URL` 同级的报告主机常量（使用字面量 `https://hackerone.com/reports/{rid}.json`）。
- 产出：
  - `_report_json(rid: int) -> dict`——GET 报告的 `.json`，返回解析后的字典；`HTTPError 404` → `ToolError("report not found or not disclosed")`；其他非 200 / URLError / 超时 / ValueError → 按 `_graphql` 风格的 `ToolError`。
  - `get_report(args: dict) -> dict`——返回白名单：
    `{ "id": int, "url": str, "title": str, "severity": str, "substate": str, "is_published": bool, "disclosed_at": str, "bounty": str (present only if has_bounty? truthy), "body": str, "body_len": int, "note": str (present only when body is empty/thin) }`。
    来源键：`severity` 来自 `severity_rating`，`bounty` 来自 `formatted_bounty`（以 `has_bounty?` 为条件），`body` 来自 `vulnerability_information`（或 `""`）。

- [ ] **步骤 1：编写失败的测试**

添加一个 `GetReportTests` 类。复用模块的 `_urlopen_returning(payload)` / `_Resp` 辅助函数；添加一个小的 `_urlopen_raising(code)`，抛出 `urllib.error.HTTPError(url, code, "", {}, None)`。

```python
_FULL = {"id": 826361, "url": "https://hackerone.com/reports/826361",
         "title": "SSRF in import", "severity_rating": "high", "substate": "resolved",
         "is_published": True, "disclosed_at": "2020-...", "has_bounty?": True,
         "formatted_bounty": "$10,000", "vulnerability_information": "x" * 4576,
         # sensitive keys that MUST be dropped:
         "reporter": {"username": "secret"}, "team": {"handle": "acme"},
         "voters": [1, 2], "is_triager?": False, "can_view_report": True,
         "abilities": {}, "attachments": []}

class GetReportTests(unittest.TestCase):
    def test_full_body_whitelist(self):
        with patch.object(h1.urllib.request, "urlopen", _urlopen_returning(_FULL)):
            out = h1.get_report({"id": 826361})
        self.assertEqual(out["id"], 826361)
        self.assertEqual(out["severity"], "high")
        self.assertEqual(out["bounty"], "$10,000")
        self.assertEqual(out["body_len"], 4576)
        self.assertNotIn("note", out)

    def test_sensitive_keys_excluded(self):
        with patch.object(h1.urllib.request, "urlopen", _urlopen_returning(_FULL)):
            out = h1.get_report({"url": "https://hackerone.com/reports/826361"})
        for k in ("reporter", "team", "voters", "is_triager?", "can_view_report",
                  "abilities", "attachments"):
            self.assertNotIn(k, out)

    def test_empty_body_gets_note(self):
        thin = dict(_FULL, vulnerability_information="", **{"has_bounty?": False})
        with patch.object(h1.urllib.request, "urlopen", _urlopen_returning(thin)):
            out = h1.get_report({"id": 1189367})
        self.assertEqual(out["body_len"], 0)
        self.assertIn("note", out)
        self.assertNotIn("bounty", out)  # has_bounty? false → no bounty key

    def test_404_raises_toolerror(self):
        with patch.object(h1.urllib.request, "urlopen", _urlopen_raising(404)):
            with self.assertRaises(h1.ToolError):
                h1.get_report({"id": 99})

    def test_bad_input_raises_invalidparams(self):
        for args in ({}, {"id": 1, "url": "x"}, {"id": "../etc"},
                     {"url": "https://hackerone.com/reports/notanumber"}):
            with self.assertRaises(h1.InvalidParams):
                h1.get_report(args)
```

更新两条门控断言：

```python
# ToolGatingTests.test_public_only_without_credentials
self.assertEqual(names, ["search_disclosed_reports", "get_program",
                         "get_program_scope", "get_report"])
# ToolGatingTests.test_auth_tools_appear_with_credentials
self.assertEqual(len(names), 7)   # was 6
```

- [ ] **步骤 2：运行测试以确认其失败**

运行：`PYTHONPATH=".:engine" python3 -m unittest tests.test_hackerone_mcp -v`
预期：`GetReportTests` 失败（`module 'cbh_h1_mcp' has no attribute 'get_report'`），且两条门控断言因新名称/计数而失败。

- [ ] **步骤 3：在 `mcp/hackerone/server.py` 中实现 `_report_json` 和 `get_report`**

在 `_graphql` 旁添加 `_report_json(rid)`：构造 `urllib.request.Request("https://hackerone.com/reports/%d.json" % rid, headers=HEADERS)`（GET），调用 `urlopen(req, timeout=TIMEOUT)`，解析 JSON；映射 `HTTPError`：当 `e.code == 404` → `ToolError("report not found or not disclosed")`，其他 `HTTPError` → `ToolError(f"HackerOne returned HTTP {e.code}")`，`(URLError, TimeoutError, ValueError)` → `ToolError(f"HackerOne report fetch failed: {e}")`。

添加 `get_report(args)`：解析 `rid`——`id`（整数或全数字字符串）或 `url`（通过 `re` 提取尾部数字，或使用 `rstrip`/split；必须全为数字）二者恰好其一。都没有、都有或非数字 → `raise InvalidParams(...)`。调用 `_report_json(rid)`，然后构造白名单字典字面量（不是过滤副本）。仅当 `d.get("has_bounty?")` 为真时包含 `bounty`。仅当 `len(body) < THIN` 时包含 `note`——设置 `THIN = 200`（826361=4576 保留，2262382=195 → 加 note；由构建者决定，此处固定）。`note` 文本：`"no/thin public body — fall back to the distilled pattern in docs/disclosed-reports/"`。

在 `PUBLIC_TOOLS` 中注册（追加在 `get_program_scope` 之后）：

```python
({"name": "get_report",
  "description": "Fetch a disclosed HackerOne report's full write-up body and public "
                 "metadata by id or url. Read-only, keyless. Use it when testing a vuln "
                 "class to read the real precedent report's reproduction steps and bypasses.",
  "inputSchema": {"type": "object", "properties": {
      "id": {"type": "integer", "description": "Report id, e.g. 826361."},
      "url": {"type": "string", "description": "Report url, e.g. https://hackerone.com/reports/826361."}}},
  "annotations": _RO}, get_report),
```

- [ ] **步骤 4：运行测试以确认通过**

运行：`PYTHONPATH=".:engine" python3 -m unittest tests.test_hackerone_mcp -v`
预期：通过（所有 `GetReportTests` + 两条更新后的门控测试）。

- [ ] **步骤 5：运行完整测试套件 + 实时冒烟测试**

运行：`PYTHONPATH=".:engine" python3 -m unittest discover -s tests && PYTHONPATH=".:engine" python3 -m unittest discover -s engine`
预期：全部通过（原为 52；现在更多）。
实时冒烟测试（只读、通用 UA）：`echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_report","arguments":{"id":826361}}}' | python3 mcp/hackerone/server.py` → 返回正文，输出中无敏感键。

- [ ] **步骤 6：提交**

```bash
git add mcp/hackerone/server.py tests/test_hackerone_mcp.py
git commit -m "feat(mcp): add public get_report tool for live disclosed-report bodies"
```

---

### 任务 2：将消费逻辑接入 `commands/hunt.md` step-4

**文件：**

- 修改：`commands/hunt.md`（step-4 / 主动测试章节——仅说明文字）

**接口：**

- 消费：来自 Task 1 / 现有服务器的 `get_report` 和 `search_disclosed_reports` 工具名。`search_disclosed_reports` 返回的报告携带 `url`（无裸 `id`），因此说明需将 **url** 传给 `get_report`。

- [ ] **步骤 1：添加说明（仅说明文字）**

添加到 `commands/hunt.md` step-4：

> 在针对某个项目测试某漏洞类别时，调用 `search_disclosed_reports(query=<vuln-class>, program=<handle>)`，再调用 `get_report(url=<top result's url>)`，阅读正文，并在实时目标上仿照其确切技术/绕过方法。若正文过短/为空（工具返回 `note`），则回退到 `docs/disclosed-reports/` 中提炼后的模式。

不添加编号列表项，也不添加带计数的行。仅散文句子。

- [ ] **步骤 2：验证 doc-count-check 保持通过**

运行：`python3 scripts/check_doc_counts.py`（或工作流调用的路径）
预期：通过 / 无差异——新增的散文未改动任何被计数的数字或正则目标。

- [ ] **步骤 3：确认未触碰任何技能 + leak-clean**

运行：`git diff --name-only` → 仅有 `commands/hunt.md`（加上已提交的 Task 1 文件）。无 `skills/**` 路径（未触发 skill-lint）。
运行：`python3 scripts/scan_identifiers.py`（leak-guard）扫描差异 → 无匹配。

- [ ] **步骤 4：提交**

```bash
git add commands/hunt.md
git commit -m "docs(hunt): wire get_report precedent-fetch into active-testing step"
```

---

## 执行者注意事项

- 设计曾担心测试 mock 必须区分 `.json` GET 与 GraphQL POST。实际并不需要：`get_report` 是孤立测试的（只有 `_report_json` 的 GET 触发），因此 `_urlopen_returning(report_dict)` 已足够。只有当单个测试串联 `search` → `get_report` 时才需要在 mock 中做 URL 路由，而本计划并无此要求。
- `THIN = 200` 是固定的过短正文阈值（195 字符报告 → note；4576 → 保留）。可调整，但须固定一个具体值——不要留空。
- 运行时不会向任何受跟踪文件写入内容；实时冒烟后请确认 `git status` 不显示 `research/reports/raw/` 产物。
