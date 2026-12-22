---
name: scope
description: "Mandatory pre-flight scope check — verify an asset is in scope BEFORE any HTTP touch. Deterministic (deny-wins, default-deny) via engine/scope.py against the engagement's scope.md. Blocks out-of-scope testing. Usage: /scope <asset> [<asset> ...]"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/scope.md](../../../commands/scope.md)

# /scope

强制性的预检闸门。在任何主动测试**之前**验证主机或 URL 是否在范围内。
范围由**代码**（`engine/scope.py`）强制执行，而非 LLM 判断——拒绝优先，
默认拒绝。

## 本命令的作用

1. 从评估项目的 `scope.md`（由 `hunt` 脚手架创建）或从内联模式中
   加载范围内 / 范围外模式。
2. 使用 `engine/scope.py` 对每个资产进行确定性检查：
   - 顶级域 `acme.com` → 顶级域**及**任意子域
   - `*.acme.com` → 任意子域（不包括裸顶级域）
   - `api.acme.com` → 该主机**及其子域**（与顶级域形式规则相同）
   - `re:^api\.acme\.com$` → 确切就是该主机
   - `10.0.0.0/8` → 该 CIDR 中的任意 IP
   - `re:^lab[0-9]+\.acme\.io$` → 显式正则（前缀 `re:`）
3. 打印 `IN-SCOPE` / `OUT-OF-SCOPE <reason>`，且若有任何资产在范围外则以
   非零退出码退出——因此可用于为自动化设置闸门。

## 用法

```
/scope api.acme.com
/scope api.acme.com staging.acme.io admin.acme.com
```

在底层，直接运行确定性检查器：

```bash
# Against the engagement scope.md (preferred — fill scope.md from the program page first)
python3 engine/scope.py api.acme.com --md ~/Targets/acme/scope.md

# Or with inline patterns (repeat --in-scope / --out-of-scope per pattern)
python3 engine/scope.py api.acme.com evil.com \
  --in-scope acme.com --in-scope '*.acme.io' --out-of-scope admin.acme.com
```

## 从项目填充 scope.md

不要手工复制资产列表。先导入，然后阅读无法导入的部分：

```bash
# Public program (HackerOne / Bugcrowd / Intigriti / YesWeHack) — no API key
cbh scope import h1:<handle> -o ~/Targets/<target>/scope.md
# Private HackerOne program: save the HackerOne MCP get_my_program result to a file, then
cbh scope import --json program.json -o ~/Targets/<target>/scope.md
# Anything else: paste the program page's scope lists
cbh scope import --text program.txt -o ~/Targets/<target>/scope.md
```

只有明确无歧义的主机、通配符、IP 和 CIDR 会成为规则——确切主机作为
锚定的 `re:^host$` 规则，因此不会暗示任何子域。路径受限资产、
占位符（`<your-tenant>.example.com`）、自由文本和标签中间的 wildcards 会进入
`## Needs manual review`，在你将规则上移之前**不**在范围内。重新运行
导入只会刷新 `cbh-import` 块；你手工添加的规则会被保留。
参见 [`docs/cbh-cli.md`](../../cbh-cli.md)。

## 规则

- **在任何 HTTP 触及之前运行此命令。** `OUT-OF-SCOPE` 结果是硬性停止——
  不要探测该资产。
- 如果 `scope.md` 仍是空模板（`(paste ... here)` 占位符），
  先从项目页面填充它；空的范围内列表 = 默认拒绝 =
  一切被拒绝，这是安全的默认行为。
- 拒绝优先：如果某个资产同时匹配范围内规则和范围外规则，它就在
  范围外。
