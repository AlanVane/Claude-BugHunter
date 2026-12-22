> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/superpowers/plans/2026-11-22-scope-hardening.md](../../../superpowers/plans/2026-11-22-scope-hardening.md)

# 范围加固轮次实现计划

> **致代理执行者：** 必需子技能：使用 superpowers:subagent-driven-development（推荐）或 superpowers:executing-plans 逐任务实施本计划。使用复选框（`- [ ]`）语法跟踪进度。

**目标：** 使 `engine/scope.py`（以及信任它的侦察获取逻辑）失败*关闭*——正常项目页面语法中的范围外主机实际被拒绝，侦察无法静默提升或逃出范围——同时采用更柔和的默认行为（警告，而非硬性停止）。

**架构：** 两个独立提交。(1) `scope.py`：为所有规则来源提供单一规范化点，支持 IPv6 的 CIDR，对无效的拒绝正则软失败，起始/结束标题检测，全部通过新的 `Scope.warnings` 通道暴露。(2) `recon.py`：由范围判定门控的单跳重定向跟随器，外加不跟随重定向的认证扫描。随意（非引擎）路径保持不变。

**技术栈：** Python 3.9 标准库（`ipaddress`、`re`、`urllib.parse`）、`unittest`。`requests` 可选（CI 环境未安装）。

**规格：** `docs/superpowers/specs/2026-11-22-scope-hardening-design.md`

## 全局约束

- 兼容 Python 3.9（CI 运行 3.9 + 3.12）。不使用推导式中的海象运算符或 3.10+ 语法。
- 每次打开文件均使用 UTF-8（包括 `scope.json`）。
- `scripts/hunt.ps1` 保持纯 ASCII（无非 ASCII 字节）。
- 不含客户标识符；示例仅使用 `example.com` / `2001:db8::/32`（RFC 3849）。
- `scripts/scan_identifiers.py`、`scripts/check_doc_counts.py`、`scripts/lint_skills.py`、`engine/scope.py --selftest`、完整的 `engine/` + `tests/` 测试套件以及每个 `runtime-tests.yml` 步骤均保持通过。
- 拒绝优先、默认拒绝——保持不变。不改变判定阈值、退出码或 `_selftest` 契约（只扩展，不削弱）。
- `Scope.in_scope_host` / `reject_reason` 保持当前签名和返回类型。

## 审查重点

- 添加软失败路径后，**有效**的范围外 `re:` 规则仍能匹配（软化无效正则不得破坏有效正则）。→ Task 3。
- 带端口/路径的**范围内**规则被放宽到主机，且仍匹配其主机（规范化适用于范围内规则，而不仅是拒绝规则）。→ Task 1。
- IPv4 CIDR 规则对 IPv6 主机、IPv6 CIDR 规则对 IPv4 主机 → 不匹配，不抛异常。→ Task 2。
- **同主机**重定向仍被跟随（覆盖），而**跨主机**重定向不被跟随（安全）。→ Task 6。
- `scope.md` 若唯一类似范围的标题是侦察标题 → `in_scope` 为空，默认拒绝仍然生效，存在提示警告。→ Task 4。

---

### 任务 1：`Scope.warnings` + 为所有规则来源提供单一规范化点

**文件：**

- 修改：`engine/scope.py`（`Scope.__init__`、`_scope_from_md`；移除 `_rule_from_token`）
- 测试：`engine/test_scope_rule_normalization.py`（新建）

**接口：**

- 产出：`Scope.warnings: list[str]`（构造期间填充）；模块函数 `_normalize_rule(rule: str) -> str`。
- 消费：不依赖其他任务。

- [ ] **步骤 1：编写失败测试**，位于 `engine/test_scope_rule_normalization.py`。构造一个 `Scope`，其范围外规则写为 `admin.example.com:8443`、`https://admin.example.com`、`admin.example.com/panel`、`admin.example.com.`、`admin.example.com,` 和 `https://*.corp.example.com`，且 `in_scope=["example.com"]`，它应对前四条拒绝 `https://admin.example.com/`，对通配符拒绝 `x.corp.example.com`。断言 `s.in_scope_host("https://admin.example.com/") is False`。断言范围内规则 `https://app.example.com/login` 仍匹配 `app.example.com`（`in_scope_host("http://app.example.com/x") is True`）。断言带端口/路径的规则在 `s.warnings` 中记录一条 "widened to host" 字符串。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：失败（主机仍返回范围内；缺少 `warnings` 属性）。

- [ ] **步骤 3：实现。** 向 `Scope.__init__` 添加 `self.warnings = []`。添加模块函数 `_normalize_rule(rule)`：保持 `re:` 前缀规则、`*.` 通配符以及 CIDR（包含 `/` 且 `ipaddress.ip_network(rule, strict=False)` 可解析）不变；否则归约为主机——去除包裹的引号或反引号，去掉末尾的 `.`/`,`/`;`，用 `urlparse` 去掉 scheme/userinfo/**端口**/path，并转为小写。若原始规则带有端口或路径，则追加警告 `f"scope rule {raw!r} widened to host {host!r} (scope is per-host)"`。在 `__init__` 中让 `in_scope` 和 `out_of_scope` 都经过 `_normalize_rule`（在现有空值过滤之后）。在 `_scope_from_md` 中，将 `_rule_from_token(pat)` 调用替换为 `pat`（规范化现已在 `__init__` 中进行），并删除 `_rule_from_token`。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：通过。

- [ ] **步骤 5：运行范围套件 + 自检。** 运行：`python3 -m unittest discover -s engine -p 'test_scope*' -v && python3 engine/scope.py --selftest` 预期：全部通过（现有 scope.md/malformed/regex 测试不受影响）。

- [ ] **步骤 6：提交** `fix(scope): normalize every rule source to host; add Scope.warnings`。

### 任务 2：在 `_match` 中支持 IPv6 的 CIDR 匹配

**文件：**

- 修改：`engine/scope.py`（`_match`）
- 测试：`engine/test_scope_rule_normalization.py`（扩展）

**接口：**

- 消费：`_normalize_rule`（Task 1）保持 CIDR 规则完整。

- [ ] **步骤 1：编写失败测试。** `Scope(in_scope=["2001:db8::/32"])` → `in_scope_host("https://[2001:db8::1]/") is True`。`Scope(in_scope=["10.0.0.0/8"])` → `in_scope_host("https://[2001:db8::1]/") is False`（IPv4 规则、IPv6 主机，不抛异常）。`Scope(in_scope=["2001:db8::/32"])` → `in_scope_host("https://10.1.2.3/") is False`（IPv6 规则、IPv4 主机）。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：失败（未识别 IPv6 CIDR——当前 `isdigit()` 检查排除了冒号）。

- [ ] **步骤 3：实现。** 在 `_match` 中，将 `"/" in p and p.replace(".","").replace("/","").isdigit()` 的 CIDR 分支替换为：在 `try/except ValueError` 内尝试 `net = ipaddress.ip_network(p, strict=False)`；成功时在嵌套的 `try/except ValueError` 内返回 `ipaddress.ip_address(host) in net`（IP 族不匹配或非 IP 主机 → `False`，绝不抛出异常）。保持顺序，使不是网络的裸域名仍落入主机后缀匹配。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：通过。

- [ ] **步骤 5：自检 + 范围套件。** 运行：`python3 engine/scope.py --selftest && python3 -m unittest discover -s engine -p 'test_scope*'` 预期：通过（现有 IPv4 CIDR 用例不受影响）。

- [ ] **步骤 6：提交** `fix(scope): recognize IPv6 CIDR rules via ipaddress`。

### 任务 3：对无效的范围外正则软失败

**文件：**

- 修改：`engine/scope.py`（`Scope.__init__`）
- 测试：`engine/test_scope_rule_normalization.py`（扩展）

**接口：**

- 消费：`Scope.warnings`（Task 1）、`_normalize_rule`（Task 1）。

- [ ] **步骤 1：编写失败测试。** (a) `Scope(in_scope=["example.com"], out_of_scope=["re:(unclosed"])` 构造时不抛异常，记录一条提及 `invalid` 和 `re:(unclosed` 的警告，且运行继续——`in_scope_host("https://example.com/") is True`。(b) *有效*的拒绝正则仍可用：`Scope(in_scope=["example.com"], out_of_scope=["re:^admin\\.example\\.com$"])` → `in_scope_host("https://admin.example.com/") is False`。(c) 无效规则的剩余字面量被当作主机规则处理：断言该 `re:` 规则已被替换（`out_of_scope` 中不再存在 `re:` 前缀条目）。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：失败（未记录警告；`re:` 规则被原样保留且静默地不匹配任何内容）。

- [ ] **步骤 3：实现。** 在 `__init__` 中，规范化之后，预编译每条以 `re:` 开头的 `out_of_scope` 规则。遇到 `re.error` 时，追加警告 `f"out-of-scope regex {rule!r} is invalid: {err} — treating as a literal host rule; fix it to restore regex matching"`，然后用 `_normalize_rule(rule[3:])` 替换该条目。范围内无效正则的行为保持原样（它已在 `_match` 内失败关闭；如代价小也可在那里添加警告，但不得改变其匹配结果）。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：通过。

- [ ] **步骤 5：自检。** 运行：`python3 engine/scope.py --selftest` 预期：通过。

- [ ] **步骤 6：提交** `fix(scope): soft-fail an invalid out-of-scope regex (warn, treat as host)`。

### 任务 4：标题起始/结束检测 + 侦察提示 + 脚手架副本

**文件：**

- 修改：`engine/scope.py`（`_scope_from_md`）、`scripts/hunt.sh`、`scripts/hunt.ps1`
- 测试：`engine/test_scope_md_rules.py`（扩展——文件已存在）

**接口：**

- 消费：`Scope.warnings`（Task 1）。
- 产出：`scope.py` 中的 `_section_of(label: str) -> "in" | "out" | None` 辅助函数。

- [ ] **步骤 1：编写失败测试**，位于 `engine/test_scope_md_rules.py`。构造一个 `scope.md`，其唯一类似范围的标题是 `## Recon-seeded live hosts (from cbh manifest — VERIFY in-scope before testing)`，带列表项 `- jira.example.com` 和 `- legacy.example.com`，另有一个仅列出 `app.example.com` 的真实 `## In scope` 章节。断言 `_scope_from_md(path).in_scope_host("https://jira.example.com/") is False` 且 `... app.example.com ... is True`，并且有一条警告指明侦察标题 + 计数 `2`。添加断言：`## In-Scope Assets`、`## **Out of scope:**`、`## Assets in scope`、`### In scope (web)` 仍能开启其章节，而仅在句中以 scope 提及的标题会关闭当前章节。添加一个测试，从 `scripts/hunt.sh` 读取追加的标题字符串，并断言它不包含 `in-scope`/`in scope` 子串。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_scope_md_rules -v` 预期：失败（侦察主机仍返回范围内；脚手架标题仍包含 "in-scope"）。

- [ ] **步骤 3：实现。** 添加 `_section_of(label)`：去除前导 `#`、包裹的粗体 `**`/反引号、末尾的 `:` 和末尾的 ` (…)` 括号内容，转小写，trim。若其以 `in scope`/`in-scope` 开头或结尾则返回 `"in"`，以 `out of scope`/`out-of-scope` 开头或结尾则返回 `"out"`，否则返回 `None`。在 `_scope_from_md` 中，对标题行计算 `sec = _section_of(...)`；非 None 时设置 `section = sec`；当为 `None` 且 `hashes <= 2` 时关闭（`section = None`）；更深的标题保持章节。当标题提及范围短语但 `_section_of` 返回 `None`（句中）时，记住其标签并统计其后的列表项；解析后，若曾见到任何此类列表项，则追加警告 `f"{n} recon-seeded host(s) found under {label!r} — add them to '## In scope' to test them."`。将 `scripts/hunt.sh`（约第 273 行）和 `scripts/hunt.ps1`（约第 281 行）的标题更新为 `## Recon-seeded live hosts (from cbh manifest — UNVERIFIED; add to '## In scope' before testing)`；保持 `hunt.ps1` 为 ASCII（使用 `-` 而非 `—`）。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_scope_md_rules -v` 预期：通过。

- [ ] **步骤 5：ASCII + 标识符守卫。** 运行：`python3 -c "print(open('scripts/hunt.ps1','rb').read().isascii())" && python3 scripts/scan_identifiers.py` 预期：`True` 然后 0 匹配。

- [ ] **步骤 6：提交** `fix(scope): open a section only on a start/end scope heading; hint recon hosts`。

### 任务 5：在 CLI 和引擎中暴露 `Scope.warnings`

**文件：**

- 修改：`engine/scope.py`（`_main`）、`engine/engine.py`（在 `Scope.load` 之后）
- 测试：`engine/test_scope_rule_normalization.py`（扩展——CLI stderr）

**接口：**

- 消费：`Scope.warnings`（Task 1）。

- [ ] **步骤 1：编写失败测试。** 在子进程中调用 `scope.py`，参数为 `--out-of-scope 're:(bad'` `--in-scope example.com example.com`，断言无效正则警告文本出现在 **stderr**（而非 stdout，以便 `--json` 风格的 stdout 消费者保持干净），且退出码不变（0，主机在范围内）。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：失败（stderr 无任何输出）。

- [ ] **步骤 3：实现。** 在 `_main` 中，从任意来源构建出 `scope` 之后，在逐目标判定之前将每条 `scope.warnings` 行打印到 `sys.stderr`。在 `engine.py` 中，紧接 `self.scope = Scope.load(scope_path)`（约第 55 行）之后，输出 `for w in self.scope.warnings: self.eng.log(f"scope: ⚠ {w}")`（为前向兼容用 `getattr(self.scope, "warnings", [])` 守卫）。保持 stdout 判定逐字节不变。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_scope_rule_normalization -v` 预期：通过。

- [ ] **步骤 5：引擎 mock 运行。** 运行：`python3 engine/engine.py --scope engine/engagement.example.json --mock` 预期：退出码 0，无 traceback。

- [ ] **步骤 6：提交** `fix(scope): surface scope warnings on stderr and in the engine log`。

### 任务 6：单跳、受范围门控的侦察重定向

**文件：**

- 修改：`engine/recon.py`（`_get` 两个后端、`_probe`、`spa_recon`、`platform_recon`、`openapi_recon`、`prune_inert_params`）
- 修改：`engine/test_openapi_readonly.py`（重指向重定向补丁）
- 测试：`engine/test_recon_redirect_scope.py`（新建）

**接口：**

- 消费：`scope.in_scope_host`（现有）。
- 产出：`_follow(url, allow, timeout)` 辅助函数；`_get(url, timeout=20, allow=None)` 和 `_probe(url, timeout=12, allow=None)` 新增可选谓词。

- [ ] **步骤 1：编写失败测试**，位于 `engine/test_recon_redirect_scope.py`，使用伪造传输（monkeypatch 模块 opener / `_probe`），将范围内种子映射到 `Location` 为**跨主机** URL 的 `302`。断言：(a) 带 `Scope(in_scope=["example.com"])` 的 `spa_recon` 绝不获取 `evil.com/robots.txt`（跨主机落地页不被采纳为 `base`）；(b) **同主机** `302`（`http://app.example.com/` → `https://app.example.com/home`）*会*被跟随；(c) `auth_enforcement_sweep` 在 Task 7 中覆盖，不在此处。包含一个针对 stdlib 后端的真实回环测试和一个针对 `curl` 后端的测试（`unittest.skipUnless(shutil.which("curl"))`）。测试必须在有和无 `requests` 时都通过。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_recon_redirect_scope -v` 预期：失败（跨主机 robots.txt 被获取；重定向被无条件跟随）。

- [ ] **步骤 3：实现。** 添加 `_follow(url, allow, timeout)`：每次发出一个不跟随重定向的请求（requests：`allow_redirects=False`；stdlib：不带 `HTTPRedirectHandler` 的 `urllib.request.OpenerDirector`，模块级 `_OPENER`；curl：去掉 `-L`），最多遍历 `MAX_REDIRECTS = 5` 跳，仅当 `allow is None or allow(next_url)` 时跟随 `3xx` 的 `Location`；返回范围内到达的最后一个响应。将 `_get` 两个后端和 `_probe` 都经由它路由；添加可选 `allow=` 参数（默认 `None` = 除第一跳自身主机的链之外不跟随任何内容——安全默认）。在 `spa_recon` 中，`_get(seed, allow=scope.in_scope_host)` 之后，在推导 `base`/获取 robots+sitemap 前重新检查 `scope.in_scope_host(final)`；向 JS 和 robots/sitemap 的 `_get` 调用传入 `allow=scope.in_scope_host`。在 `platform_recon`/`openapi_recon` 中，对不满足 `scope.in_scope_host` 的种子 `continue`，并向其 `_probe` 调用传入 `allow=scope.in_scope_host`；`prune_inert_params` 若已有谓词则原样透传（保持其当前签名；仅当范围已可用时才传入——否则让 prune 不跟随任何内容）。在 `engine/test_openapi_readonly.py` 中，将 `patch("urllib.request.urlopen", ...)` 重指向为 patch 新的 `recon._OPENER.open`（断言不变）。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_recon_redirect_scope engine.test_openapi_readonly -v` 预期：通过。

- [ ] **步骤 5：完整引擎套件。** 运行：`python3 -m unittest discover -s engine` 预期：通过（其他地方无重定向回归）。

- [ ] **步骤 6：提交** `fix(engine): follow recon redirects one hop at a time, inside scope`。

### 任务 7：认证执行扫描停止跟随重定向

**文件：**

- 修改：`engine/recon.py`（`auth_enforcement_sweep`）
- 测试：`engine/test_recon_redirect_scope.py`（扩展）

**接口：**

- 消费：`_OPENER` / 不跟随重定向的 opener（Task 6）。

- [ ] **步骤 1：编写失败测试。** 一个声明需认证的 GET 操作，其处理程序响应 `302 → /login`（登录页返回 `200`）。断言扫描**不**添加 `auth-bypass` 项（到登录页的重定向*正是*执行）且不请求 `Location` 目标。

- [ ] **步骤 2：运行，确认失败。** 运行：`python3 -m unittest engine.test_recon_redirect_scope -v` 预期：失败（当前 `urlopen` 跟随 302，将登录页的 200 评为 "not enforced"）。

- [ ] **步骤 3：实现。** 将 `auth_enforcement_sweep` 中的 `urllib.request.urlopen(req, ...)` 调用替换为 Task 6 的不跟随重定向 opener，使 `3xx` 被按其自身评级（`code` 保持 `30x`，不在 `(200,201,202,204,422)` "reached handler" 集合中）。无其他逻辑变更。

- [ ] **步骤 4：运行，确认通过。** 运行：`python3 -m unittest engine.test_recon_redirect_scope -v` 预期：通过。

- [ ] **步骤 5：完整引擎 + 测试 + 运行时门禁。** 运行：`python3 -m unittest discover -s engine && python3 -m unittest discover -s tests && python3 scripts/scan_identifiers.py && python3 scripts/check_doc_counts.py` 预期：全部通过 / 0 匹配 / 0 错误。

- [ ] **步骤 6：提交** `fix(engine): auth sweep grades a 3xx as enforcement, never chases Location`。在同一提交中于 `CHANGELOG.md` 的 **Fixed** 下添加条目，涵盖 scope.py 和 recon.py 两项修复。

---

## 自审说明

- **规格覆盖：** #182 → 任务 1–3 + 5；#198 → 任务 4；#181 → 任务 6–7。全部五项设计变更均已映射。
- **类型一致性：** `_normalize_rule`（T1）被 T2/T3 使用；`Scope.warnings`（T1）被 T3/T4/T5 消费；`_OPENER`/`_follow`（T6）被 T7 消费。无命名漂移。
- **审查重点：** 五条中每一条都有对应任务的测试（T3、T1、T2、T6、T4）。
- **篇幅：** 计划包含签名、测试断言和确切的文件/行目标；未转录函数体。设计文档包含散文式理由。
