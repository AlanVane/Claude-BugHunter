> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/superpowers/specs/2026-11-22-scope-hardening-design.md](../../../superpowers/specs/2026-11-22-scope-hardening-design.md)

# 范围加固轮次——设计

**日期：** 2026-11-22
**状态：** 设计，等待批准
**负责人：** 维护者（内部自行完成；社区报告 #182/#198/#181 作为规格与测试来源，并给予署名）

## 意图与原因

`engine/scope.py` 是无人值守引擎的确定性安全闸门（“拒绝优先，默认拒绝”）。三份社区报告各自独立发现它在不同方面**失败开放**——范围外主机被测试。对于一个卖点是“不会触碰未经你授权的内容”的进攻性工具，悄悄放行被封锁主机的闸门是最要紧的那一类缺陷。我们自行负责修复，而不是合并三个相互重叠的 fork：它们的复现表 + 约 29 个测试成为我们的测试规格。

**更柔和的默认行为**是有意为之：闸门必须正确，同时不让使用它的那部分可选用户觉得这是一个护栏繁重的工具。能用醒目警告解决的问题，就不设硬性停止。

## 影响范围（谁受到影响）

仅限**可选启用**的子系统。`engine.py:55` 要求 `--scope <file>`；`/scope` 是显式的；`hunt` 会为漏洞赏金项目评估生成 scope.md 骨架。普通插件/技能用户完全不会触及 scope.py。**本次改动不修改非引擎路径。**

## 目标

- 以常规项目页面语法（scheme、端口、路径、尾随标点、IPv6 CIDR、通配符）书写的范围外规则真正生效。 (#182)
- 侦察注入的主机**不会**被静默提升为范围内。 (#198)
- 侦察 HTTP 获取不会跟随跨出范围的跳转；认证扫描将 `302→/login` 判定为强制实施，而非绕过。 (#181)
- 对正常用户的最终结果是摩擦**更少**：之前粘贴后悄悄失效的规则现在可用了。

## 非目标 / 反目标

- **不**给普通路径增加任何新的强制范围步骤。如果某改动会让首次使用者感到被设闸，它就不属于这里。
- **不做**路径级范围强制（范围是按主机划分；路径级拒绝会扩大为整个主机 + 发出警告）。如有需要可后续跟进。
- **不处理**非规范 IPv4 形式（`http://2130706433/`、`0x7f.1`）。
- **不**改变判定阈值、退出码或自测契约。

## 约束（全局）

- 兼容 Python 3.9（CI 运行 3.9 + 3.12）。
- 每次打开文件都用 UTF-8（读取 `scope.json` 也一样——与 #191 一致）。
- `hunt.ps1` 保持仅 ASCII (#192)。
- 任何地方都不出现客户标识符；示例只用 `example.com` / RFC 3849 `2001:db8::/32`。
- `scripts/scan_identifiers.py`、`check_doc_counts.py`、`lint_skills.py` 保持通过。

## 考虑过的方案

1. **按原样合并三个 fork。** 否决：#182 和 #198 都修改 `scope.py` → 其中一个需要 rebase；安全关键闸门由外部作者贡献；三种测试风格需要协调；维护者希望自己掌控这段代码。
2. **一次内部改动，严格默认**（坏的拒绝正则抛出/退出；侦察主机静默移出范围）。维护者否决：一个真正新增的硬性停止 + 一处静默行为变更，比闸门所需的摩擦更多。
3. **一次内部改动，更柔和的默认。** ← 已选定。正确性相同，但两处粗糙边缘变为醒目警告，而不是硬性停止和静默变更。两个提交，两个文件；#182+#198 合入 `scope.py`，#181 是独立的 `recon.py` 提交。

## 更柔和默认的决策（关键所在）

| 粗糙边缘                               | 严格                         | **选定（柔和）**                                                                                                                                         |
| -------------------------------------- | ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 无法编译的范围外 `re:` 规则            | 抛出 `ValueError`，以 2 退出 | **醒目警告**（stderr + 引擎日志 + `Scope.warnings`），去掉 `re:`，把剩余部分重新接纳为规范化的**字面主机**拒绝规则。运行继续。有效的正则不受影响。       |
| “VERIFY in-scope” 标题下的侦察注入主机 | 静默移出范围                 | 解析器不再在该标题下开启范围内（正确），**并且**输出一行提示：`N recon-seeded host(s) found under '<heading>' — add them to '## In scope' to test them.` |

两者都通过同一个新通道 `Scope.warnings`（list[str]）传递，由 `scope.py`（stderr）和引擎（启动时日志）呈现。没有任何静默；没有任何硬性停止运行。

## 设计——逐文件说明

### `engine/scope.py`（合入 #182 + #198）

**1. `Scope.warnings` 通道。** 添加 `self.warnings: list[str] = []`，在构造/解析期间填充。`scope.py --md`/`--scope-file`/`--in-scope` 在目标判定之前将每条警告打印到 stderr；`engine.py` 在 `Scope.load` 之后立即将其写入 `self.eng.log`。

**2. 单一规范化入口。** `Scope.__init__` 让每条规则——来自 scope.md、scope.json、`--in-scope/--out-of-scope`、osint/recon 辅助函数——都经过 `_normalize_rule(rule) -> str`：

- 保持 `re:`、`*.` 和 CIDR 形式不变（CIDR = 包含 `/` 且能解析为 `ip_network`）；
- 否则归约到主机：去掉 scheme、userinfo、**端口**、路径/查询、包裹的反引号/引号、尾随的 `.`/`,`/`;`，并转为小写。
- 移除仅用于 scope.md 的 `_rule_from_token`（现在这是通用情况）。
- 带端口或路径的规则会被扩大为整个主机，并记录一条警告（`"rule 'admin.example.com/panel' widened to host 'admin.example.com' (scope is per-host)"`）。

**3. `_match` 改用 `ipaddress` 检测 CIDR，而非 isdigit 取巧。** 将 `p.replace(".","").replace("/","").isdigit()` 替换为：尝试 `ipaddress.ip_network(p, strict=False)` → 若能解析，则针对 `ipaddress.ip_address(host)` 做成员测试（防范 `ValueError`；IPv4 网络永不匹配 IPv6 主机，反之亦然）。这让 `2001:db8::/32` 生效。

**4. 对坏的范围外正则是软失败。** 构造时预编译每条范围外 `re:` 规则。遇到 `re.error`：记录一条警告（`"out-of-scope regex 're:(...' is invalid: <err> — treating as a literal host rule; fix it to restore regex matching"`），去掉 `re:` 前缀，并将剩余部分通过 `_normalize_rule` 作为普通主机拒绝规则传入。（范围内坏正则已经警告 + 失败关闭；保留该行为。）

- `ponytail:` 上限——被扭曲的正则若重解释为字面主机，可能几乎不拒绝任何东西；缓解措施是醒目警告，而不是静默扩大范围。

**5. `_scope_from_md` 标题检测——匹配开头/结尾，而非句中。** 仅当标题标签（去掉 `#`、加粗、反引号、尾随冒号及尾随 `(…)` 说明之后）**以** `in scope`/`in-scope`/`out of scope`/`out-of-scope` **开头或结尾**时，才开启一个范围章节。`## In scope`、`## In-Scope Assets`、`## **Out of scope:**`、`## Assets in scope`、`### In scope (web)` 仍会开启；`## Recon-seeded live hosts (… VERIFY in-scope …)` 不会。当在提及范围短语但**未**开启章节的标题下发现列表项时，统计它们并添加侦察提示警告。

**6. 脚手架标题文案。** `scripts/hunt.sh` + `scripts/hunt.ps1`：从追加的标题中去掉 “in-scope” → `## Recon-seeded live hosts (from cbh manifest — UNVERIFIED; add to '## In scope' before testing)`。保护既有文件的是**解析器**修复（既有文件仍带有旧标题）；文案变更则防止新文件再次绊倒按该短语判断的读取器。ps1 保持 ASCII。

### `engine/recon.py`（= #181，独立提交）

**7. 受范围闸门控制的单跳重定向跟随器。** 添加 `_follow(url, allow)`：沿重定向链最多走 `MAX_REDIRECTS = 5` 跳，每一跳仅当 `allow(next_url)` 为真时才继续；返回最后一个范围内的响应。所有三个获取后端（`requests` 配合 `allow_redirects=False`、stdlib 无重定向 opener、`curl` 不带 `-L`）都经由它路由。

- `_get` / `_probe` 增加可选的 `allow=` 谓词；调用方（`spa_recon`、`platform_recon`、`openapi_recon`、`prune_inert_params`）传入 `scope.in_scope_host`。无谓词时不跟随任何重定向（安全默认）。`spa_recon` 在获取 `/robots.txt` + `/sitemap.xml` 之前，对照范围重新检查**最终落点** `base`。
- `platform_recon` / `openapi_recon` 跳过范围外的种子，与 `spa_recon` 一致。
- `auth_enforcement_sweep` 使用无重定向 opener，使 `302→/login` 按自身（强制实施）判定，消除误报，且没有请求追踪 `Location`。
- 范围内的重定向（同主机的 http→https、`/`→`/home`）仍会被跟随——正常目标的覆盖率不变。

## 评审重点（测试必须锁定的事项）

1. 添加软失败路径后，有效的范围外 `re:` 规则仍能匹配（不要在为坏正则降级时破坏好正则）。
2. 带端口/路径的范围内规则会扩大到主机，**并且**仍能匹配其主机（规范化同样适用于范围内规则，而不仅是拒绝规则）。
3. IPv4 CIDR 规则对 IPv6 主机（及反之）→ 不匹配、不崩溃。
4. 同主机重定向仍被跟随（覆盖率），跨主机重定向不被跟随（安全性）——二者在同一测试中验证。
5. 对一个**唯一**类似范围标题是侦察标题的文件调用 `_scope_from_md` → in_scope 为空、默认拒绝成立、提示警告存在。

## 测试规格（他们的复现成为我们的测试）

- `engine/test_scope_rule_normalization.py`——#182 的 8 行表格：端口、scheme、路径、尾随点、尾随逗号、通配符、IPv6 CIDR；再加上**柔和**用例：坏的范围外正则 → 存在警告 + 运行继续 + 剩余部分按字面拒绝；坏的范围内正则 → 警告 + 失败关闭。
- `engine/test_scope_md_rules.py`——#198：旧侦察标题使主机保持范围外；每个脚手架现在写入的确切标题都从脚本中读取并校验；常见标题形式仍开启章节；更深层的子标题保持该章节；句中的范围提及会关闭章节；发出侦察提示警告。
- `engine/test_recon_redirect_scope.py`——#181：伪传输范围断言 + 针对 stdlib 与 curl 后端及认证扫描的回环测试；在安装与未安装 `requests` 时都通过。
- 所有现有的 `scope.py --selftest`、`engine/` 测试套件、`tests/` 测试套件以及 `runtime-tests.yml` 步骤保持通过。

## 留给构建者的内容

- `_normalize_rule` 各剥离操作的精确顺序（地道的 urlparse + str strips）。
- 警告字符串的措辞（保持单行、可操作）。
- `_follow` 放在 `recon.py` 中还是放进一个小辅助函数——由构建者决定，放在同文件也可以。

## 提交

1. `fix(scope): normalize all rule sources, IPv6 CIDR, soft-fail bad deny regex, heading start/end match`——scope.py + hunt.sh/ps1 + tests。由 @fairoz-539（#182）、@udarshmarthala（#198）报告。
2. `fix(engine): one-hop scope-gated recon redirects; auth sweep no-redirect`——recon.py + tests。由 @fairoz-539（#181）报告。

将 #182/#198/#181 关闭，回复“fixed in `<sha>`, thanks for the repro + tests.”
