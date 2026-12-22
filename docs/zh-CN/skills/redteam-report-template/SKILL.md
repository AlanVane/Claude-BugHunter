---
name: redteam-report-template
description: Client-facing red-team deliverable format — codifies the Subject / Observations / Description / Impact / Recommendation / PoC structure used for external red-team engagements (not bug-bounty platform reports). Different audience, different tone, different cadence. Built from an authorized engagement deliverable where 14 findings were packaged into a 52KB MD + 2.2MB DOCX with 16 embedded screenshots. Use when the engagement is "external red team for an enterprise client" (not H1/Bugcrowd/Intigriti), when generating the final report, when the client has specified a custom report format, or when packaging findings into DOCX/PDF.
sources: authorized-engagement-deliverable, enterprise-redteam-report-conventions
report_count: 1
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/redteam-report-template/SKILL.md](../../../../skills/redteam-report-template/SKILL.md)

## 何时使用

将本技能用于**客户交付物**报告：

- 有签署 SOW 的外部红队评估
- 发给 CISO / IT 安全团队（而非研判员）的渗透测试报告
- 将被技术和非技术利益相关者共同审查的发现
- 需要 DOCX/PDF 输出的报告（不只是 markdown / 平台 UI）

不要用于：

- 漏洞赏金平台提交（改用 `report-writing` / `bugcrowd-reporting`）
- 快速 PoC 备忘录
- 内部团队写作

---

## 每个发现的 6 段格式

这是每个发现遵循的规范结构：

```markdown
## Finding F##: <descriptive title>

**Severity:** Critical / High / Medium / Low / Informational
**Status:** Confirmed / Patched mid-engagement / Suspected (1 signal)
**CVSS 3.1:** <score> (<vector>)
**Affected Asset:** <URL / IP / app name>

### 1. Subject
<One-line statement of the issue. Plain English, no jargon.>

### 2. Observations
<Bulleted list of what was observed during testing. Concrete facts only — no interpretation yet.>
- <Observation 1>
- <Observation 2>
- ...

### 3. Description
<Technical explanation of the vulnerability. 2-4 paragraphs. Reader should understand WHY the observations indicate a vulnerability, what the underlying flaw is.>

### 4. Impact
<What an attacker could achieve. Concrete attacker outcomes, NOT generic CIA triad statements. Tie to the client's business — money, data, reputation, regulatory exposure.>

### 5. Recommendation
<Specific, actionable remediation. Vendor patch, configuration change, code-level fix. Avoid "implement security best practices" — say what specifically.>

### 6. Proof of Concept (PoC)
<Steps to reproduce, numbered. Include the exact HTTP requests, payloads, tools used.>

**Step 1:** <action>
```http
<full HTTP request or curl one-liner>
```

**Step 2:** <action>
```
<response excerpt>
```

**Screenshot:**
![F##_descriptive_name](screenshots/F##_descriptive_name.png)
```

---

## 严重性与状态规范

### 严重性表（面向客户 — 不同于仅看 CVSS）

| 严重性 | 业务定义 | CVSS 大致范围 |
|---|---|---|
| Critical | 无前置条件即导致直接收入/数据损失 | 9.0-10.0 |
| High | 有限前置条件下完整账户/系统接管 | 7.0-8.9 |
| Medium | 重大数据暴露或部分失陷 | 4.0-6.9 |
| Low | 利用路径有限的信息泄露 | 0.1-3.9 |
| Informational | 卫生类发现项，无即时可利用性 | N/A |

### Status 字段（红队专用）

这是区分红队交付物与漏洞赏金报告的关键字段。取以下值之一：

- **Confirmed** — 多次复现，且有完整 PoC
- **Confirmed; patched mid-engagement** — 曾可复现，客户在测试窗口期内完成修补（仍然提交该发现项 — 见 `mid-engagement-ir-detection`）
- **Confirmed; partially reproducible** — 可利用但需要特定条件
- **Suspected (1 signal)** — 单一指标，未确认（很少见 — 通常丢弃）
- **Out-of-band** — 来自被动侦察的发现，未主动测试

---

## 要避免的错误（来自授权评估）

### 1. 不要撤回停止复现的发现
如果某个发现已确认、随后不再生效，这几乎总是客户打了补丁，而不是发现本身有误。正确做法是标注 "Confirmed; patched mid-engagement"，并用时间戳说明它何时失效。见 `mid-engagement-ir-detection`。

### 2. 不要在 Impact 段含糊其辞
坏："攻击者可能有可能能够访问用户数据，这可能导致……"
好："攻击者可以读取任意用户的个人资料数据。已在测试用户 `victim@target.com` 上于 14:22 IST 复现。"

### 3. 不要用通用 CIA 话术写影响
坏："客户数据的机密性和完整性受损"
好："可读取 247,000 条客户记录，包括 PAN 卡、地址、GST 号码。印度 DPDPA 第 33 条要求 72 小时内向 DPB 披露数据泄露。"

### 4. 不要把每条侦察笔记都列为发现
侦察记录（发现的子域名、开放的端口、识别出的技术栈）应放在单独的 **侦察 / 攻击面** 附录中，而不是发现列表里。一个发现必须有攻击者可达成的影响结果。

### 5. 不要把 PoC 埋没
每个发现都必须有可复现步骤。PoC 段是向持怀疑态度的读者证明该发现的依据。如果你无法清晰地写出 PoC，这个发现很可能还没准备好交付。

---

## 文档级结构

```
1. Executive Summary (1 page, non-technical)
   - Engagement overview (dates, scope)
   - Risk posture summary (heat-map: <X critical, Y high, Z medium...>)
   - Top 3 strategic recommendations
   - Comparison to industry baseline (optional)

2. Engagement Details
   - Scope (in-scope, out-of-scope, exclusions)
   - Methodology (recon → exploit → reporting; or align with PTES / OSSTMM)
   - Tools used
   - Timeline (start / end / key milestones)
   - Team

3. Risk Summary Table
   | F# | Title | Severity | Status |
   |----|-------|----------|--------|
   | F01 | ... | Critical | Confirmed |
   ...

4. Findings (one per ## section, in severity order — Critical first)

5. Attack Surface / Recon Appendix
   - Subdomains discovered
   - Open ports / services
   - Technology fingerprints
   - APKs found
   - Credentials in breach corpora (count + sample only — redact)
   - Identity-fabric map (IdP, MFA posture)

6. Indicators of Compromise (IoCs)
   - Source IPs used during testing (so SOC can correlate)
   - User-Agent strings
   - Test accounts created
   - Files uploaded (with cleanup status)

7. Cleanup Statement
   - Confirmation that all test artifacts (accounts, uploads, persistence) were removed
   - Outstanding cleanup items requiring client action

8. Appendices (raw output, screenshots index, full target list)
```

---

## DOCX 生成流水线（markdown → 带嵌入图片的 docx）

```bash
# Prerequisite: pandoc installed
brew install pandoc

# Convert
pandoc REPORT_FINAL.md \
  -o REPORT_FINAL.docx \
  --resource-path=engagement_log/poc \
  --reference-doc=~/.claude/skills/redteam-report-template/templates/reference.docx \
  --toc \
  --toc-depth=2 \
  --highlight-style=tango

# Verify image count
python3 -c "
from docx import Document
d = Document('REPORT_FINAL.docx')
imgs = [r for r in d.part.rels.values() if 'image' in r.target_ref]
print(f'Embedded images: {len(imgs)}')
print(f'Paragraphs: {len(d.paragraphs)}')
print(f'Headings: {sum(1 for p in d.paragraphs if p.style.name.startswith(\"Heading\"))}')
"
```

### 图片文件名约定

```
screenshots/F<NN>_<descriptive>.png

Examples:
F01_locked_accounts.png
F02a_saml_landing.png
F02b_saml_ca_block_page.png
F03_sqli_timing_chart.png
F15_saml_metadata.png
```

变体加字母后缀（F02a、F02b）。发现编号始终补零。

---

## 写作语气 — 面向客户交付物

| 段 | 语气 |
|---|---|
| Subject | 平实语言，无行话，1 行 |
| Observations | 要点式事实，过去时（"观察到……"） |
| Description | 技术性但易懂；假设读者是 CISO |
| Impact | 翻译为业务语言；关联收入/监管 |
| Recommendation | 祈使、具体、可操作 |
| PoC | 操作者级技术；可复制粘贴 |

**始终：**
- 观察使用过去时（"端点返回了 200 状态码"）
- 缺陷描述使用现在时（"应用未验证……"）
- 建议使用祈使句（"在……之前应用补丁……"）
- 对复现步骤编号；绝不用"首先……然后……还有……"

**绝不：**
- "Could potentially" — 证明它或丢弃它
- "It might be possible" — 同上
- "We recommend implementing security best practices" — 具体说明是哪一项
- "The application is vulnerable to..." 而不说明具体是什么

---

## 受众转换 — 同一发现，不同表述

示例：APK 中硬编码 JWT

| 段 | 技术表述 | CISO 表述 | 董事会表述 |
|---|---|---|---|
| Impact | "从 APK 提取的 JWT 签名密钥可伪造管理员令牌" | "任何拥有面向客户移动应用的人都能读取任意客户的发票" | "我们移动应用中泄露的秘密让攻击者可冒充用户" |

同一发现的 Impact 段应覆盖两端 — 从业务结果开始，再深入技术细节。

---

## 有时被错误排除的发现

红队交付物应包含 — 不只是漏洞赏金可付款漏洞：

- **有助于攻击映射的信息泄露**（CodeIgniter 调试工具栏泄露路由、设备上的版本横幅）— Medium
- **用户枚举**（Microsoft OneDrive 302 vs 404 差异）— Medium
- **既有安全状态观察**（247 个账户已被外部攻击者锁定；弱密码策略）— Informational，具利益相关者相关性
- **防御性观察**（SOC 在 30 分钟内修补了我们的 SQLi — 有效检测的证据）— Informational/正面
- **姐妹应用模式问题**（相同代码模板跨 7 个应用）— Medium（影响范围倍增）

漏洞赏金会拒绝其中大多数。红队交付物接纳它们 — 客户付费评估就是为了知情。

---

## 评估中途需记录的事件

除发现本身外，交付物还应包括：

- 检测到的 SOC 响应（防御生效时的时间戳）
- 并发外部攻击者活动（若观察到）
- 客户在评估期间修补的发现（附修补前 PoC 作为证据）
- 工具故障（例如 MCP 超时、CAPTCHA 无法解决）— 这些影响哪些可测试/不可测试

每项都为客户提供关于其现实检测能力的上下文，这通常比发现本身更重要。

---

## 模板库（放置固定文本的位置）

在以下位置维护可复用样板：
```
~/.claude/skills/redteam-report-template/templates/
    executive_summary.md      # Reusable exec summary skeleton
    methodology.md            # Standard methodology section
    cleanup_statement.md      # Standard cleanup language
    reference.docx            # Pandoc style template (fonts, headings, colors)
    cover.docx                # Cover page template
```

不要每次评估从头写；克隆并定制。

---

## 交付前质量检查

交付前清单：

- [ ] 每个发现都填满全部 6 段（无 "TBD"）
- [ ] 每个发现至少有一张截图或 HTTP 级证据
- [ ] 每个 PoC 包含客户 PII 脱敏（遮蔽邮箱、电话号码、ID）
- [ ] 每张截图都在 MD 中以可解析的相对路径引用
- [ ] DOCX 渲染检查 — 图片数量匹配 MD 引用数量
- [ ] 严重性排序：Critical 发现在前，然后 High，等等
- [ ] 执行摘要更新以匹配最终发现（数量、主题）
- [ ] 清理声明明确说明创建了什么、移除了什么
- [ ] IoC 段使 SOC 能重建他们看到的内容
- [ ] 拼写检查（尤其是客户公司名、产品名）
- [ ] 所有工具版本记录在方法论中
- [ ] 每个发现的 Status 字段正确设置（尤其是 patched-mid-engagement）

---

## 通往相邻技能的桥梁

- `report-writing` — 漏洞赏金平台报告（不同格式、不同受众）
- `redteam-mindset` — 决定何种发现值得提交
- `mid-engagement-ir-detection` — 决定 "patched mid-engagement" 状态模式
- `evidence-hygiene` — 决定截图脱敏纪律
- `m365-entra-attack`、`enterprise-vpn-attack` 等 — 各自提供针对其攻击面的发现模板

---

## 反模式

- **不要**为 3 个发现写 50 页报告 — 按页填充会侵蚀可信度
- **不要**对所有内容使用相同严重性 — 校准
- **不要**将 OWASP top-10 样板复制粘贴到 Description 段
- **不要**包含没有 PoC 的发现 — 它们读起来像推测
- **不要**跳过 Recommendation 段的具体性 — "修补和审查"没有帮助
- **不要**不加思考地将漏洞赏金 CVSS 评分与红队严重性混用 — 上下文不同（例如，CVSS 意义上的 Medium 对客户可能为 Critical，如果它触及受监管数据集）

---

## 真实评估指标（授权评估）

用于校准：
- 交付 14 个发现（2 Critical、4 High、5 Medium、3 Low/Info）
- 嵌入 18 张截图
- 52,737 字节 markdown / 2,262,484 字节 DOCX
- DOCX 中 414 段落、123 标题
- 16 张内联图片（2 张在仅 MD 的边缘情况中内联）
- 交付时间：评估结束后约 6 小时出初稿

这些数字对于中型企业为期 1 周的外部红队评估是典型的。对于短测试按比例缩小，对于完整紫队演练按比例放大。

---

## 相关技能与链

- **`triage-validation`** — 本模板接收已经通过 7-Question Gate 的发现。评估流程：每个发现先走 `triage-validation` → 只有已验证的发现 → `redteam-report-template` 打包。跳过研判会产生一个充斥信息噪音的交付物，侵蚀客户信任。
- **`evidence-hygiene`** — 嵌入 16 张截图的 DOCX 只有在整个评估中系统捕获证据时才成立。评估流程：会话开始时执行 `evidence-hygiene` 纪律 → 带时间戳、组织好的截图文件夹 → `redteam-report-template` 消费该文件夹来填充 Evidence 块。
- **`redteam-mindset`** — Subject / Observations / Description / Impact / Recommendation / PoC 结构假设操作者已经像红队成员一样思考（影响优先、爆炸半径表述）。评估流程：评估开始时加载 `redteam-mindset` → 发现带着红队表述收集 → `redteam-report-template` 产出交付物而无需重写每个 Impact 段。
- **`mid-engagement-ir-detection`** — 防御动作发现（SOC 在测试中途修补、部署新 IPS 规则、外部攻击者触发的账户锁定）在红队交付物中是一等发现。评估流程：`mid-engagement-ir-detection` 捕获行为变化事件 → 每个都成为交付物中自己的 Subject，表述为"客户能力观察"而非"我们错过的漏洞"。
- **`report-writing`** + **`bugcrowd-reporting`** — 漏洞赏金平台报告使用不同的结构（每次提交一个发现、平台特定严重性评分、OOS 条款计数）。评估流程：如果按项目记忆的评估模式是 `bug-bounty` → 改用 `report-writing` / `bugcrowd-reporting`。本模板仅用于外部红队 / 企业客户交付物。
