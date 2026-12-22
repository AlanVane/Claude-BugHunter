---
name: report
description: "Write a submission-ready bug bounty report. Generates H1/Bugcrowd/Intigriti/Immunefi format with CVSS 3.1 score, proof of concept, impact statement, and remediation. Run /validate first. Usage: /report"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/report.md](../../../commands/report.md)

# /report

生成可直接提交的漏洞赏金报告。

## 前置条件

先运行 `/validate`。运行本命令之前所有 4 个闸门都必须通过。

绝不要在验证之前编写报告。N/A 提交会损害你的有效率。

## 用法

```
/report
```

在提示时提供：

- 平台（HackerOne / Bugcrowd / Intigriti / Immunefi）
- 漏洞类别
- 受影响的端点
- 你的两个测试账号及其 ID
- 展示该漏洞的确切 HTTP 请求
- 展示影响的确切响应
- 技术栈（用于 CVSS 和修复建议）

## 生成的内容

1. 遵循以下公式的标题：`[Bug Class] in [Endpoint] allows [actor] to [impact]`
2. 摘要段落（影响优先，不使用“could potentially”）
3. 漏洞详情，包含 CVSS 3.1 分数和向量字符串
4. 复现步骤，附可复制粘贴的 HTTP 请求
5. 带量化的影响陈述
6. 建议修复（1-2 句话，具体明确）
7. 支撑材料部分

## 平台选择

### HackerOne 格式

- Markdown 章节：Summary、Vulnerability Details、Steps to Reproduce、Impact、Recommended Fix
- 包含 CVSS 3.1 分数 + 向量字符串
- 包含两个测试账号的设置说明
- 保持在 600 字以内

### Bugcrowd 格式

- 带 VRT 分类的标题：`[VRT Category] > [Subcategory] > P[1-4]`
- Expected vs Actual Behavior 章节
- 引用 Bugcrowd VRT 的 Severity Justification 章节

### Intigriti 格式

- CVSS 分数醒目地置于顶部
- 清晰的复现步骤
- 聚焦业务影响

### Immunefi 格式（Web3）

- Solidity 代码中的根本原因
- 包含 Foundry PoC 测试
- 以 $ 金额量化的经济影响
- 对比证据（同样的检查存在于别处，但此处缺失）

## 写作规则

1. **绝不使用：** “could potentially”、“may allow”、“might be possible”
2. **始终证明：** 展示实际数据/操作，而不只是 “200 OK”
3. **影响优先：** 第 1 句 = 攻击者获得什么，而非漏洞是什么
4. **量化：** 影响多少用户、什么数据类型、多少 $ 金额
5. **简短：** 研判人员只会快速浏览。少于 600 字。
6. **面向人：** 写给一个人，而不是一个系统

## CVSS 3.1 计算指南

常见模式：

```
IDOR read PII (any user, auth needed):
→ AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = 6.5 Medium

Auth bypass → admin (no auth):
→ AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 Critical

SSRF → cloud metadata:
→ AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N = 9.1 Critical

Stored XSS (any user, scope changed):
→ AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N = 8.2 High
```

## 升级措辞

当奖金被降级时使用：

```
"This requires only a free account — no special privileges."
"The exposed data includes [PII type], subject to GDPR/CCPA requirements."
"An attacker can automate this — all [N] records in [X] minutes with a simple loop."
"This is exploitable externally without any internal network access."
"The impact is equivalent to a full data breach of [feature/data type]."
```

## 提交前的最终检查清单

```
[ ] Title follows formula
[ ] First sentence states exact impact
[ ] HTTP request is copy-pasteable
[ ] Response showing impact included
[ ] Two accounts used (not self-testing)
[ ] CVSS calculated and included
[ ] Fix: 1-2 sentences
[ ] No typos in endpoint/param names
[ ] Under 600 words
[ ] Severity matches impact (no overclaiming)
[ ] NEVER used "could potentially"
```
