> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/osint-methodology/README.md](../../../../skills/osint-methodology/README.md)

# `osint-methodology` 技能

外部红队 OSINT 与漏洞赏金侦察的“如何思考”参考。

| 字段     | 值                                       |
| -------- | ---------------------------------------- |
| 名称     | `osint-methodology`                      |
| 版本     | 2.1                                      |
| 行数     | ~1,700                                   |
| 顶层章节 | 33                                       |
| 子章节   | ~125                                     |
| 配套技能 | [`offensive-osint`](../offensive-osint/) |

## 触发此技能的场景

提示词包含约 55 个触发短语中的任意一个时自动触发。常见的有：

- `external recon`, `external red team`, `bug bounty recon`, `attack surface management`, `ASM`, `perimeter recon`
- `OSINT methodology`, `recon methodology`, `target reconnaissance`, `asset discovery`, `attack path`
- `identity fabric`, `SSO discovery`, `IdP fingerprinting`, `M365 enumeration`
- `phishing infrastructure`, `pretext development`, `bug bounty submission`, `responsible disclosure`
- `client report`, `exec summary`, `risk translation`
- `confidence upgrade`, `time budget`, `engagement profile`, `asset triage`
- `detection-aware probing`, `back-off strategy`, `persona rotation`
- `WAF bypass`, `CDN bypass`, `origin discovery`
- `vulnerability prioritization`, `CVE prioritization`, `EPSS`, `CISA KEV`
- `threat actor investigation`, `attribution`

完整触发列表见 SKILL.md 的 frontmatter。

## 内容概览

完整的逐 § 细目见上级 [README 的“What's inside”表格](../../../../README.md#whats-inside)。

要点：

- **§7 — 5 阶段侦察流水线** + 优先级排序 + 时间预算（1h / 4h / 1d / 1w 配置）
- **§8 — 资产图规范**，包含 29 种类型化资产类型 + 23 种类型化边 + 按资产类型研判
- **§9 — 发现项评分标准**，以示例为锚（CRITICAL → INFO + 升级规则）
- **§11 — 身份织构映射**（Entra、Okta、ADFS、Google、SAML、AWS、M365 深度）
- **§22 — 泄露数据 × 身份关联**（HudsonRock + HIBP + DeHashed + IntelX → SSO_EXPOSURE 发现项）
- **§27 — WAF/CDN 绕过 + 源站发现**（8 种技术）
- **§28 — 漏洞优先级排序**（CVE × EPSS × KEV × Metasploit 评分标准）
- **§29 — 钓鱼基础设施与欺骗话术（pretext）构建**
- **§30 — 漏洞赏金提交模板**（HackerOne、Bugcrowd、Intigriti 等）
- **§31 — 客户交付物模板**（执行摘要 + 风险转化矩阵 + 报告节奏）

## 加载

```bash
# Local Claude Code install
cp SKILL.md ~/.claude/skills/osint-methodology/SKILL.md

# Or attach to a Claude.ai project / Claude API system prompt
# (paste contents of SKILL.md as project knowledge)
```

完整内容位于此 `SKILL.md` 中（若此文件为结构化大纲变体，则位于 `docs/full-skills/osint-methodology.SKILL.full.md` — 同步说明见仓库根目录）。

## 自测

安装后运行 [`INSTALL.md` 第 6 步](../../../../INSTALL.md#step-6--smoke-test) 中的冒烟测试，以验证技能行为。

## 许可证

MIT — 见 [LICENSE](../../../../LICENSE)。
