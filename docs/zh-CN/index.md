> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/index.md](../index.md)

<!-- 首页由 docs/_layouts/home.html 渲染（定制首屏）。
     下方内容仅作为无 JS / 爬虫回退展示。 -->

# claude-bughunter

{: .fs-9 }

一个即插即用的 [Claude Code 技能](https://docs.claude.com/en/docs/claude-code/skills)
技能包，让 Claude 像资深漏洞挖掘研究人员或红队操作者一样工作：它掌握相关技术、
利用链模板、VRT 映射、平台 CVE 利用链和证据规范，并且始终保持在授权范围内。
{: .fs-6 .fw-300 }

[开始使用](#quickstart){: .btn .btn-primary .mr-2 }
[浏览技能目录](../skills.html){: .btn }
[在 GitHub 上查看](https://github.com/elementalsouls/Claude-BugHunter){: .btn }

---

## 你将获得

- 涵盖侦察、58 个 Web 应用漏洞类别与框架技能、企业平台攻击、红队技艺和报告
  的 **87 个技能**：全部**按主题自动加载**，无需按名称调用。
- **681 个已公开披露报告模式**，策展自公开的 HackerOne 报告：其中 633 个现已逐条引用且可审计。
- **企业攻击矩阵**：M365/Entra、Okta、SharePoint、vCenter、SSL-VPN、
  Android APK、供应链，包含当前 2024 至 2026 年的 CVE 利用链。
- **报告与验证**：7-Question Gate、VRT 映射、证据规范，
  以及面向客户的红队交付格式。
- **Burp MCP 集成**和评估项目文件夹脚手架。

<a id="quickstart"></a>

## 快速开始

```bash
# macOS / Linux — clone and install into ~/.claude/
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter
bash scripts/install.sh
```

```powershell
# Windows (PowerShell)
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter
pwsh ./scripts/install.ps1
```

然后打开 Claude Code，用自然语言描述你正在测试的内容，相关技能会自动加载：

```
> I'm testing acme.com, an in-scope HackerOne target. Start recon and
  rank the attack surface.
```

查看完整的[安装指南](https://github.com/elementalsouls/Claude-BugHunter/blob/main/INSTALL.md)
和[使用指南](https://github.com/elementalsouls/Claude-BugHunter/blob/main/USAGE.md)。

## 保持在范围内

本技能包适用于你**拥有**或**获授权评估**的资产（范围内的漏洞赏金项目、
签署 RoE 的渗透测试、CTF、你自己的靶场）。它内置了在出现歧义时自动触发的
验证闸门。参见[安全政策](https://github.com/elementalsouls/Claude-BugHunter/blob/main/SECURITY.md)。

---

## 赞助方

[ApiSmart](https://www.apismart.ai/) 通过一个 OpenAI 兼容的 API 统一接入领先的
LLM、图像和视频模型。使用一个密钥即可切换模型、简化计费，
并通过自动故障转移提升可靠性。
