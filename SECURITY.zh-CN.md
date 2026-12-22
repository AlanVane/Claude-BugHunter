> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[SECURITY.md](SECURITY.md)

# 安全政策

## 范围与授权使用立场

`claude-bughunter` 是一个知识技能包。它包含源自公开披露的漏洞赏金报告和授权评估项目的方法论、payload、绕过表、检测模式和报告模板。

这些技能旨在用于你**拥有**或已获得**书面授权进行评估**的资产：

- 资产明确在范围内的漏洞赏金项目（HackerOne、Bugcrowd、Intigriti、Immunefi、YesWeHack 等）
- 已签署 RoE（规则约定）的授权渗透测试评估项目
- 夺旗赛（CTF）竞赛
- 你自己的基础设施
- 针对合成 / 实验环境目标的安全研究

这些技能包含在出现歧义时自动触发的验证闸门：

- `triage-validation` 的 7-Question Gate：Q3 明确询问资产是否在范围内；Q2 询问影响是否在该项目可接受影响列表中
- `bugcrowd-reporting` 的研究人员侧卫生规范：Bugcrowdninja 邮箱别名、账户状态恢复、友好测试者姿态（向反欺诈团队表明这是授权测试）
- `evidence-hygiene` 的脱敏协议：即便影响跨越租户，也同时保护你自己账户的密钥和其他用户的 PII

## 本技能包明确排除的内容

本技能包**不**包含、也**不**针对以下用途：

- 将 0-day 漏洞利用武器化以攻击未授权目标
- 后渗透（post-exploitation）工具、持久化机制或横向移动技术
- 恶意软件开发、命令与控制（C2）框架或隐蔽规避指导
- 面向大规模目标的基础设施或未经授权的大规模扫描
- 对无关联上游项目的供应链破坏
- 撞库（credential stuffing）、账户接管自动化，或针对你未获授权测试的系统的欺诈行为
- 任何违反《计算机欺诈与滥用法》（CFAA）、英国《计算机滥用法》、印度《信息技术法》、《欧盟网络犯罪指令》或你所在司法管辖区等效法律的活动

如果某个发现项需要超出授权范围才能证明影响，本技能包的验证闸门默认给出 **DOWNGRADE** 或 **CHAIN REQUIRED**，而绝不是"进一步利用以证明"。

## 覆盖范围：仅限外部攻击面

按设计，本技能包覆盖**外部攻击面**，即互联网与经过认证的生产系统之间的边界。它**不**覆盖突破边界之后的内部网络攻击。

**按设计属于范围外**（并非空白，而是有意的边界）：

- 内部 Active Directory 攻击（BloodHound、Kerberoasting、ASREProast、DCSync、DCShadow、Pass-the-Hash、Pass-the-Ticket、AD CS 滥用、ntlmrelayx、Responder、mitm6、PetitPotam、PrinterBug）
- C2 框架战术技巧（Cobalt Strike、Sliver、Mythic、Havoc、BRC4）
- 后渗透 / 持久化（LSASS 转储、黄金/白银票据、注册表持久化、计划任务、WMI 事件订阅、COM 劫持、令牌窃取、命名管道仿冒）
- 规避（AMSI 绕过、ETW 修补、Sysmon 感知、AV/EDR 绕过、直接/间接系统调用）
- L2 内部网络协议（LLMNR/NBT-NS 投毒、IPv6 SLAAC 滥用、ARP 欺骗）

理由在于：针对受监控企业网络的内部 AD 攻击具有根本不同的运营风险特征（防御方意识、蓝队检测、特定授权条款下的法律风险）。本技能包中的技能内容和操作者纪律规则是针对外部边界测试校准的，而非用于"城堡内部"的作业。**内部 AD 和后渗透的覆盖可能会在未来的更新中提供；请不要把当前的省略视为可以通过即兴发挥来填补的东西。**

如果你在评估项目中达到域管理员级别的目标，本技能包的外部边界利用链止步于"发现凭据 + 验证访问"，移交至专门的内部红队工具（Impacket、NetExec、CrackMapExec、Rubeus、Certify、BloodHound）有意被排除在本技能包范围之外。

## 验证你安装的内容（供应链信任）

你正在将 87 个 `SKILL.md` 文件以及 shell 和 Python 辅助脚本安装到你的 AI 智能体上下文中。Agent Skills 属于第三方代码，应像对待任何你运行的依赖一样对待它们。独立研究（Snyk "ToxicSkills"，2026）发现相当一部分公开技能中存在提示注入，因此验证很重要。

**我们这边所做的：**

- **每次技能改动都经过 CI 闸门**：[`.github/workflows/skill-lint.yml`](.github/workflows/skill-lint.yml) 在每个 PR 上运行 `scripts/lint_skills.py`，依据 `CONTRIBUTING.md` 校验 `SKILL.md` 结构，并扫描泄露的密钥和客户/评估项目标识符。
- **固定且可审查的来源**：通过**插件市场**安装会将每个发布版本固定到特定的 commit SHA，并运行 Anthropic 的自动筛查。从克隆仓库安装时你可以自行固定：在运行安装脚本前执行 `git checkout <tag-or-commit>`（macOS/Linux 上为 `bash scripts/install.sh`，Windows 上为 `pwsh ./scripts/install.ps1`）。
- **安装时不发起网络调用**：安装脚本只复制本地文件，并且（除非使用 `--no-shell`/`-NoProfile`）向你的 shell rc / PowerShell 配置文件追加一行 `source`/dot-source 语句，同时会将这一行打印给你看。

**这不能证明什么，请阅读：**

- lint 是**结构 + 密钥/标识符**检查。它**不是**恶意软件或提示注入检测器，也不声称能发现恶意技能。lint 干净仅意味着"格式良好、没有明显泄露的密钥"，仅此而已。
- **信任之前先审查。** `SKILL.md` 文件和随附脚本（`skills/*/scripts/`、`scripts/`）都是纯文本，安装前请浏览一遍，留意任何从网络获取内容或执行 shell 的部分。
- **固定到已审查的标签/提交**，而不是跟随 `main`，这样上游的改动就无法在未经你同意的情况下改变在你的智能体中运行的内容。

如果你发现本仓库中有可被滥用的技能或脚本，请参阅下方的**报告安全问题**。

## 报告本仓库中的安全问题

如果你在**本仓库自身**（而非你正在挖掘的目标中）发现安全问题：

- **技能内容**：如果你认为某项技能可能促成对未授权目标的滥用，且没有相应的防御价值，请提交带有 `security` 标签的 GitHub issue，或通过 [GitHub 个人主页](https://github.com/elementalsouls) 上列出的地址联系作者。
- **安装脚本中的漏洞**（macOS/Linux 上的 `scripts/install.sh`、`scripts/install-community-skills.sh`、`scripts/hunt.sh`，以及 Windows 上对应的 `scripts/*.ps1`）：使用相同的渠道。
- **意外提交的敏感内容**（评估项目特定数据、真实账户 UID、真实赏金金额）：请立即指出，这些内容将在后续提交中被清理。

请**不要**发布包含针对第三方目标的未授权利用证据的 issue。

## 披露*使用*本技能包发现的漏洞

当本技能包帮助你发现你获授权测试的目标中的漏洞时：

1. **先验证**：运行 `/triage` 或 `/validate`（7-Question Gate）
2. **规范地获取证据**：使用 `evidence-hygiene` 进行 cookie 脱敏、PII 打码、HAR 净化
3. **负责任地提交**：通过项目的官方渠道（HackerOne / Bugcrowd / Intigriti / Immunefi 报告表单，或项目的 `security@` / `vdp@` 邮箱）
4. **协调披露**：遵守项目的保密条款；在项目公开披露之前，不要在社交媒体或博客上发布该发现项
5. **轮换测试账户凭据**：`evidence-hygiene` §8 涵盖提交后的卫生规范

本技能包的 `report-writing` 和 `bugcrowd-reporting` 技能可生成可直接用于平台的提交模板，包含 CVSS 3.1 评分、影响陈述和复现步骤，请善加使用。

## 本技能包使用者的负责任使用承诺

使用 `claude-bughunter` 即表示你确认：

- 你有责任确保对任何你让 Claude 测试的目标都拥有授权
- 你将遵守项目范围、RoE 以及漏洞赏金规则的精神（而不仅是字面规定）
- 你不会利用本技能包伤害你所测试目标的用户（不泄露超出证明影响所必需的真实 PII，不降低服务质量，不进行 DoS）
- 你在获取和提交证据时将遵循 `evidence-hygiene` 中的脱敏协议
- 你将在提交后轮换 PoC 产物中出现的任何凭据、令牌或会话 cookie

## 许可与责任

本软件依据 [MIT 许可证](LICENSE) 按"原样"提供，不附带任何形式的担保。作者对误用、未授权测试、本技能包使用方式所导致的法律后果或因其使用而产生的任何损害概不负责。

如果你不确定某个目标是否在范围内，或某项计划中的操作是否已获授权：在继续之前**停下来并以书面形式核实**。
