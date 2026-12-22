> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-cicd.md](../../disclosed-reports/hunt-cicd.md)

# hunt-cicd — 模式库

> `hunt-cicd` 背后的引用公开示例。**下面引用的 2 个**是可点击、经内容验证的 HackerOne 披露；操作者运行的方法论位于 `skills/hunt-cicd/SKILL.md`。本技能此前断言 `report_count: 18`，但本目录中没有支撑语料库；现按本目录 README 的约定，与实际引用的数量（2）对齐。该类在独立披露中代表性不足：流水线漏洞通常按其影响类别（RCE、文件读取、源码泄露）提交，因此该计数只反映公开主题为流水线本身的报告，而非值得挖掘的流水线模式数量。

## 引用的公开示例

### `pull_request_target` RCE 与令牌外泄

- **来源：** 针对同一浏览器厂商公开仓库的两份报告，相隔两周提交：一个运行在 `pull_request_target` 上的工作流检出并执行 fork 控制的代码，从而在 runner 上实现 RCE 并外泄个人访问令牌（<https://hackerone.com/reports/3619288>），以及在兄弟仓库中，同一原语被布置用于对已发布版本的供应链攻击（<https://hackerone.com/reports/3619287>）。
- **模式形态：** `pull_request_target` 以基础仓库的密钥和写令牌运行，处理来自任意 fork 的代码。任何检出 PR head、运行其脚本，或将其元数据插值到 `run:` 的步骤，都构成以该仓库身份的代码执行。
- **关键技巧：** 阅读每个由 `pull_request_target`、`workflow_run` 或 `issue_comment` 触发的工作流；追踪 fork 控制的输入（分支名、标签、标题、文件内容）在何处到达 shell。兄弟仓库成对出现表明发现项很少是唯一的——一旦一个工作流沦陷，就扫描整个组织。
