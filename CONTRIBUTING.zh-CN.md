> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[CONTRIBUTING.md](CONTRIBUTING.md)

# 贡献指南

欢迎提交 PR 和 issue。

## 接受的贡献范围

- 针对更多条款的 **OOS 反驳模板**：不同项目在 H1、Bugcrowd、Intigriti、Immunefi 上使用的 OOS 措辞各不相同
- 面向细分领域的**按类别漏洞挖掘技能**（金融科技特定、医疗 FHIR、政府合规类 bug）
- **对 `hunt` shell 脚手架的改进**：替代的目录结构、额外的文件模板、与密钥管理器的集成
- 针对尚未收录于 `bugcrowd-reporting/SKILL.md` 表格中的发现项类型的 **VRT 映射补充**
- **证据卫生（evidence hygiene）补充**：新的脱敏模式、新工具、新文件格式（PCAP 等）
- **文档改进**：更清晰的 USAGE.md 章节、更多完整示例、更好的 INSTALL.md 故障排查

## 不接受的范围

- 对内嵌上游技能的实质性修改：请向上游提交（例如提交到 [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)），我们会在下次刷新时引入。路径一致性方面的小调整是可以的。
- 包含针对特定目标的实际利用 payload 的技能：请保持抽象 / 基于类别的形式
- 可识别个人身份的漏洞挖掘评估项目数据：请对所有示例进行匿名化处理（目标名称、账户 UID、端点名称、赏金金额）
- 任何需要非 MIT 许可依赖的内容

## 如何提出改动

### 小修复或文档改进

1. Fork 该仓库
2. 在分支上进行改动
3. 提交 PR，并简要说明改动了什么以及为什么

### 新技能

1. 先提交一个 issue 描述该技能：名称、用途、填补什么空白
2. 在编写完整的 SKILL.md 之前，先获取关于该技能是否在范围内的反馈
3. 达成一致后，提交 PR，包含：
   - `skills/<name>/SKILL.md`：frontmatter description 不超过 1024 个字符，正文不超过 500 行
   - 在 `README.md` 和 `USAGE.md` 的决策树中添加提及
   - 一个展示该技能正确触发的完整示例

### 技能质量标准

- **Frontmatter**：`name`（仅小写字母和连字符）+ `description`（不超过 1024 个字符，以自然语句融入触发关键词）
- **正文**：目标约 1,500–2,000 词，最多约 500 行
- **详细内容**：如需更多内容，使用 `references/` 子目录模式（参见 `offensive-osint/`）
- **单一职责**：一个技能应把一件事做好
- **交叉引用互补技能**：说明哪些技能可与该技能组合使用
- **真实示例**：优先提供完整示例而非抽象描述

## 打包的 CLI 索引

如果你新增技能、修改技能描述，或新增或重命名已公开披露报告，请运行 `python3 scripts/gen_skill_index.py`，并包含更新后的 `cbh/data/skill_index.json`。独立安装的 `cbh` 使用该文件进行分类和报告指引。

## 测试改动

CI 在每次 push 和 PR 时运行自动化检查（参见 `.github/workflows/`）。在提交 PR 之前请在本地运行相同的检查。它们只使用标准库，因此无需 pip 安装任何内容（Python 3.9+）：

```bash
# Unit / regression tests (what runtime-tests.yml runs)
PYTHONPATH=".:engine" python3 -m unittest discover -s engine
PYTHONPATH=".:engine" python3 -m unittest discover -s tests

# Skill structure, secrets and identifier denylist (skill-lint.yml)
python3 scripts/lint_skills.py
python3 scripts/gen_skill_index.py --check

# Leak guard over every tracked file (leak-guard.yml)
python3 scripts/scan_identifiers.py
```

对于技能改动，还需进行手动冒烟测试：

1. 在本地安装该技能（复制到 `~/.claude/skills/`）
2. 打开一个新的 `claude` 会话
3. 提出一个应触发该技能的问题（使用描述中的关键词）
4. 验证 Claude 会触发该技能并正确使用其内容
5. 对于 `hunt-*` 技能，还要验证在不显式点名该技能的情况下自动触发能够正常工作

## 泄露防护（客户/评估项目标识符）

本仓库的硬性规则：**任何真实的客户/评估项目标识符都不得进入公开代码树。** 有两个自动闸门强制执行这一规则，两者都仅使用标准库，无需 pip 安装：

- `scripts/lint_skills.py`：扫描 `skills/**`（结构 + 密钥 + 标识符拒绝列表）。
- `scripts/scan_identifiers.py`：扫描**每一个受跟踪的文本文件**（README、docs、测试、CHANGELOG、SVG，也就是名称曾经实际泄露过的地方）。在 CI 中通过 `.github/workflows/leak-guard.yml` 在每次 push 和 PR 时运行，如果拒绝列表缺失则**默认失败（fails closed）**。

每次克隆后启用一次本地 pre-commit 钩子，以便在推送前捕获问题：

```bash
git config core.hooksPath .githooks
```

若要在不提交明文名称的情况下禁用某个**新**标识符，可以将其哈希添加到 `scripts/.identifier-denylist.sha256`：

```bash
# Tokenize the same way the scanner shingles text: lowercase, keep [a-z0-9] runs
# as words joined by single spaces (so `Example-Corp` → `example corp`). At most
# two words — the scanner only emits 1- and 2-word shingles.
printf '%s' "the name" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' ' ' \
  | sed 's/^ *//;s/ *$//' | shasum -a 256   # paste the hash
```

或者将明文（每行一个）放入 `scripts/.identifier-denylist.local`，该文件已被 gitignore，运行时采用相同的分词方式，因此名称永远不会进入仓库。分词后超过两个词的名称无法被匹配，并会使防护以失败关闭（fails closed）；请将其拆分，或对其每 2 个词的片段分别取哈希。

## 行为准则

- 在 PR 和 issue 中保持尊重
- 不要在示例中包含个人数据、凭据或特定目标标识符
- 改编自公开披露的漏洞赏金报告或其他社区作品的内容时，请注明来源

## 许可

提交贡献即表示你同意你的改动以与本仓库其余部分相同的 MIT 许可证授权。
