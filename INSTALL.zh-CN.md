> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[INSTALL.md](INSTALL.md)

# 安装指南

Claude-BugHunter 技能包的分步设置说明。

## 前置条件

- **Claude Code** —— 从 https://claude.ai/download 安装
- **macOS、Linux 或 Windows** —— macOS/Linux 使用 bash 安装器；Windows 使用原生 PowerShell 安装器
- **Python 3.9+** —— 用于 `cbh` CLI 运行器

### 可选项（推荐但非必需）

- **Burp Suite** Professional 或 Community —— https://portswigger.net/burp 。`cbh --burp` 会通过 Burp 的代理路由流量。没有 Burp 时，CLI 以仅 curl 模式运行，一切仍然可用。
- **Burp MCP Server**（BApp Store 扩展）—— 添加通过 Claude Code 进行对话式挖掘的能力。Burp Pro 之上的可选层。没有 Burp 可以跳过。
- **`subfinder`**（ProjectDiscovery）—— 改善被动子域名枚举。没有它，`cbh recon` 会回退到仅使用 crt.sh。
- **Java** —— 如果安装 Burp MCP 则需要。

### 选择你的运行模式

| 模式                          | 需要什么                                   | 最适合                                               |
| ----------------------------- | ------------------------------------------ | ---------------------------------------------------- |
| **仅 curl**                   | 只需 Python 3.9+                           | 快速挖掘、脚本化自动化、无 GUI                       |
| **Burp 代理**（`cbh --burp`） | 额外安装 Burp Suite Pro/Community          | 所有 `cbh` 流量都在 Burp 中记录；一键发送到 Repeater |
| **Burp MCP**（对话式）        | Burp Pro + MCP 扩展 + Claude Code MCP 配置 | Claude Code 内由 LLM 驱动的最大工作流                |

三种模式均为一等支持。技能 + CLI 在它们之间的工作方式完全相同——根据你已安装的内容和偏好的工作方式来选择。

## 第 1 步 —— 克隆此仓库

```bash
# macOS / Linux
mkdir -p ~/security-research && cd ~/security-research

# Windows (PowerShell)
New-Item -ItemType Directory -Force -Path "$HOME\security-research"
cd "$HOME\security-research"

# both
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter
```

## 第 2 步 —— 运行安装器

```bash
# macOS / Linux
bash scripts/install.sh

# Windows (PowerShell)
pwsh ./scripts/install.ps1
```

> 仓库附带 `.gitattributes`，强制 shell 和 PowerShell 脚本使用 LF 换行，
> 因此在每个平台上**全新克隆都能干净安装**。如果你的**现有**检出已经带有 CRLF
> （在此 `.gitattributes` 之前克隆的），被 CRLF 损坏的脚本会在运行前以 `syntax error`
> 中止，且无法自行修复。安全的做法是**克隆到新目录**，并保留旧检出，直到你已备份或
> 迁移任何本地更改。不要用 `git add --renormalize . && git checkout .` 来修复这里：
> `git checkout .` 会丢弃未提交的工作区更改，而 `--renormalize` 会暂存所有已跟踪文件——
> 只应在你已提交或 stash 过的干净工作区上使用它。

安装器会复制：

- 全部 87 个技能 → `~/.claude/skills/`（macOS/Linux）或 `%USERPROFILE%\.claude\skills\`（Windows）
- 全部 17 个斜杠命令 → `~/.claude/commands/`
- `hunt` 脚手架 → `~/.claude/scripts/hunt.sh`（从你的 `.zshrc`/`.bashrc` source）于 macOS/Linux，或 `~\.claude\scripts\hunt.ps1`（从你的 PowerShell `$PROFILE` dot-source）于 Windows

同名的现有技能会备份到 `~/.claude/install-backups/<timestamp>/`——位于技能/命令目录**之外**，因此备份绝不会被当作重复技能加载。重复运行是非破坏性的。

### 在其他运行框架上运行（OpenCode · Codex · Hermes · Google AntiGravity）

这些技能是普通的 Agent Skills，因此也能在 Claude Code 之外运行：

```bash
# macOS / Linux
./scripts/install.sh --all          # also installs to ~/.agents/skills (Codex/OpenCode), ~/.hermes/skills (Hermes), and ~/.gemini/config/skills (AntiGravity)
./scripts/install.sh --agents       # just Codex + OpenCode
./scripts/install.sh --hermes       # just Hermes
./scripts/install.sh --antigravity  # just Google AntiGravity
./scripts/install.sh --agents --burp-mcp   # also wire your Burp MCP into those harnesses
```

```powershell
# Windows (PowerShell)
pwsh ./scripts/install.ps1 -All          # Codex + OpenCode + Hermes + Google AntiGravity
pwsh ./scripts/install.ps1 -Agents       # just Codex + OpenCode
pwsh ./scripts/install.ps1 -Hermes       # just Hermes
pwsh ./scripts/install.ps1 -AntiGravity  # just Google AntiGravity
pwsh ./scripts/install.ps1 -Agents -BurpMcp   # also wire your Burp MCP into those harnesses
```

斜杠命令、插件市场以及 `/hunt` 引擎仅限 Claude Code；其他运行框架获得技能知识 + Burp MCP。完整细节及各运行框架的 MCP 片段：[`docs/multi-harness.md`](docs/multi-harness.md)。

## 第 3 步 ——（可选）配置 Burp MCP

**如果你没有 Burp Suite Pro，请跳过此步。** 本包在仅 curl 模式下工作正常（`cbh recon target.com` 等）。以后如果采用 Burp 再回来配置。

在 Burp Suite 中：

1. 进入 **Extensions** → **BApp Store** → 搜索 "MCP Server" → 安装
2. 确认 **Output** 标签显示：`Started MCP server on 127.0.0.1:9876`
3. 记下它解压代理 JAR 的路径（通常是 `~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar`）

在终端中：

```bash
# macOS / Linux
claude mcp add burp -s user -- java -jar ~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar
```

```powershell
# Windows (PowerShell)
claude mcp add burp -s user -- java -jar "$HOME\.BurpSuite\mcp-proxy\mcp-proxy-all.jar"
```

在一个全新的 `claude` 会话中验证：

```
/mcp
```

你应看到 `burp · ✓ connected`。

## 第 4 步 ——（可选）从上游刷新内置（vendored）技能

本包附带 shuvonsec 技能的冻结快照。要从上游拉取最新版本并重新打包：

```bash
# macOS / Linux
chmod +x scripts/install-community-skills.sh
./scripts/install-community-skills.sh

# Windows (PowerShell)
pwsh ./scripts/install-community-skills.ps1
```

这会克隆 `shuvonsec/claude-bug-bounty` 到 `~/security-research/community-skills/` 并运行其安装器。当你需要更新的挖掘模式时很有用；首次设置不需要。

> **Windows 说明：**上游 `shuvonsec/claude-bug-bounty` 自带 bash 安装器。
> `install-community-skills.ps1` 会在可用时通过 Git-for-Windows 的 `bash` 运行它，
> 否则跳过（并给出提示）。请安装 Git for Windows（https://git-scm.com ）。

## 第 5 步 ——（可选）配置技能再生成器

如果你想定期从最新的已公开披露 HackerOne 报告中重新生成按类别的 `hunt-*` 技能：

```bash
cd ~/security-research
git clone https://github.com/shuvonsec/public-skills-builder.git
cd public-skills-builder

# Need Python 3.10+ — use Homebrew on macOS
brew install python@3.12
/opt/homebrew/bin/python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt 2>/dev/null || pip install anthropic httpx pydantic requests

# Configure API keys
cp .env.example .env
# Edit .env:
#   ANTHROPIC_API_KEY=sk-ant-...
#   H1_API_KEY=your_h1_username:your_h1_token
```

> **重要**：Anthropic API 与 Claude Max 是两套独立的计费系统。Max 提供 Claude Code 访问权限；API 按 token 计费。运行生成器需要两个密钥（API 密钥在 `console.anthropic.com/billing` 获取）。

运行生成器：

```bash
python3 public_skills_builder.py --source h1-public --program shopify --limit 200
```

其他已披露报告数量较多的 HackerOne 项目：`gitlab`、`hackerone`、`mail-ru`、`valve`、`uber`、`twitter`。生成器会在 `skills/` 中输出扁平的 `.md` 文件——在安装到 `~/.claude/skills/` 之前，你需要把每个文件包装进各自的文件夹结构（`hunt-name/SKILL.md`）。

### public-skills-builder 的已知问题

| 问题                                                         | 修复                                                    |
| ------------------------------------------------------------ | ------------------------------------------------------- |
| `unsupported operand type: str \| None`                      | Python <3.10 —— 通过 Homebrew 安装 3.12                 |
| `Filter parameters must contain at least one program handle` | 添加 `--program <handle>`                               |
| `Could not fetch ngalongc/bug-bounty-reference`              | 硬编码的 `master` 分支 URL —— 修补脚本使其先尝试 `main` |

## 第 6 步 —— 冒烟测试

在任意文件夹中打开一个全新的 `claude` 会话：

```bash
claude
```

尝试一个挖掘类别触发测试：

```
I have a reflected user input that's rendered into the page HTML — testing for XSS. What payloads should I try?
```

预期：Claude 触发 `hunt-xss`，并引导你了解检测模式 + payload。

尝试验证流程：

```
/triage
```

然后描述一个假设性的发现项。预期：Claude 运行 7-Question Gate。

尝试评估项目脚手架：

```bash
hunt acme-test
ls ~/Targets/acme-test/
```

预期：一个完整的文件夹，包含 `CLAUDE.md`、`scope.md`、`findings/`、`evidence/`、`submissions.txt`、`notes.md`、`.gitignore`。

如果以上三个冒烟测试都通过，说明你已设置完成。

## 第 7 步 —— 清理

删除测试目标：

```bash
# macOS / Linux
rm -rf ~/Targets/acme-test

# Windows (PowerShell)
Remove-Item -Recurse -Force "$HOME\Targets\acme-test"
```

然后去找一个真实的项目并投入使用。完整的工作流演练参见 [USAGE.md](USAGE.md)。

## 故障排查

| 现象                                     | 可能原因                        | 修复                                                                                                                                             |
| ---------------------------------------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/mcp` 不显示 burp                       | Burp Suite 未运行，或扩展未加载 | 重新打开 Burp，确认 Extensions 标签中 MCP Server 已勾选 "Loaded"                                                                                 |
| `hunt: command not found`（macOS/Linux） | Shell 未读取 `source` 行        | 重启终端，或执行 `source ~/.zshrc`                                                                                                               |
| `hunt` 无法识别（Windows）               | PowerShell 未加载配置文件       | 打开新的 PowerShell 窗口，或执行 `. $PROFILE`；检查执行策略为 `RemoteSigned` 或更宽松（`Get-ExecutionPolicy -List`）                             |
| 技能未按预期触发                         | 描述字段关键词不匹配            | 在提示中明确提及漏洞类别（例如 "I'm testing IDOR on this endpoint"）                                                                             |
| `burp - get_proxy_history_regex` 返回空  | Burp 中该目标的代理历史为空     | 先通过 Burp 浏览目标以填充历史                                                                                                                   |
| 第 5 步中的 Python 构建错误              | 使用了系统自带的 Python 3.9     | macOS：使用 Homebrew Python 3.12（`/opt/homebrew/bin/python3.12 -m venv .venv`）；Windows：使用 python.org 官方安装器或 `py -3.12 -m venv .venv` |

## 卸载

安装器会记录它放置内容的精确清单（位于 `~/.claude/.skill-manifests/claude-bughunter.txt`）。用以下命令移除这些残留——且**仅**移除这些残留：

```bash
# macOS / Linux
bash scripts/install.sh --uninstall

# Windows (PowerShell)
pwsh ./scripts/install.ps1 -Uninstall
```

这会移除本包的技能、斜杠命令、`hunt.sh`/`hunt.ps1` 脚本及其 shell-rc 的 source 行。额外运行框架的副本只有在安装器记录了其安装到该运行框架时才会被移除。如果你用旧版安装器安装了额外的运行框架副本，请手动移除这些副本。如果你还从**姊妹包** [Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) 安装了技能——`offensive-osint` 和 `osint-methodology`——若 Claude-OSINT 的清单仍声明拥有它们，它们会被**保留**，因此卸载一个包绝不会破坏另一个。（`~/.claude/install-backups/` 下的安装备份会保留在原处；如果不需要可手动删除。）

如果你是通过**插件**而非脚本安装的：执行 `/plugin uninstall claude-bughunter@elementalsouls`。

Burp MCP 如果你配置过，需单独移除：执行 `claude mcp remove burp`。
