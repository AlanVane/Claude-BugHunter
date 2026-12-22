> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/multi-harness.md](../multi-harness.md)

# 多运行框架安装

这 87 个技能都是普通的 **Agent Skills**（`SKILL.md` = `name` + `description` frontmatter + Markdown）。该格式是一项开放标准，因此这些*知识*并不只能在 Claude Code 上运行。本页介绍如何在 **OpenCode**、**OpenAI Codex CLI**、**Hermes Agent** 和 **Google AntiGravity** 上安装。

> **哪些能移植、哪些不能。** **87 个技能**（payload、方法论、绕过表、已公开披露报告中的模式）可以移植到下方所有运行框架。**`/hunt` 斜杠命令、插件市场和 `hunt-dispatch` 子代理路由是 Claude Code 专属的**，**不能**移植——其他运行框架得到的是知识，而不是编排引擎。**Burp MCP** 可以移植到所有框架（它只是一个 MCP 服务器）。

## 兼容性矩阵（2026 年中验证）

| 运行框架                | 读取 `SKILL.md`？    | 加载的技能路径                                      | MCP（Burp）                           | 斜杠命令         |
| ----------------------- | -------------------- | --------------------------------------------------- | ------------------------------------- | ---------------- |
| **Claude Code**（基线） | ✅ 原生              | `~/.claude/skills/`                                 | ✅                                    | ✅（`/hunt` 等） |
| **OpenCode**            | ✅ 原生              | 读取 `~/.claude/skills/` **和** `~/.agents/skills/` | ✅ `opencode.json`                    | ✅ 自有格式      |
| **Codex CLI**           | ✅ 原生              | `~/.agents/skills/`（*不*读取 `~/.claude/`）        | ✅ `~/.codex/config.toml`             | ✅ 自有格式      |
| **Hermes Agent**        | ✅（agentskills.io） | `~/.hermes/skills/`                                 | ✅                                    | ✅ 自有格式      |
| **Google AntiGravity**  | ✅ 原生              | `~/.gemini/config/skills/`                          | ✅ `~/.gemini/config/mcp_config.json` | ✅ 自有格式      |

**关键点：** `~/.agents/skills/` 是 **Codex + OpenCode** 共同读取的共享路径。因此复制这些路径即可覆盖全部：`~/.claude/skills/`（Claude）+ `~/.agents/skills/`（Codex + OpenCode），再加上 Hermes 的 `~/.hermes/skills/` 和 Google AntiGravity 的 `~/.gemini/config/skills/`。所有运行框架要求的 frontmatter 都一致（`name` 小写连字符 ≤64，`description` ≤1024）——我们的 `scripts/lint_skills.py` 会强制检查，因此**无需按技能逐个转换**。

## 安装

一条命令即可把技能安装到每个运行框架的路径（复制安装；已有技能会备份到加载路径之外）：

```bash
# macOS / Linux
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter
bash scripts/install.sh --all          # Claude + ~/.agents/skills (Codex/OpenCode) + ~/.hermes/skills + ~/.gemini/config/skills
```

```powershell
# Windows (PowerShell)
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter
pwsh ./scripts/install.ps1 -All         # Claude + ~/.agents/skills (Codex/OpenCode) + ~/.hermes/skills + ~/.gemini/config/skills
```

只选择特定的运行框架：

```bash
# macOS / Linux
bash scripts/install.sh                 # Claude Code only (default)
bash scripts/install.sh --agents        # + Codex & OpenCode (~/.agents/skills)
bash scripts/install.sh --hermes        # + Hermes Agent (~/.hermes/skills)
bash scripts/install.sh --antigravity   # + Google AntiGravity (~/.gemini/config/skills)
```

```powershell
# Windows (PowerShell)
pwsh ./scripts/install.ps1              # Claude Code only (default)
pwsh ./scripts/install.ps1 -Agents      # + Codex & OpenCode (~/.agents/skills)
pwsh ./scripts/install.ps1 -Hermes      # + Hermes Agent (~/.hermes/skills)
pwsh ./scripts/install.ps1 -AntiGravity # + Google AntiGravity (~/.gemini/config/skills)
```

- **OpenCode** 已经会读取 `~/.claude/skills/`，因此对 OpenCode 而言不带参数的普通安装器就足够了——不需要 `--agents`/`-Agents`。这个标志主要面向 **Codex**（它只读取 `~/.agents/skills/`）。
  - _注意事项（已验证）：_ OpenCode 会**同时**读取 `~/.claude/skills/` 和 `~/.agents/skills/`。如果两者都填充了内容（例如你也为 Codex 运行了 `--all`/`-All`），OpenCode 会记录无害的 `duplicate skill name` 警告并加载其中一份——全部 87 个技能仍可正常工作。只有在你确实使用 Codex 时才需要填充 `~/.agents/skills/`。
- **Codex 是严格的解析器**（经测试验证）：它会硬性拒绝超过 1024 字符的描述和无效的 YAML，而 Claude/OpenCode/Hermes/AntiGravity 则较为宽松。因此安装器**只在 `~/.agents/skills`（Codex）副本中**自动将超过 1024 的描述截断到 ≤1024——你的 `~/.claude`、`~/.hermes` 和 `~/.gemini/config/skills` 副本会保留完整描述（包括非英文触发词）。安装时会记录哪些描述被截断（目前是 3 个聚合路由技能）。`--normalize-frontmatter`（`-NormalizeFrontmatter`）还会额外移除非标准的 `sources:`/`report_count:` 键（可选——Codex 可以容忍它们）。

## 作为插件安装（Google AntiGravity）

上面的复制安装适用于所有运行框架。AntiGravity 还可以把本仓库作为插件安装（已用 `agy` 1.5.21 验证）：技能和 HackerOne MCP 会一起到位，MCP 从已安装副本而不是你的克隆运行，并且一条命令即可全部移除。两种方式择一使用，以免技能被安装两次。

```bash
agy plugin install /path/to/Claude-BugHunter
agy plugin list                                   # claude-bughunter, with the hackerone MCP server
agy plugin uninstall claude-bughunter
```

- **有意不提供 AntiGravity 清单。** `agy` 会自行转换 Claude Code 插件布局：技能按原样安装，每个斜杠命令变成一个名为 `claude-bughunter-cmd-<command>` 的技能（这些是为 Claude Code 编写的，因此仅作参考，并非经测试的移植版本）。`.gemini-plugin/plugin.json` 或根目录下的 `gemini-extension.json` 会关闭该转换，届时斜杠命令会被丢弃。
- **仓库根目录的 `mcp_config.json` 会从已安装插件启动 HackerOne MCP**。`${PLUGIN_ROOT}` 是 AntiGravity 表示该目录的变量；在那里它不会展开 `${CLAUDE_PLUGIN_ROOT}`。
- **登录态工具：** 服务器会继承你的 shell 环境，因此请在启动 AntiGravity 前导出 `HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN`。公开工具无需密钥。

## 在其他运行框架上使用 Burp MCP

你的 Burp MCP 可以是一个 stdio 命令或一个 HTTP 端点。`--burp-mcp`（`-BurpMcp`，配合某个运行框架标志使用）会通过转换你**现有的** Claude Code Burp 定义（来自 `~/.claude.json`）自动完成接线——它会先备份每个配置文件。如果你没有 Claude 侧的定义（例如直接安装了 PortSwigger 的 MCP Server BApp），可以改用 `--burp-url http://127.0.0.1:9876/mcp` 传入其 Streamable HTTP 端点——OpenCode 和 Codex 会直接连接它，无需 stdio 代理 jar：

```bash
# macOS / Linux
bash scripts/install.sh --all --burp-mcp     # writes OpenCode, Codex, and AntiGravity MCP config; prints Hermes guidance
```

```powershell
# Windows (PowerShell)
pwsh ./scripts/install.ps1 -All -BurpMcp      # writes OpenCode, Codex, and AntiGravity MCP config; prints Hermes guidance
```

或者手动配置（将 jar 路径/端口替换为你的）：

**OpenCode**——`~/.config/opencode/opencode.json`

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "burp": {
        "type": "remote",
        "url": "http://127.0.0.1:9876/mcp",
        "oauth": false
      }
    }
  }
}
```

如果改用 stdio 代理，请在同一 `mcp.servers.burp` 对象内使用 `"type": "local"` 以及 `"command": ["java", "-jar", "~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]`。OpenCode V2 **不**接受将服务器名直接放在 `mcp` 下，并使用 `disabled` 而非 `enabled`。可用 `opencode mcp list` 检查。

从旧版技能包升级？安装器在写入 V2 条目时会移除发现的任何遗留 `mcp.burp` / `mcp.hackerone` 键，因此不会再留下过时的重复项。其他 `mcp` 设置（例如 `timeout`）会被保留。

**Codex**——`~/.codex/config.toml`

```toml
[mcp_servers.burp]
command = "java"
args = ["-jar", "~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]
```

**Google AntiGravity**——`~/.gemini/config/mcp_config.json`

```json
{
  "mcpServers": {
    "burp": {
      "command": "java",
      "args": ["-jar", "~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]
    }
  }
}
```

**Hermes**——参见 [Hermes MCP 指南](https://hermes-agent.nousresearch.com/docs/guides/use-mcp-with-hermes)；使用相同的 `java -jar … --sse-url …` 命令。

## 在其他运行框架上使用 HackerOne MCP

仓库内的 HackerOne MCP（`mcp/hackerone/server.py`，仅用标准库的 stdio）也可一比一转换。`--hackerone-mcp` 会自动完成接线（公开工具无需密钥；运行前设置 `HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN`，即可将登录态工具一并写入配置）：

```bash
# macOS / Linux — wire both MCPs into every detected harness
bash scripts/install.sh --all --burp-mcp --hackerone-mcp
```

或手动配置（将 `/path/to/Claude-BugHunter` 替换为你的克隆路径）：

**OpenCode**——`~/.config/opencode/opencode.json`

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "hackerone": {
        "type": "local",
        "command": ["python3", "/path/to/Claude-BugHunter/mcp/hackerone/server.py"]
      }
    }
  }
}
```

**Codex**——`~/.codex/config.toml`

```toml
[mcp_servers.hackerone]
command = "python3"
args = ["/path/to/Claude-BugHunter/mcp/hackerone/server.py"]
```

**Google AntiGravity**——`~/.gemini/config/mcp_config.json`

```json
{
  "mcpServers": {
    "hackerone": {
      "command": "python3",
      "args": ["/path/to/Claude-BugHunter/mcp/hackerone/server.py"]
    }
  }
}
```

**Hermes**——在 `mcp_servers:` 块下使用相同的 stdio 命令；参见 Hermes MCP 指南。在 Windows 上请给出 `python.exe` 的完整路径（那里的 `python3` 往往是应用商店的占位程序）。

## 验证是否已加载

- **OpenCode / Codex / Hermes / Google AntiGravity：** 打开工具并描述一个任务（例如 _“测试这个端点的 SSRF 漏洞”_）——匹配的 `hunt-*` 技能应如 Claude Code 中一样根据其描述自动加载。
- **Hermes：** `hermes skills` 应列出 `~/.hermes/skills/` 中的技能包。
