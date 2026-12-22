> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/README.md](../../../../skills/offensive-osint/README.md)

# `offensive-osint` 技能

面向外部红队 OSINT 与漏洞赏金侦察的“该拿什么上手”作战工具库。

| 字段       | 值                                                           |
| ---------- | ------------------------------------------------------------ |
| 名称       | `offensive-osint`                                            |
| 版本       | 2.1                                                          |
| 行数       | ~3,800                                                       |
| 顶层章节数 | 51                                                           |
| 子章节数   | ~135                                                         |
| 配套技能   | [`osint-methodology`](../../../../skills/osint-methodology/) |

## 何时触发本技能

当提示词包含约 110 个触发短语中的任意一个时自动触发。常见的包括：

- 来自 `osint-methodology` 的全部触发词（多数提示词会同时拉起两者）
- `swagger discovery`、`openapi discovery`、`graphql introspection`、`graphql field suggestion`
- `subdomain enumeration`、`subdomain takeover`、`cloud bucket enum`、`S3 enum`、`GCS enum`、`Azure blob enum`
- `okta enum`、`entra enum`、`azure AD enum`、`ADFS enum`、`SAML metadata`
- `mobile recon`、`APK analysis`、`Microsoft 365 deep`、`Teams federation`、`SharePoint enum`、`OneDrive enum`
- `secret scanning`、`secret leak`、`leaked credential`、`JWT triage`、`AWS key triage`
- `github dorking`、`google dorking`、`postman workspace`、`stack exchange OSINT`
- `breach lookup`、`have I been pwned`、`HudsonRock cavalier`、`infostealer`、`dehashed`、`intelx`
- `shodan recon`、`censys recon`、`certificate transparency`、`crt.sh`、`JARM`、`favicon mmh3`
- `JS endpoint extraction`、`sourcemap leak`
- `copy paste probes`、`curl one-liner`
- `email security analysis`、`SPF DMARC DKIM`
- `origin discovery`、`CDN bypass`、`WAF bypass`
- `vendor product fingerprints`、`Citrix Netscaler`、`F5 BIG-IP`、`Pulse Secure`、`FortiGate`、`PaloAlto GlobalProtect`、`Cisco AnyConnect`、`VMware vCenter`
- `cloud native fingerprint`、`Lambda function URL`、`Cloud Run`
- `kubernetes exposure`、`kubelet`、`etcd`
- `CI CD exposure`、`Jenkins recon`、`GitLab self-hosted`、`GitHub Actions secrets`
- `documentation leak`、`Notion public`、`Confluence anonymous`、`Trello board`
- `WHOIS RDAP`、`DNS record catalog`、`Wayback CDX`
- `LinkedIn enumeration`、`job posting tech stack`
- `Slack workspace discovery`、`Discord server discovery`
- `npm token leak`、`PyPI token leak`、`Docker Hub leak`
- `sat imagery physical recon`
- `TLS deep audit`、`JA3 JA4`、`reverse DNS sweep`、`IPv6 enumeration`
- `CVE prioritization`、`EPSS scoring`、`CISA KEV`、`vulnerability prioritization`
- `tooling install`
- `sector specific recon`、`healthcare DICOM`、`finance SWIFT`、`ICS SCADA`、`Modbus`、`BACnet`
- `post discovery workflow`
- `Anthropic API key`、`OpenAI API key`

完整触发词列表见 SKILL.md 的 frontmatter。

## 内容概览

完整逐§拆解见父级 [README 中的“What's inside”表](../../../../README.md#whats-inside)。

亮点：

- **§16——预构建词表与探测路径**：包括 28 个 Swagger 路径、13 个 GraphQL 路径 + introspection POST 请求体、35 个高风险端口、6 个缺失的安全响应头、15 项常开 HTTP 检查、5 个 SAML metadata 路径、8 个 SSO 子域前缀、云存储桶军火库（6 个前缀 × 15 个后缀 × 47 个词干 × 3 家提供商）、JS 猜测路径、端点提取正则层级、内部主机泄露正则、27 个接管提供商指纹、可直接复制的 curl 探测、邮件安全分析、源站发现 / CDN 绕过、厂商产品指纹、云原生指纹、容器/K8s 暴露、CI/CD 暴露、文档/wiki 泄露路径、WHOIS/RDAP、带 TXT 验证 token 表的 DNS 目录、Wayback CDX 深度用法。
- **§17——密钥模式目录（48 个模式）**，含严重性、类别、误报说明。
- **§18——Dork 语料库（80+ 个模板，9 个类别）**。
- **§20——端点关注度评分（0–100 评分标准）**。
- **§21——移动应用归属置信度（0–100 评分标准）**。
- **§22——身份矩阵的具体端点**（包括 M365 Deep + GraphQL 字段建议枚举）。
- **§23——9 个只读密钥验证器** + 发现后枚举工作流。
- **§39——27 个攻击路径提示模板**。
- **§40——严重性决策矩阵（80+ 个实战示例）**。
- **§41–§47——LinkedIn 枚举、招聘信息分析、Slack/Discord 发现、包仓库泄露、卫星图像、工具安装、行业备注**。
- **§48——可运行的密钥扫描助手**（仅标准库 Python，可独立使用：[`scripts/secret_scan.py`](../../../../skills/offensive-osint/scripts/secret_scan.py)）。

## 加载

```bash
# Local Claude Code install
cp SKILL.md ~/.claude/skills/offensive-osint/SKILL.md
cp scripts/secret_scan.py ~/.claude/skills/offensive-osint/scripts/secret_scan.py

# Or attach to a Claude.ai project / Claude API system prompt
```

完整内容位于本 `SKILL.md` 中（如果本文件是结构化大纲版本，则位于 `docs/full-skills/offensive-osint.SKILL.full.md`）。

## 辅助脚本

[`scripts/secret_scan.py`](../../../../skills/offensive-osint/./scripts/secret_scan.py)——仅用标准库的 Python 扫描器，镜像 §17 的密钥模式目录。可独立运行：

```bash
python3 scripts/secret_scan.py path/to/repo/        # scan a directory tree
python3 scripts/secret_scan.py file1 file2 file3    # scan specific files
cat my.log | python3 scripts/secret_scan.py         # pipe stdin
```

输出：JSONL——每行一个发现项——便于 `jq` 处理。

## 自测

运行 [`INSTALL.md`，步骤 6](../../../../INSTALL.md#step-6--smoke-test) 中的冒烟测试。

## 许可证

MIT——见 [LICENSE](../../../../LICENSE)。
