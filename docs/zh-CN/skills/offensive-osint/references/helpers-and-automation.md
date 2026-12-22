> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/helpers-and-automation.md](../../../../../skills/offensive-osint/references/helpers-and-automation.md)

# AI 辅助 OSINT、归档、自动化、Sidecar、辅助脚本

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §33 + §34 + §35 + §36 + §48（2026-05-02 为体积/加载效率而重构）。

## 33. AI 辅助 OSINT

> **警告：** 切勿将 PII、敏感 IOC 或独特的 pivot 粘贴到云端 LLM 中。它们会记录输入并可能将其用于训练。对敏感分析使用本地模型。

| 工具                                                 | 优势                                                                  |
| ---------------------------------------------------- | --------------------------------------------------------------------- |
| [ChatGPT](https://chat.openai.com/)（付费）          | 日志解析、数据集分析、用于 CSV/JSON 的 Code Interpreter、Vision OCR。 |
| [Claude](https://claude.ai/)（付费）                 | 200K token 上下文，用于大型文档转储 + 报告综合。                      |
| [Gemini](https://gemini.google.com/)                 | 长上下文；带引用的 Deep Research 模式。                               |
| [Perplexity Pro](https://www.perplexity.ai/)（付费） | 实时网络搜索 + 推理。                                                 |

**本地 / 隐私保护：** [Ollama](https://ollama.com/)、[LM Studio](https://lmstudio.ai/)、[GPT4All](https://gpt4all.io/)。

### 33.1 商业 AI OSINT 平台

- [Cylect](https://www.cylect.io/) —— 实体提取 + 关联分析。
- [Fivecast Matrix](https://www.fivecast.com/products/matrix/) —— 面向社交媒体数据集的生成式 AI 研判。
- [Recorded Future](https://www.recordedfuture.com/) —— AI 驱动的威胁情报。
- [DarkOwl Vision](https://www.darkowl.com/) —— 暗网数据分析。

### 33.2 深度伪造与合成媒体检测

- [Sensity AI](https://sensity.ai/)、[Reality Defender](https://realitydefender.com/)、[Adobe Content Credentials Verify](https://contentcredentials.org/verify)、[CarNet](https://carnet.ai/)。

---

## 34. 归档与证据保全

- [archive.today](https://archive.today/) —— 单页归档器 + 截图。
- [URLScan.io](https://urlscan.io/) —— 网页扫描 + 资源映射。
- [ArchiveBox](https://archivebox.io/) —— 自托管（HTML、PDF、截图、媒体）。
- [Hunchly](https://www.hunch.ly/) —— 调查人员证据采集（付费）。
- Wayback SavePageNow API v3 —— 按需归档，带任务 ID。
- [SingleFileZ](https://github.com/gildas-lormeau/SingleFileZ) —— 浏览器扩展，用于离线 HTML。
- [Kasm Workspaces](https://kasmweb.com/) —— 容器化的 OSINT 浏览器隔离。

**证据处理：** URL + UTC 时间戳 + PNG + WARC/SingleFileZ 归档，对所有下载计算 SHA-256 哈希，每个案件使用独立工作配置，证据以只读方式存储，JSONL 运行日志包含 `run_id` + 工具版本。

---

## 35. 自动化与工作流

- [n8n](https://n8n.io/) —— 自托管工作流自动化（RSS → 抓取 → 告警 流水线）。
- [Huginn](https://github.com/huginn/huginn) —— 基于代理的监控/抓取/告警。
- [Playwright](https://playwright.dev/) —— 带隐身插件的无头浏览器自动化。
- [Browsertrix Crawler](https://github.com/webrecorder/browsertrix-crawler) —— 归档爬取，支持 WARC 导出。
- [Prefect](https://www.prefect.io/) / [Apache Airflow](https://airflow.apache.org/) —— 工作流编排。

---

## 36. 跨模块 Sidecar 协调

当你运行多模块侦察时，较晚到达的输出需要馈入已在运行的模块。模式如下：

1. 每个模块在结束时将一个 sidecar JSON 写入已知位置：
   - `<scan>/mobile_endpoints.json` —— 从 APK 静态分析中提取的端点 + 主机名。
   - `<scan>/secrets_sidecar.json` —— 来自 secrets-beyond-github 扫描的主机名 + 端点 + Firebase 项目 ID。
   - `<scan>/sso_tenants.json` —— 为泄露关联而发现的 IdP 租户。
2. 下游模块在启动时检查 sidecar；若存在，则摄取。
3. 交叉供给：API 发现同时消费 `mobile_endpoints.json` 和 `secrets_sidecar.json`；SSO×泄露关联消费 `sso_tenants.json` 和泄露数据库。

**Sidecar 形态（mobile_endpoints.json 示例）：**
```json
{
  "endpoints": [
    {"method": "GET", "url": "https://api.acme.com/v1/users", "source": "apk:com.acme.android"},
    {"method": "POST", "url": "https://api.acme.com/v1/login", "source": "apk:com.acme.android"}
  ],
  "hostnames": ["api.acme.com", "cdn.acme.com"],
  "firebase_project_ids": ["acme-prod-12345"]
}
```

当你实施临时的多工具侦察（无平台）时，使用 `tmpdir + JSON sidecars + a one-line manifest` 模式。可组合、可调试、可重放。

---

## 48. 可运行辅助脚本 —— `secret_scan.py`

即插即用的 Python 辅助脚本，镜像 §17 中的 29 模式清单。纯标准库，无依赖。供操作者对已捕获文本使用。

```python
#!/usr/bin/env python3
"""Stdlib-only secret scanner. Mirrors the 29-pattern catalog.

Usage:
  echo "AKIAIOSFODNN7EXAMPLE" | python3 secret_scan.py
  python3 secret_scan.py file1.txt file2.js dir/

Output: one JSON object per line: {pattern, severity, category, match, file, line}
"""
import json
import os
import re
import sys

SEV_CRITICAL = "critical"
SEV_HIGH = "high"
SEV_MEDIUM = "medium"
SEV_LOW = "low"

PATTERNS = [
    ("AWS_ACCESS_KEY",       SEV_CRITICAL, "aws",         r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("AWS_SECRET_TYPED",     SEV_CRITICAL, "aws",         r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key['\"\s:=]+([A-Za-z0-9/+=]{40})"),
    ("AWS_SECRET_LOOSE",     SEV_HIGH,     "aws",         r"(?i)aws(.{0,20})?(secret|sk)[\"'=: ]+([0-9a-z/+=]{40})"),
    ("GCP_SERVICE_ACCOUNT",  SEV_CRITICAL, "gcp",         r'"type"\s*:\s*"service_account"'),
    ("GOOGLE_API_KEY",       SEV_HIGH,     "gcp",         r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("GH_PAT_CLASSIC",       SEV_CRITICAL, "github",      r"\bghp_[A-Za-z0-9]{36}\b"),
    ("GH_PAT_FINEGRAINED",   SEV_CRITICAL, "github",      r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    ("GH_OAUTH",             SEV_HIGH,     "github",      r"\bgho_[A-Za-z0-9]{36}\b"),
    ("GH_S2S",               SEV_HIGH,     "github",      r"\bgh[usr]_[A-Za-z0-9]{36,}\b"),
    ("STRIPE_LIVE",          SEV_CRITICAL, "stripe",      r"\bsk_live_[0-9A-Za-z]{24,}\b"),
    ("STRIPE_TEST",          SEV_LOW,      "stripe",      r"\bsk_test_[0-9A-Za-z]{24,}\b"),
    ("SLACK_TOKEN",          SEV_HIGH,     "slack",       r"\bxox[abpors]-[0-9A-Za-z\-]{10,48}\b"),
    ("SLACK_WEBHOOK",        SEV_MEDIUM,   "slack",       r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    ("SENDGRID",             SEV_HIGH,     "email_svc",   r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("MAILGUN_V1",           SEV_HIGH,     "email_svc",   r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("MAILGUN_LOOSE",        SEV_HIGH,     "email_svc",   r"\bkey-[0-9a-f]{32}\b"),
    ("TWILIO_API",           SEV_HIGH,     "twilio",      r"\bSK[0-9a-fA-F]{32}\b"),
    ("TWILIO_SID",           SEV_MEDIUM,   "twilio",      r"\bAC[a-f0-9]{32}\b"),
    ("TWILIO_AUTH",          SEV_HIGH,     "twilio",      r"(?i)twilio(.{0,20})?(auth|token)[\"'=: ]+([a-f0-9]{32})"),
    ("HEROKU_API",           SEV_MEDIUM,   "paas",        r"(?i)heroku(.{0,20})?api[\"'=: ]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    ("FIREBASE_URL",         SEV_LOW,      "firebase",    r"\bhttps?://[a-z0-9\-]+\.firebaseio\.com\b"),
    ("JWT",                  SEV_MEDIUM,   "jwt",         r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("BEARER_AUTH",          SEV_MEDIUM,   "bearer",      r"(?i)authorization[\"'=: ]+bearer\s+[A-Za-z0-9._\-]{20,}"),
    ("BASIC_AUTH_URL",       SEV_MEDIUM,   "basic_auth",  r"https?://[^/\s:@]+:[^/\s:@]+@[^/\s]+"),
    ("RSA_PRIVKEY",          SEV_CRITICAL, "private_key", r"-----BEGIN RSA PRIVATE KEY-----"),
    ("EC_PRIVKEY",           SEV_CRITICAL, "private_key", r"-----BEGIN EC PRIVATE KEY-----"),
    ("OPENSSH_PRIVKEY",      SEV_CRITICAL, "private_key", r"-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("GENERIC_PRIVKEY",      SEV_CRITICAL, "private_key", r"-----BEGIN (DSA |PGP |)PRIVATE KEY-----"),
    ("GENERIC_API_KEY",      SEV_MEDIUM,   "generic",     r"(?i)(?:api[_\-]?key|apikey|api_secret|access_token|secret[_\-]?token)['\"\s:=]+[\"']([A-Za-z0-9+/=_\-]{24,})[\"']"),
]

COMPILED = [(n, s, c, re.compile(p)) for (n, s, c, p) in PATTERNS]

def scan_text(text: str, source: str = "<stdin>"):
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, sev, cat, rx in COMPILED:
            for m in rx.finditer(line):
                yield {
                    "pattern": name,
                    "severity": sev,
                    "category": cat,
                    "match": m.group(0)[:80],   # truncate to avoid huge dumps
                    "source": source,
                    "line": line_no,
                }

def scan_path(path: str):
    if os.path.isdir(path):
        for root, _, files in os.walk(path):
            for f in files:
                p = os.path.join(root, f)
                yield from scan_path(p)
        return
    try:
        with open(path, "r", errors="replace") as fh:
            yield from scan_text(fh.read(), source=path)
    except Exception:
        return

def main():
    if len(sys.argv) > 1:
        for arg in sys.argv[1:]:
            for hit in scan_path(arg):
                print(json.dumps(hit))
    else:
        data = sys.stdin.read()
        for hit in scan_text(data):
            print(json.dumps(hit))

if __name__ == "__main__":
    main()
```

保存为 `secret_scan.py`，然后：
```bash
python3 secret_scan.py path/to/repo/        # scan a directory tree
python3 secret_scan.py file1 file2 file3    # scan specific files
cat my.log | python3 secret_scan.py         # pipe stdin
```

输出为 JSONL —— 每行一个发现项 —— 可干净地导入 `jq` 进行过滤，或直接进入发现项存储。

---

## 49. 可运行辅助脚本 —— `h1_reference.py`

HackerOne Hacktivity 参考代理。在侦察期间查询 HackerOne 的**公开** GraphQL API 获取已公开披露报告 —— 无需 API 密钥（每页最多 50 条结果）。在开始挖掘前，用它来浮现针对目标技术栈的已验证技术与业务影响框架。纯标准库。

```bash
# Best-validated techniques to start from
python3 h1_reference.py --top-voted --limit 25

# Highest-bounty reports (signal for impact framing)
python3 h1_reference.py --top-bounty --limit 25

# Scope to a class / CWE / program
python3 h1_reference.py --query "idor" --severity high critical
python3 h1_reference.py --cwe "CWE-918" --program <handle>
python3 h1_reference.py --lookup-program <handle>
```

与捆绑的 `docs/disclosed-reports/` 模式库配合使用：`h1_reference.py` 拉取实时的已公开披露报告；模式库则是按类别整理好的精选摘要。

## 50. 可运行辅助脚本 —— `dashboard.py`

零依赖的 localhost 侦察控制台，将 `secret_scan.py` 和 `h1_reference.py` 包装在一个标准库 Web UI 之后。默认绑定到 `127.0.0.1` —— 扫描界面可以读取你指向的任意本地文件，因此绝不暴露到网络。

```bash
python3 dashboard.py                 # http://127.0.0.1:8765
python3 dashboard.py --port 9000     # custom port
```

用它进行快速的可视化检查 —— 粘贴一段文本或指向一个路径，按严重性/类别聚合密钥，并浏览已公开披露报告引用 —— 无需离开本机。

---
