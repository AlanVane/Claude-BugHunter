---
name: web2-recon
description: Web2 recon pipeline — subdomain enumeration (subfinder, Chaos API, assetfinder), live host discovery (dnsx, httpx), URL crawling (katana, waybackurls, gau), directory fuzzing (ffuf), JS analysis (LinkFinder, SecretFinder), continuous monitoring (new subdomain alerts, JS change detection, GitHub commit watch). Use when starting recon on any web2 target or when asked about asset discovery, subdomain enum, or attack surface mapping.
sources: community, public_research
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/web2-recon/SKILL.md](../../../../skills/web2-recon/SKILL.md)

# WEB2 侦察流水线

从零开始完成资产发现，最终得到一份按优先级排序、可直接用于漏洞挖掘的 URL 列表。

---

## 环境配置（一次性）

```bash
# 1. Set your Chaos API key (get free key at chaos.projectdiscovery.io)
export CHAOS_API_KEY="your-key-here"
# Add to ~/.zshrc or ~/.bashrc for persistence:
echo 'export CHAOS_API_KEY="your-key-here"' >> ~/.zshrc

# 2. Update nuclei templates (run weekly)
nuclei -update-templates

# 3. Configure subfinder with API keys for more sources
mkdir -p ~/.config/subfinder
cat > ~/.config/subfinder/config.yaml << 'EOF'
# Get free keys at: virustotal.com, securitytrails.com, censys.io, shodan.io
virustotal: [YOUR_VT_KEY]
securitytrails: [YOUR_ST_KEY]
censys_apiid: YOUR_CENSYS_ID
censys_secret: YOUR_CENSYS_SECRET
shodan: [YOUR_SHODAN_KEY]
EOF

# 4. Verify all tools installed
which subfinder httpx dnsx nuclei katana waybackurls gau dalfox ffuf anew gf interactsh-client
```

---

## 五分钟法则

> 如果一个目标在 5 分钟侦察后仍没有任何值得关注的东西，就换下一个。不要在死掉的攻击面上耗费数小时。

**五分钟终止信号：**
- 所有子域名都返回 403 或静态营销页面
- URL 中看不到任何 API 端点
- 没有包含有趣端点路径的 JavaScript 包
- nuclei 返回 0 个中危/高危发现项
- 没有表单、没有认证、没有用户数据

---

## 标准侦察流水线

### 开猎前：务必首先运行

```bash
TARGET="target.com"

# Step 0: Passive — crt.sh certificate transparency (no API key needed)
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" \
  | jq -r '.[].name_value' \
  | sed 's/\*\.//g' \
  | sort -u > /tmp/subs.txt
echo "[+] crt.sh: $(wc -l < /tmp/subs.txt) subdomains"

# Step 1: Chaos API (ProjectDiscovery — most comprehensive source)
curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
  -H "Authorization: $CHAOS_API_KEY" \
  | jq -r '.[]' >> /tmp/subs.txt

echo "[+] Chaos returned $(wc -l < /tmp/subs.txt) subdomains"

# Step 2: subfinder (passive multi-source)
subfinder -d $TARGET -silent | anew /tmp/subs.txt
assetfinder --subs-only $TARGET | anew /tmp/subs.txt

echo "[+] Total subdomains after all sources: $(wc -l < /tmp/subs.txt)"

# Step 3: DNS resolution + live host check
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect | tee /tmp/live.txt

echo "[+] Live hosts: $(wc -l < /tmp/live.txt)"

# Step 4: URL crawl
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -jc -kf all -silent | anew /tmp/urls.txt

# Step 5: Historical URLs
echo $TARGET | waybackurls | anew /tmp/urls.txt
gau $TARGET --subs | anew /tmp/urls.txt

echo "[+] Total URLs: $(wc -l < /tmp/urls.txt)"

# Step 6: Nuclei scan
nuclei -l /tmp/live.txt -t ~/nuclei-templates/ -severity critical,high,medium -o /tmp/nuclei.txt
```

### 将输出整理到目录

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
mkdir -p $RECON_DIR

# All outputs go here:
/tmp/subs.txt         → $RECON_DIR/subdomains.txt
/tmp/live.txt         → $RECON_DIR/live-hosts.txt
/tmp/urls.txt         → $RECON_DIR/urls.txt
/tmp/nuclei.txt       → $RECON_DIR/nuclei.txt
```

---

## 攻击面研判

### 在 URL 列表中寻找值得关注的目标

```bash
# Parameters worth testing
cat /tmp/urls.txt | grep -E "[?&](id|user|file|path|url|redirect|next|src|token|key|api_key)=" | tee /tmp/interesting-params.txt

# API endpoints
cat /tmp/urls.txt | grep -E "/api/|/v1/|/v2/|/v3/|/graphql|/rest/|/gql" | tee /tmp/api-endpoints.txt

# File upload endpoints
cat /tmp/urls.txt | grep -E "upload|file|attachment|document|image|avatar|photo|media" | tee /tmp/uploads.txt

# Admin/internal paths
cat /tmp/urls.txt | grep -E "/admin|/internal|/debug|/test|/staging|/dev|/management|/console" | tee /tmp/admin-paths.txt

# Authentication endpoints
cat /tmp/urls.txt | grep -E "/oauth|/login|/auth|/sso|/saml|/oidc|/callback|/token" | tee /tmp/auth-paths.txt
```

### gf 模式（快速分类）

```bash
# Install gf patterns: https://github.com/tomnomnom/gf
cat /tmp/urls.txt | gf xss | tee /tmp/xss-candidates.txt
cat /tmp/urls.txt | gf ssrf | tee /tmp/ssrf-candidates.txt
cat /tmp/urls.txt | gf idor | tee /tmp/idor-candidates.txt
cat /tmp/urls.txt | gf sqli | tee /tmp/sqli-candidates.txt
cat /tmp/urls.txt | gf redirect | tee /tmp/redirect-candidates.txt
cat /tmp/urls.txt | gf lfi | tee /tmp/lfi-candidates.txt
cat /tmp/urls.txt | gf rce | tee /tmp/rce-candidates.txt
```

---

## JS 分析

### SecretFinder（JS 包中的 API 密钥、令牌）

```bash
# Activate venv
source ~/tools/SecretFinder/.venv/bin/activate

# Scan a single JS file
python3 ~/tools/SecretFinder/SecretFinder.py -i "https://target.com/static/js/main.js" -o cli

# Scan all JS URLs found in recon
cat /tmp/urls.txt | grep "\.js$" | head -50 | while read url; do
  echo "=== $url ==="
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done

deactivate
```

### LinkFinder（隐藏在 JS 中的端点）

```bash
source ~/tools/LinkFinder/.venv/bin/activate

# Single JS file
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com/app.js" -o cli

# All pages (crawls JS from HTML)
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com" -d -o cli

deactivate
```

---

## 目录模糊测试

### ffuf — 标准模糊测试

```bash
# Directory discovery on a live host
ffuf -u "https://target.com/FUZZ" \
     -w ~/wordlists/common.txt \
     -mc 200,201,204,301,302,307,401,403 \
     -ac \
     -t 40 \
     -o /tmp/ffuf-dirs.json

# API endpoint discovery
ffuf -u "https://target.com/api/FUZZ" \
     -w ~/wordlists/api-endpoints.txt \
     -mc 200,201,204,301,302 \
     -ac \
     -t 20

# IDOR fuzzing with authenticated request
# Create req.txt with Authorization: Bearer TOKEN
ffuf -request /tmp/req.txt \
     -request-proto https \
     -w <(seq 1 10000) \
     -fc 404 \
     -ac \
     -t 10
```

---

## 目标评分 — 继续 / 放弃

投入时间之前先评分。分数 < 4 就跳过。

| 标准 | 分值 |
|---|---|
| 最高赏金 >= $5K | +2 |
| 用户基数大（>100K）或处理资金 | +2 |
| 项目上线不足 60 天 | +2 |
| 具备复杂功能：API、OAuth、文件上传、GraphQL | +1 |
| 近期有代码/功能变更（GitHub、changelog） | +1 |
| 私有项目（竞争较少） | +1 |
| 熟悉的技术栈 | +1 |
| 可获得源代码 | +1 |
| 有已公开披露报告可供研究 | +1 |

**< 4：** 跳过
**4-5：** 仅在无更优选择时
**6-8：** 不错 — 投入 1-3 天
**>= 9：** 极佳 — 最多投入 1 周

### 深入前的硬性终止信号

1. 最高赏金 < $500 → 不值得花时间
2. 近期报告全部是 N/A 或重复 → 已被漏洞挖掘者饱和
3. 范围仅包含静态营销页面 → 没有攻击面
4. 公司员工不足 5 人且没有收入 → 不会付款
5. 规则中明确排除你计划测试的漏洞类别

---

## 技术栈识别（2 分钟）

```bash
# Response headers reveal backend
curl -sI https://target.com | grep -iE "server|x-powered-by|x-aspnet|x-runtime|x-generator"

# Common signals:
# Server: nginx + X-Powered-By: PHP/7.4 → PHP backend
# Server: gunicorn OR X-Powered-By: Express → Python/Node.js
# X-Powered-By: ASP.NET → .NET
# Server: Apache Tomcat → Java
# X-Runtime: Ruby → Ruby on Rails

# Framework from JS bundle paths:
# /_next/static/ → Next.js
# /static/js/main.chunk.js → CRA (React)
# /packs/ → Ruby on Rails + Webpacker
# /__nuxt/ → Nuxt.js (Vue)
```

### 技术栈 → 首选漏洞类别映射

| 技术栈 | 首先挖掘 | 其次挖掘 |
|---|---|---|
| Ruby on Rails | 批量赋值（mass assignment） | IDOR（`:id` 路由） |
| Django | IDOR（ModelViewSet，无对象权限） | SSTI（mark_safe） |
| Flask | SSTI（render_template_string） | SSRF（requests 库） |
| Laravel | 批量赋值（$fillable） | IDOR（Eloquent，无归属校验） |
| Express（Node.js） | 原型污染 | 路径遍历 |
| Spring Boot | Actuator 端点（/actuator/env） | SSTI（Thymeleaf） |
| ASP.NET | ViewState 反序列化 | 开放重定向（ReturnUrl） |
| Next.js | 经由 Server Actions 的 SSRF | 经由 redirect() 的开放重定向 |
| GraphQL | 内省 → mutations 上的认证绕过 | 经由 node(id:) 的 IDOR |
| WordPress | 插件 SQLi | REST API 认证绕过 |

---

## 持续监控配置

每个目标配置一次。能在其他漏洞挖掘者之前提醒你。

### 新子域名告警（每日 cron）

```bash
#!/bin/bash
TARGET="target.com"
KNOWN="/tmp/$TARGET-subs-known.txt"

subfinder -d $TARGET -silent > /tmp/$TARGET-subs-fresh.txt
curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
  -H "Authorization: $CHAOS_API_KEY" \
  | jq -r '.[]' >> /tmp/$TARGET-subs-fresh.txt

# Diff against known
NEW=$(comm -23 <(sort /tmp/$TARGET-subs-fresh.txt) <(sort $KNOWN 2>/dev/null))

if [ -n "$NEW" ]; then
  echo "NEW SUBDOMAINS: $NEW"
  echo "$NEW" >> $KNOWN
fi

# Schedule: crontab -e → 0 8 * * * /bin/bash ~/monitors/subs-watch.sh
```

### GitHub 提交监控

```bash
#!/bin/bash
REPO="TargetOrg/target-app"
LAST_SHA="/tmp/$REPO-last-sha.txt"

CURRENT=$(curl -s "https://api.github.com/repos/$REPO/commits?per_page=1" | jq -r '.[0].sha')
KNOWN=$(cat $LAST_SHA 2>/dev/null)

if [ "$CURRENT" != "$KNOWN" ]; then
  echo "New commit on $REPO: $CURRENT"
  echo $CURRENT > $LAST_SHA
  # Get changed files
  curl -s "https://api.github.com/repos/$REPO/commits/$CURRENT" \
    | jq -r '.files[].filename' | grep -E "auth|middleware|route|permission|role|admin"
fi

# Schedule: */30 * * * * /bin/bash ~/monitors/github-watch.sh
```

---

## 端口扫描（常被跳过 — 不要跳过）

```bash
# naabu — fast port scanner from ProjectDiscovery
# Finds non-standard ports: 8080, 8443, 3000, 8888, 9000, etc.
cat /tmp/live.txt | awk '{print $1}' | naabu -port 80,443,8080,8443,3000,4000,5000,8000,8888,9000,9090,9200,6379 -silent | tee /tmp/open-ports.txt

# Why this matters: admin panels, debug services, internal APIs often run on alt ports
# Example wins: :8080/actuator/env (Spring Boot), :9200/_cat/indices (Elasticsearch), :6379 (Redis)
```

## JS 包中的密钥扫描

```bash
# trufflehog — high-signal secret detection with entropy analysis (TruffleSecurity's Go tool)
# Scans JS files and git repos. Install the real one, not the unrelated PyPI `trufflehog3`:
#   https://github.com/trufflesecurity/trufflehog  (brew install trufflehog, or the release binary)
trufflehog filesystem --only-verified recon/$TARGET/ 2>/dev/null

# SecretFinder — manual JS bundle scan (already in tools/)
source ~/tools/SecretFinder/.venv/bin/activate
cat /tmp/urls.txt | grep "\.js$" | head -100 | while read url; do
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done
deactivate

# Quick grep for common patterns in downloaded JS
wget -q -r -l 1 -A "*.js" -P /tmp/js-files/ "https://$TARGET" 2>/dev/null
grep -rn "api_key\|apiKey\|client_secret\|access_token\|private_key\|AWS_SECRET\|AKIA" /tmp/js-files/ 2>/dev/null
```

## 针对目标的 GitHub 检索技巧

```bash
# Search GitHub for hardcoded secrets before hunting the app
TARGET_ORG="TargetOrgName"  # Check their GitHub org

# Useful dorks (search on github.com):
# org:TARGET_ORG password
# org:TARGET_ORG api_key
# org:TARGET_ORG "Authorization: Bearer"
# org:TARGET_ORG .env
# org:TARGET_ORG "BEGIN RSA PRIVATE KEY"

# CLI with gh (GitHub CLI):
gh search code "api_key" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | jq '.'
gh search code "password" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | head -20

# GitDorker (if installed):
python3 ~/tools/GitDorker/GitDorker.py -t GITHUB_TOKEN -d ~/tools/GitDorker/Dorks/alldorksv3 -q "$TARGET" -org
```

## 30 分钟侦察流程

### 第 0-5 分钟：阅读项目页面

```
Note:
- ALL in-scope assets (every domain listed)
- Out-of-scope list (read carefully — common trap)
- Safe harbor statement
- Impact types accepted (some exclude "low")
- Average bounty amount (signals program generosity)
```

### 第 5-15 分钟：资产发现

运行上面的标准流水线。重点关注 live.txt 的输出。

### 第 15-25 分钟：攻击面测绘

运行上面的 gf 模式以及 interesting-params 的 grep。

### 第 25-30 分钟：手动探索

打开 Burp Suite。开启代理浏览应用：
1. 注册一个账号
2. 执行主要用户操作（创建/读取/更新/删除资源）
3. 记录 Burp 历史中的所有 API 调用
4. 寻找不在你 URL 列表中的端点

### 30 分钟后：排定优先级

```
Priority 1: API endpoints with ID parameters → IDOR candidates
Priority 2: File upload features → XSS/RCE candidates
Priority 3: OAuth/SSO flows → auth bypass candidates
Priority 4: Search/filter with user input → SQLi/SSRF/SSTI candidates
Priority 5: Admin/debug endpoints → auth bypass candidates
```

---

## 工具链回退（当 `dnsx` / `httpx` 崩溃时）

projectdiscovery 的 Go 二进制文件（`dnsx`、`httpx`、`naabu`）在 macOS arm64 上偶尔会因 cgo 与系统解析器的交互而触发 `SIGSEGV`。无论采用哪种安装方式，崩溃特征都相同 — `brew install` 和 `go install github.com/projectdiscovery/<tool>@latest` 生成的二进制文件都会在同一地址段错误。在真实评估项目中依赖它们之前，先做一次冒烟测试：

```bash
dnsx -version   # if SIGSEGV: use the dig fallback below
httpx -version  # if SIGSEGV: use the curl fallback below
```

### `dnsx` → `dig` 回退方案

```bash
# Replaces: dnsx -l subs.txt -a -resp -silent
while read s; do
  ips=$(dig +short +tries=1 +time=3 "$s" \
    | grep -E '^[0-9.]+$' \
    | paste -sd, -)
  [ -n "$ips" ] && echo "$s|$ips"
done < subs.txt
```

### `httpx` → `curl` 回退方案

```bash
# Replaces: httpx -l subs.txt -silent -status-code -title -tech-detect
while read s; do
  resp=$(curl -s -L -m 5 -o /tmp/body \
    -w "%{http_code}|%{url_effective}|%{header_server}" \
    "https://$s")
  code=$(echo "$resp" | cut -d'|' -f1)
  if [ "$code" != "000" ]; then
    title=$(grep -oE '<title[^>]*>[^<]*</title>' /tmp/body | head -1 | sed 's/<[^>]*>//g')
    echo "$s|$resp|$title"
  fi
done < subs.txt
```

**权衡：** 串行与并发的差异。回退方案处理约 24 个子域名需要 14 秒；同样负载在默认 50 线程的 `httpx` 上 2-3 秒即可完成。对于 VDP 规模的侦察（< 100 个子域名），回退方案足够用。对于大规模侦察（1000+），先修好工具链。

已对照 HackerOne 自己的 VDP 在 `docs/verification/recon-hackerone-vdp.md` 中验证。

---

## API 规范 / Swagger / OpenAPI 发现（2024-2026 攻击面）

API 规范端点是任何现代 .NET / Node / Python / Java 后端上性价比最高的侦察目标。规范会泄露每个端点、HTTP 方法、参数名 + 类型 + 格式、模型、校验规则 — 一份 JSON 形式的完整攻击地图。默认路由在生产环境中常常处于启用状态。**将这份词表加入目录模糊测试阶段**（在标准的 `common.txt` 扫描之后）。

### 默认发现路径词表（粘贴到 `swagger-paths.txt`）

```
# NSwag / Swashbuckle (ASP.NET Core)
/swagger
/swagger/
/swagger/index.html
/swagger/ui/index.html
/swagger/v1/swagger.json
/swagger/v2/swagger.json
/swagger/v3/swagger.json
/swagger/docs/v1
/swagger/docs/v2
/swagger-ui
/swagger-ui/
/swagger-ui.html
/swagger-resources
/swagger-resources/configuration/ui
/nswag
/nswag/index.html
/api/swagger
/api/swagger.json
/api/swagger/v1/swagger.json
/api/openapi
/api/openapi.json
/api/v1/swagger.json
/api/v2/swagger.json
/api-docs
/api-docs/swagger.json

# OpenAPI generic
/openapi
/openapi.json
/openapi.yaml
/openapi.yml
/openapi/v1.json
/openapi/v2.json
/openapi/v3.json
/.well-known/openapi.json

# Java / Spring (Springfox / springdoc)
/v2/api-docs
/v3/api-docs
/v3/api-docs.yaml
/v3/api-docs/swagger-config
/swagger-ui/index.html

# Python (FastAPI / Flask-RESTPlus / Connexion / DRF)
/docs
/docs/
/redoc
/redoc/
/openapi.json
/swagger.json
/swagger/?format=openapi
/swagger.yaml

# Express / Node / Hapi
/api-docs
/api-docs.json
/swagger.json
/swagger-stats
/graphql-docs

# GraphQL adjacent (often co-located)
/graphql
/graphiql
/playground
/altair
/voyager
/graphql/console
/graphql-explorer

# ReDoc / RapiDoc / Stoplight / alt UIs
/redoc
/redoc.html
/redoc-ui.html
/rapidoc
/rapidoc.html
/stoplight
/elements

# Misc / dev-leftover
/actuator
/actuator/openapi
/actuator/mappings
/q/openapi
/q/swagger-ui
/docs/swagger.json
/api/v1/docs
/api/v2/docs
/internal/swagger
/admin/swagger
/management/swagger
```

### 与标准流程的集成

```bash
# After live-hosts.txt is built (Phase 1 / 2), run:
ffuf -w swagger-paths.txt -u "https://FUZZ.target.com" -mc 200,302 -fs 0 -t 50 -o swagger-hits.json
# Or with httpx for content-aware filtering:
httpx -l live-hosts.txt -path swagger-paths.txt -mc 200 -mr "swagger|openapi" -json | tee swagger-hits.jsonl
# For every hit:
jq '.paths | keys' swagger.json > endpoints.txt
jq '.components.schemas' swagger.json > schemas.json   # mass-assignment field candidates
```

### 为何这对从侦察到挖掘的交接很重要

- **规范 → 批量 IDOR/BOLA** — `jq '.paths | keys' swagger.json` 的输出成为 `Autorize`/`ffuf` 逐用户测试的输入列表。
- **规范 → 批量赋值 payload 构造** — `components.schemas.UserUpdateDto` 枚举了 `isAdmin`、`emailVerified`、`tenantId`、`role`。
- **规范 → 隐藏端点发现** — `/internal/*`、`/debug/*`、`/v0/*`、`/legacy/*` 路由虽有文档，却从未做认证把关。
- **规范 → 按注入类别构造种子 payload** — 每个参数的类型 + 格式 + 枚举 + 最大长度意味着 payload 在到达汇聚点之前就能通过校验。对 ASP.NET Core 尤其有价值，因为其模型绑定器会在任何控制器逻辑执行之前拒绝格式错误的输入。

### 工具

- `kiterunner` — 原生支持读取 OpenAPI 规范，针对 API 生成请求。
- `sj`（Swagger Jacker）— 专为 Swagger 规范利用而打造。
- `apidetector`（brinhosa）— Swagger-UI 批量扫描器。
- `XSSwagger`（vavkamil）— 检测有漏洞的 Swagger UI 版本（CVE-2018-25031 系列）。
- `nuclei -t http/exposures/apis/` — 内置的默认规范路径模板。

### 反模式提醒

`/swagger` 返回 404/403 并不意味着没有暴露规范。许多 .NET 项目把规范路由在 `/api/swagger/v1/swagger.json` 而不是 `/swagger`。始终测试完整的路径清单，而不只是根路径。

完整的攻击链分析见 `hunt-api-misconfig` → `NSwag / Swagger / OpenAPI Spec Exposure`。

---

## 相关技能与组合

- **`offensive-osint`** — 当侦察需要基础流水线之外的具体探测 / 词表 / 正则时使用。工作流原语：本技能产出 URL 集合；`offensive-osint` 提供你要应用于该 URL 集合的密钥正则、GraphQL/Swagger 路径以及身份结构探测。
- **`osint-methodology`** — 当你需要为已发现的内容确定严重性评分标准时使用。工作流原语：侦察输出 `subdomains.txt` / `live-hosts.txt` / `urls.txt` 之后，按 `osint-methodology` 的发现项评分标准为每个资产打分，决定哪些形成发现项、哪些只保留在资产图谱中。
- **`hunt-subdomain`** — 当侦察发现过期的 CNAME / 悬空 DNS 时使用。工作流原语：`subdomains.txt` 中任何 CNAME 指向 S3 / GitHub Pages / Heroku / Shopify / Azure 的子域名都应自动交给 `hunt-subdomain` 进行接管验证。
- **`security-arsenal`** — 当 URL 集合已由 `gf` 分类并准备主动测试时使用。工作流原语：`gf xss/ssrf/sqli/idor` 的输出名称成为针对 `security-arsenal` payload 库的 payload 类别查询。
- **`bb-methodology`** — 当侦察完成、Phase 1 过渡到 Phase 2（测绘）时使用。工作流原语：将存活主机 + URL 集合交回 `bb-methodology` 的 Phase 2 进行端点测绘，并路由到 Phase 3 漏洞发现。

---

## 操作者笔记（Claude-BugHunter）

> 在引入的上游基础之上补充的来自实际评估的经验，以及 2026 年特有的新增内容。
> 来自真实授权评估的智慧 + 在本仓库 31+ 个技能领域的实际测试中的
> Phase 2 验证。上游流水线覆盖的是 WHAT（做什么）；
> 这一层覆盖的是 WHEN-IT-WORKS-vs-WHEN-IT-DOESN'T（何时有效、何时无效）。

### 跨 TLD 横向转移纪律

Phase 2C 的 HackerOne VDP 侦察从 `hackerone.com`（24 个子域名）横向走到了姊妹 TLD `hacker.one`（在 JS 包引用中又发现了 12 个子域名）。只枚举 `*.target.com` 的操作者会漏掉目标合法运营在另一个域名上的攻击面。

始终在 JS 包中 grep 看似合理的姊妹 TLD：

```bash
# pull all JS, grep for sibling-TLD candidates
for url in $(cat live-hosts.txt); do
  curl -s "$url" | grep -oE 'src="[^"]+\.js"' | sed 's/src="//;s/"//'
done | sort -u > js-urls.txt

# then on each JS file
for j in $(cat js-urls.txt); do
  curl -s "$j" | grep -oE '[a-z0-9.-]+\.(io|app|one|dev|test|cloud|ai|co)' | sort -u
done | sort -u > sibling-tld-candidates.txt
```

常见姊妹 TLD 模式：`target.com → target.io / target.app / target.one / target.dev / target.test / target-corp.com / target-cdn.net`。在将姊妹 TLD 视为范围内之前，务必通过 WHOIS 验证，或检查证书链是否信任同一内部 CA。

### 2026 年子域名词表优先级

在我们的 2024-2026 语料库中，针对企业 VDP 命中率最高的发现前缀：

```
mta-sts.*          api.*              docs.*
dev-*              staging-*          *-qa
*-stage            *-uat              events.*
portal.*           customer.*         partner.*
vendor.*           internal-*         admin-*
employee-*         hr.*               jobs.*
sso.*              auth.*             id.*
```

看起来像内部系统的子域名往往比营销站点暴露更多攻击面 — `partner.target.com` 和 `vendor-portal.target.com` 的认证常常比主应用更弱，因为它们是为“受信任的”外部用户而设的。标准 subfinder 运行结束后，始终用长尾词表补发一轮探测。

### 存活主机探测：如何快速识别技术栈指纹

`curl -sI <host>` 的响应头构成了 80% 的指纹信息：

- `Server:` — apache / nginx / cloudflare / kestrel（= .NET Core） / openresty / envoy
- `X-Powered-By:` — PHP 版本、ASP.NET 版本、Express.js
- `X-Drupal-Cache`、`X-Generator: Drupal 9` — Drupal
- `X-Generator: WordPress` — WordPress
- `Via:` — CDN 链路（1.1 varnish、1.1 cloudfront）
- `Set-Cookie:` 名称 — `JSESSIONID`（Java）、`PHPSESSID`（PHP）、`ASP.NET_SessionId`（.NET）、`connect.sid`（Express）、`laravel_session`（Laravel）

JS 包文件名模式：

- `/_next/static/` = Next.js
- `/_nuxt/` = Nuxt
- `/assets/static/` 且文件名含哈希 = Vite
- `/static/js/main.*.chunk.js` = Create React App
- `runtime.*.js + polyfills.*.js + main.*.js` = Angular CLI

侦察开始的前 10 秒就应该能猜出技术栈；其余时间用于定向测试。如果指纹自相矛盾（Server 显示 nginx，Set-Cookie 却显示 ASP.NET），说明你发现了一个反向代理前端 — 记下源站应用，供后续的走私/缓存攻击使用。

### GitHub Pages 404 与接管信号的区分

操作者常弄错的关键区别：

- **"Page not found · GitHub Pages"** 且 HTTP 404 表示仓库存在 — 不是接管。
- **"There isn't a GitHub Pages site here"** 表示仓库已删除 — 是接管的候选目标。

CloudFront 同理：

- **"Error - 404"** 且 `Server: CloudFront` = 分配存在，源站返回 404 — 不是接管。
- **"The request could not be satisfied"** 且 `X-Cache: Error from cloudfront` = 源站完全缺失 — 潜在接管。

Phase 2C 已实测验证了这两种模式。在提交接管发现项之前，始终检查确切的响应体字符串 — 接管扫描工具（subzy、subjack）会匹配多种指纹，并且在“仍归其所有、只是为空”的情况下经常误报。

### 工具链回退

本文件 Phase 2C 的补充内容中已有说明。快速提醒：dnsx/httpx 在 macOS arm64 上可能发生段错误；dig+curl 回退方案在处理 < 100 台主机时约 14 秒即可完成。当回退方案能让你得到相同的 URL 集合时，不要花一个小时去调试 Go 二进制文件的 panic。
