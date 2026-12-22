> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/verification/recon-hackerone-vdp.md](../../verification/recon-hackerone-vdp.md)

# 验证 — 阶段 2C：HackerOne VDP 侦察（真实生产目标）

> 针对具有广泛 VDP 范围的真实生产目标测试 `offensive-osint` + `osint-methodology` + `web2-recon`。仅侦察——不进行漏洞利用。发现项是任何人都能重新推导的公开可观察攻击面细节。

## 目标

`hackerone.com` 和 `*.hackerone.com`。HackerOne 运营自己的 VDP——范围广泛，无赏金但有致谢。允许侦察；利用需要标准的负责任披露路径。本演练只执行被动 + 轻度主动侦察（DNS、HTTP HEAD/GET、JS 端点提取）——都是普通用户也能运行的技术。

## 工具链现实检查

技能引用标准侦察工具链——`subfinder`、`dnsx`、`httpx`、`katana`、`nuclei`——由 `offensive-osint/references/tooling-install.md` 支持。在运行侦察前，我们安装并探测每个工具。

| 工具           | Brew 安装                | 本 Mac（Darwin 25.4 arm64）上的结果     | Go 安装                                 | 结果                 |
| -------------- | ------------------------ | --------------------------------------- | --------------------------------------- | -------------------- |
| `subfinder`    | `brew install subfinder` | ✓ 可用                                  | n/a                                     | n/a                  |
| `dnsx`         | `brew install dnsx`      | ✗ **cgo 执行中 SIGSEGV at 0x1891771a8** | `go install .../dnsx/cmd/dnsx@latest`   | ✗ **同样的 SIGSEGV** |
| `httpx`        | `brew install httpx`     | ✗ **同样的 SIGSEGV**                    | `go install .../httpx/cmd/httpx@latest` | ✗ **同样的 SIGSEGV** |
| `dig`（回退）  | system                   | ✓ 可用                                  | n/a                                     | n/a                  |
| `curl`（回退） | system                   | ✓ 可用                                  | n/a                                     | n/a                  |

无论安装方式如何，两个二进制文件都在同一地址（`0x1891771a8`）崩溃。这是此 macOS arm64 构建上的系统级 cgo 问题，不是二进制分发问题。

**崩溃签名：**

```
SIGSEGV: segmentation violation
PC=0x1891771a8 m=0 sigcode=2 addr=0x0
signal arrived during cgo execution
```

可能原因（本次未诊断）：Darwin 系统库不匹配影响 Go 的网络解析器，或代理/拦截干扰 DNS 调用（此机器上运行着 Burp Suite）。

### 技能栈的验证发现

`offensive-osint/references/tooling-install.md` 将 `dnsx` 和 `httpx` 引用为一步安装。在此系统上两者都崩溃。真正可用于评估项目的工具栈必须做到：

1. **记录 dig+curl 回退方案**，用于 projectdiscovery 二进制文件失败的环境
2. **在安装参考中添加冒烟测试步骤**——“运行 `httpx -version`；若 SIGSEGV，切换到 dig+curl”

记录为 `web2-recon` 和 `offensive-osint` 中的内容缺口。将在本次验证结束时修复。

## 侦察演练（dig + curl 回退）

### 步骤 1 — 被动子域名枚举（`subfinder`）

```bash
subfinder -d hackerone.com -silent | sort -u > /tmp/h1-subs.txt
```

结果：**不到 2 秒内 24 个唯一子域名**（仅被动来源——无 DNS 暴力破解）。

```
a.ns.hackerone.com
api.hackerone.com
autodiscover.hackerone.com
b.ns.hackerone.com
design.hackerone.com
docs.hackerone.com
events.hackerone.com
go.hackerone.com
gslink.hackerone.com
info.hackerone.com
links.hackerone.com
mail.hackerone.com
mail2.hackerone.com
managed.hackerone.com
mta-sts.forwarding.hackerone.com
mta-sts.hackerone.com
mta-sts.managed.hackerone.com
my.hackerone.com
ns.hackerone.com
ns2.hackerone.com
ns3.hackerone.com
support.hackerone.com
websockets.hackerone.com
www.hackerone.com
```

### 步骤 2 — DNS 解析（`dig` 回退替代 `dnsx`）

```bash
while read sub; do
  ips=$(dig +short +tries=1 +time=3 "$sub" \
    | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' \
    | tr '\n' ',' | sed 's/,$//')
  [ -n "$ips" ] && echo "$sub|$ips"
done < /tmp/h1-subs.txt
```

结果：**24 个中 10 个解析成功**，耗时 **2 秒**：

```
a.ns.hackerone.com               | 162.159.0.31
api.hackerone.com                | 104.18.36.214, 172.64.151.42
b.ns.hackerone.com               | 162.159.1.31
docs.hackerone.com               | 104.18.36.214, 172.64.151.42
gslink.hackerone.com             | 18.66.63.51, 18.66.63.94, 18.66.63.96, 18.66.63.105
mta-sts.forwarding.hackerone.com | 185.199.108-111.153 (GitHub Pages IPs)
mta-sts.hackerone.com            | 185.199.108-111.153
mta-sts.managed.hackerone.com    | 185.199.108-111.153
support.hackerone.com            | 162.159.140.147, 172.66.0.145
www.hackerone.com                | 172.64.151.42, 104.18.36.214
```

14 个子域名未解析——可能是已退役记录、仅内部记录或 MTA-STS 占位符。

### 步骤 3 — HTTP 探测（`curl` 回退替代 `httpx`）

```bash
while read sub; do
  resp=$(curl -s -L -m 5 -o /tmp/body.html \
    -w "%{http_code}|%{header_server}|%{url_effective}" \
    "https://$sub")
  code=$(echo "$resp" | cut -d'|' -f1)
  if [ "$code" != "000" ]; then
    title=$(grep -oE '<title[^>]*>[^<]*</title>' /tmp/body.html | head -1 | sed 's/<[^>]*>//g')
    echo "$sub|$resp|$title"
  fi
done < /tmp/h1-subs.txt
```

结果：**14 秒内 8 个 HTTP 存活主机**：

| 子域名                             | 状态码              | 标题                            | 备注                       |
| ---------------------------------- | ------------------- | ------------------------------- | -------------------------- |
| `api.hackerone.com`                | 200                 | "HackerOne API"                 | 公共 API——已知正常         |
| `docs.hackerone.com`               | 200                 | "HackerOne Help Center"         | 文档                       |
| `gslink.hackerone.com`             | 404                 | "404 Not Found"                 | 主机存在，无默认路由       |
| `mta-sts.forwarding.hackerone.com` | 404                 | "Page not found · GitHub Pages" | **GitHub Pages——仓库存在** |
| `mta-sts.hackerone.com`            | 404                 | "Page not found · GitHub Pages" | GitHub Pages               |
| `mta-sts.managed.hackerone.com`    | 404                 | "Page not found · GitHub Pages" | GitHub Pages               |
| `support.hackerone.com`            | 302 → freshdesk.com | "Page not found · GitHub Pages" | Freshdesk OAuth 重定向     |
| `www.hackerone.com`                | 200                 | "HackerOne · Leader in CTEM"    | 主站点                     |

### 侦察演练揭示的内容

1. **GitHub Pages 上的 MTA-STS 记录。** 三个 `mta-sts.*` 子域名返回 GitHub Pages 的“Page not found”——意味着配置了 GitHub Pages 站点，但没有提供 `mta-sts.txt` 文件。依据 `hunt-subdomain` 指纹表：

   - “There isn't a GitHub Pages site here” → 接管向量（仓库已删除）
   - “Page not found · GitHub Pages” → 仓库存在，只是返回 404——**不是接管**

   这正是 `hunt-subdomain` 的 27 提供商指纹表旨在处理的区别。技能正确导向“这不是接管，不要报告”。

2. **`support.hackerone.com` 上的 Freshdesk OAuth 流程。** 重定向到 `h1-helpdesk.myfreshworks.com/oauth/authorize?...` 是 `hunt-oauth` 中的典型 OAuth 攻击面。值得探测 `redirect_uri` 校验宽松、`state` 参数缺失或 PKCE 降级——不过这是 HackerOne 自己的 VDP，他们很可能已全部加固。

3. **CDN 指纹 = Cloudflare（104.18.x.x、162.159.x.x、172.64.x.x、172.66.x.x）。** 主要主机的 Cloudflare 前端。源站发现是 `offensive-osint/references/recon-techniques.md` 中的已知侦察模式（例如通过 Censys SSL 证书匹配查找 CDN 背后的源 IP）。

4. **hackerone.com 的 NS 记录指向 Cloudflare 管理的名称服务器**（a.ns/b.ns/ns.hackerone.com → 162.159.x.x）。标准模式。没有暴露的 BIND。

### 步骤 4 — JS 端点提取 + 技术栈指纹

```bash
curl -s -L https://www.hackerone.com/ > /tmp/h1-main.html
grep -oE 'src="[^"]+\.js[^"]*"' /tmp/h1-main.html | sort -u | head
```

响应头（干净）：

```
$ curl -sI https://www.hackerone.com/ | grep -iE "drupal|cache|server|via"
x-drupal-cache: MISS
x-drupal-dynamic-cache: MISS
via: 1.1 varnish, 1.1 varnish
server: cloudflare
```

**技术栈指纹：** Drupal（依据 `x-drupal-cache` + `/core/assets/`、`/modules/contrib/` 等 JS 资源路径），前端为 Cloudflare → Varnish。较新 Drupal 省略了 `X-Generator` 头，但 `x-drupal-cache` 头仍是明显线索。可通过探测 `/core/install.php`（返回 200——已安装重定向）、`/core/CHANGELOG.txt`（此处为 404——已打补丁的较新 Drupal）以及观察 JS bundle 命名模式来缩小版本范围。

### 步骤 5 — 跨 TLD 转向 `hacker.one`

主页面引用了 `https://ma.hacker.one/js/forms2/js/forms2.min.js`——一个**姊妹 TLD**。`hacker.one` 也在 HackerOne 的 VDP 范围内。

```bash
curl -s "https://crt.sh/?q=%25.hacker.one&output=json" \
  | jq -r '.[].name_value' | sort -u
```

在 hacker.one 上发现 12 个唯一子域名：

```
*.hacker.one
events.hacker.one
go.hacker.one
hacker.one
info.hacker.one
ma.hacker.one
sales.hacker.one
signatures.hacker.one
test.hacker.one
trust.hacker.one
www.info.hacker.one
www.test.hacker.one
```

探测结果：

| 子域名                                   | DNS                                            | HTTP                 | 备注                                                                      |
| ---------------------------------------- | ---------------------------------------------- | -------------------- | ------------------------------------------------------------------------- |
| `trust.hacker.one`                       | 34.36.127.37 (Google Cloud)                    | 200                  | “HackerOne's Assurance Profile”——**合规信任门户**，相对主应用是新颖攻击面 |
| `sales.hacker.one`                       | 50.112.x.x, 52.11.x.x, 35.84.x.x (AWS us-west) | 000                  | DNS 解析到活跃的 AWS 主机但无 HTTP——TCP 过滤或非标准端口。值得端口扫描。  |
| `go.hacker.one`                          | 104.17.x.x (Cloudflare)                        | 404 "Page not found" | Cloudflare 前端，可能是短链接 / 重定向服务                                |
| `events.hacker.one`                      | 18.164.x.x (AWS CloudFront)                    | 404 "Error - 404"    | 旧活动微站点——过期的 CloudFront 分发                                      |
| `info.hacker.one`                        | 104.18.x.x (Cloudflare)                        | 200                  | 重定向到 `www.hackerone.com`（营销别名）                                  |
| `ma.hacker.one`                          | 104.17.x.x (Cloudflare)                        | 200                  | Marketo 自动化。重定向到 www。                                            |
| `hacker.one`                             | 104.18.x.x (Cloudflare)                        | 200                  | 重定向到 www。                                                            |
| `test.hacker.one`, `www.test.hacker.one` | NO DNS RESPONSE                                | n/a                  | 证书透明度产物——记录已删除                                                |

**技能栈揭示的关键侦察发现：**

1. **`trust.hacker.one` 位于 Google Cloud**（不像其余在 Cloudflare）。不同技术栈、不同补丁周期、不同防御者——操作上值得注意。`osint-methodology` 的“29 类资产图”会将其归入单独集群。

2. **`sales.hacker.one` DNS 可解析但 HTTP 不可达**——正是 `hunt-subdomain` 流程引导操作者关注的模式：“DNS 存在，无 HTTP——检查非标准端口、仅内部服务，或现在被防火墙限制的预发布环境。”真实评估中值得端口扫描。

3. **从 `www.hackerone.com` JS 发现 `*.hacker.one` 跨 TLD 引用**——只枚举 `*.hackerone.com` 的操作者会完全漏掉 `hacker.one`。技能的纪律（通过 JS / 证书透明度发现跨 TLD）捕获了它。

4. **`events.hacker.one` 在过期 CloudFront 上**——可能是子域名接管候选。依据 `hunt-subdomain` 指纹表：`Server: CloudFront` 的 "Error - 404" 不是接管指标（CloudFront 404 意味着分发存在但没有行为匹配）。对比 "The request could not be satisfied" 加 `X-Cache: Error from cloudfront`，后者**可能**是接管。技能正确区分。

## 技能验证 — 通过项

- **`offensive-osint` 的被动侦察栈**（subfinder + crt.sh + dig）——如描述般工作。子域名枚举在数秒内发现 24 个主机且零噪声。
- **`osint-methodology` 的资产图思路**——DNS 解析 + HTTP 探测 + 标题提取匹配方法论描述的“29 类资产图”。
- **`hunt-subdomain` 的指纹表**——正确区分“page not found GitHub Pages”（仓库存在，无接管）与“no GitHub Pages site here”（可删除，接管向量）。
- **`web2-recon` 的 `subfinder | dnsx | httpx` 流水线**——流水线结构匹配；只是本 Mac 上工具实现失败。

## 技能验证 — 失败项

### 工具链安装缺口（相当于 P3）

`dnsx` 和 `httpx` 在此 macOS arm64 安装上都以 SIGSEGV 崩溃。Brew 和 Go 都产出损坏的二进制。技能栈说“安装这些工具”，但在此系统上它们无法运行。在真实评估中，这样的硬件配置会让候选测试者只能退回手动方案。

### 缺少回退文档

技能没有记录在 projectdiscovery 二进制失败时使用 `dig + curl` 作为官方回退方案。操作者必须自己推导。**修复方案是向 `web2-recon` 和 `offensive-osint/references/tooling-install.md` 增加 30 行。**

## 效率对比

由于 dnsx/httpx 都崩溃，有意义的对比是 dig+curl 实际交付的能力与 dnsx/httpx 本应提供的：

| 指标                  | dig + curl（手动循环） | dnsx + httpx（若可用）      |
| --------------------- | ---------------------- | --------------------------- |
| 24 个子域名 DNS 解析  | 2 秒                   | < 1 秒（异步解析器）        |
| 24 个子域名 HTTP 探测 | 14 秒                  | 2-3 秒（并发 goroutine）    |
| 输出格式              | 管道分隔文本           | JSON / 行分隔               |
| 线程                  | 串行（一次 1 个）      | 并发（默认 50 线程）        |
| 技术识别              | 手动标题 grep          | 内置指纹（Wappalyzer 风格） |
| WAF 检测              | 手动                   | 内置                        |

**评估项目就绪度结论：**

- **VDP 规模侦察（< 100 个子域名）：** dig+curl 完全够用。14 秒成本可接受。
- **大规模侦察（1000+ 个子域名）：** 由于并发，dnsx/httpx 快 10-20 倍。在真实评估前值得修复操作者工作站。

## 要应用于技能内容的修复

添加到 `web2-recon/SKILL.md`（新的“Toolchain fallback”部分）：

```markdown
## Toolchain fallback (when dnsx/httpx don't run)

dnsx and httpx are Go binaries that occasionally crash on Darwin arm64 due to
cgo + system-resolver interactions. If `dnsx -version` or `httpx -version`
SIGSEGVs on your operator workstation, fall back to:

# Replace `dnsx -a -resp` with:
while read s; do
  ips=$(dig +short +tries=1 +time=3 "$s" | grep -E '^[0-9.]+$' | paste -sd, -)
  [ -n "$ips" ] && echo "$s|$ips"
done < subs.txt

# Replace `httpx -title -status-code` with:
while read s; do
  curl -s -L -m 5 -o /tmp/b -w "$s|%{http_code}|%{header_server}\n" "https://$s"
done < subs.txt
```

性能取舍：串行 vs 并发。对 < 100 个主机可接受。

## 结论

**通过（PASS），但有注意事项。** 侦察技能栈的逻辑合理——subfinder + DNS + HTTP 探测 + 标题提取在不到 30 秒内对真实生产目标给出了可用的攻击面情报。工具链失败是真实的，但由文档化回退方案缓解（将在同一个 PR 中添加）。
