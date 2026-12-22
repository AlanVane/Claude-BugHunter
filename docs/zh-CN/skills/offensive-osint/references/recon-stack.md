> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/recon-stack.md](../../../../../skills/offensive-osint/references/recon-stack.md)

# 子域与基础设施侦察

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §27 + §28（2026-05-02 为体积/加载效率而重构）。

## 27. 子域来源技术栈（被动）

关于“2026 年哪些来源实际能返回有用数据”的实用参考，按召回率排序：

| 来源              | 层级         | 备注                                                               |
| ----------------- | ------------ | ------------------------------------------------------------------ |
| crt.sh            | Free         | 证书派生子域的最佳单一来源；**高峰时段经常 502 —— 见下方回退链**。 |
| VirusTotal        | Freemium     | 域名 → 被动 DNS 历史。                                             |
| AlienVault OTX    | Free         | 被动 DNS + URL 数据。                                              |
| Shodan            | Paid（低档） | 通过 `domain:` 过滤器做子域枚举。                                  |
| BinaryEdge        | Paid         | 与 Shodan 相当。                                                   |
| FOFA              | Freemium     | 中国侧覆盖强。                                                     |
| ZoomEye           | Freemium     | 与 Shodan 相当；CN 强。                                            |
| Netlas            | Paid         | 大规模 HTTP/DNS/证书转换。                                         |
| SecurityTrails    | Paid         | 被动 DNS + 资产发现。                                              |
| RapidDNS          | Free         | 公共被动 DNS。                                                     |
| Subfinder bundled | Free         | 通过一个 CLI 聚合 30+ 免费来源。                                   |
| Amass             | Free         | 相当，更彻底，更慢。                                               |
| Recon-ng          | Free         | 模块化框架；内置许多免费提供方。                                   |

**DNS AXFR 机会主义尝试：** 对发现的每一个名称服务器，尝试区域传送：

```
dig @<ns-host> <target-domain> AXFR
```

大多数 NS 会拒绝；不拒绝的 = 完整区域泄露（CRITICAL）。

**爆破层级：** 使用 Subfinder/Subbrute 对 `assetnote.io` 词表（维护最好的公开词表来源）进行爆破。

### 27.0.1 crt.sh 挂了？回退链（按顺序尝试）

crt.sh 跑在单台 nginx 后面、前方是繁忙的 Postgres；高峰时段出现 502 / 503 / 超时是常态。不要循环重试 —— 转换路径：

```bash
D="target.example"

# 1. Censys cert search (free 250 queries/month with key) — same data, different infra
censys search "names: ${D}" --index-type certificates --fields names | jq -r '.names[]' | sort -u

# 2. Cert Spotter API (sslmate) — free w/ rate limits
curl -sk "https://api.certspotter.com/v1/issuances?domain=${D}&include_subdomains=true&expand=dns_names" | \
  jq -r '.[].dns_names[]' | sort -u

# 3. CertStream archive (Calidog) — historical CT log mirror
curl -sk "https://crt.calidog.io/?q=${D}" | jq -r '.[].name_value' | sort -u

# 4. Subfinder bundled aggregator (uses 30+ sources internally — Chaos, Anubis, BinaryEdge, BufferOver, Censys, CertSpotter, Crobat, Crtsh, DNSDumpster, FOFA, Fullhunt, GitHub, HackerTarget, IntelX, PassiveTotal, Quake, Rapiddns, Shodan, Spyse, ThreatBook, ThreatMiner, URLScan, VirusTotal, WhoisXML, ZoomEye, etc.)
subfinder -d ${D} -all -recursive -silent

# 5. AlienVault OTX — free, no key
curl -sk "https://otx.alienvault.com/api/v1/indicators/domain/${D}/passive_dns" | \
  jq -r '.passive_dns[].hostname' | sort -u

# 6. ThreatMiner — free
curl -sk "https://api.threatminer.org/v2/domain.php?q=${D}&rt=5" | jq -r '.results[]'

# 7. URLScan — passive DNS via past scans
curl -sk "https://urlscan.io/api/v1/search/?q=domain:${D}" | \
  jq -r '.results[].page.domain' | sort -u

# 8. Anubis-DB / DNSDumpster (HTML scrape, last resort)
curl -sk -A "Mozilla/5.0" "https://anubisdb.com/anubis/subdomains/${D}" | jq -r '.[]'
```

PowerShell 版 crt.sh 包装器，带重试 + 回退到 Subfinder：

```powershell
function Get-Subs {
  param($D)
  for ($i=0; $i -lt 3; $i++) {
    try {
      $r = Invoke-WebRequest -Uri "https://crt.sh/?q=%25.$D&output=json" -UseBasicParsing -TimeoutSec 90 -UserAgent "Mozilla/5.0"
      return ($r.Content | ConvertFrom-Json | %{ $_.name_value -split "`n" } | %{ $_.Trim().ToLower() } | ?{ $_ -and $_ -notlike "*@*" -and $_ -notmatch "^\*\." } | Sort -Unique)
    } catch {
      "crt.sh attempt $($i+1) failed; sleep 5s..." | Out-Host
      Start-Sleep -Seconds 5
    }
  }
  "crt.sh down — pivot to Subfinder: subfinder -d $D -all -silent" | Out-Host
  return @()
}
```

### 27.1 子域 + 内容爆破的词表来源

| 来源                     | URL                                                                | 备注                                                                                                                       |
| ------------------------ | ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| **Assetnote Wordlists**  | `https://wordlists.assetnote.io/`                                  | 维护最好；定期更新。子域 top-N（1k、10k、100k、1M、10M）；按 CMS/框架划分的内容路径；按厂商划分（AWS、Azure、GitLab 等）。 |
| **SecLists**             | `https://github.com/danielmiessler/SecLists`                       | 庞大的合集。子域：`Discovery/DNS/subdomains-top1million-110000.txt`。内容：`Discovery/Web-Content/`。                      |
| **jhaddix all.txt**      | `https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056` | 长期维护的精选列表。                                                                                                       |
| **OneListForAll**        | `https://github.com/six2dez/OneListForAll`                         | 聚合型；非常大（数百万）。                                                                                                 |
| **dirsearch wordlists**  | `https://github.com/maurosoria/dirsearch`                          | 随工具捆绑。                                                                                                               |
| **raft-large-words.txt** | 位于 SecLists `Discovery/Web-Content/raft-large-words.txt`         | 久经考验的内容词表。                                                                                                       |
| **bo0om wordlist**       | `https://github.com/bo0om/wordlists`                               | 感知俄语。                                                                                                                 |
| **commonspeak2**         | `https://github.com/assetnote/commonspeak2-wordlists`              | 由 BigQuery commit 数据生成。                                                                                              |
| **fuzzdb**               | `https://github.com/fuzzdb-project/fuzzdb`                         | Fuzzing payload + 词表。                                                                                                   |
| **PayloadsAllTheThings** | `https://github.com/swisskyrepo/PayloadsAllTheThings`              | 按漏洞类别划分的 payload（更多用于后续利用，而非枚举）。                                                                   |
| **按目标定制**           | 不适用                                                             | 最佳实践：从目标自身内容派生一个定制词表（从其公开网站 + LinkedIn + 招聘页面提取每一个词 → 去重 → 作为种子）。             |

**规模指引：**

- **<10k 条目** → 快速子域检查（1–2 分钟）；用于机会主义/被动补充。
- **10k–100k 条目** → 标准深度（10–30 分钟）；作为默认爆破。
- **100k–1M 条目** → 彻底；当目标是已知的高价值评估项目时使用（1–4 小时）。
- **>1M 条目** → 穷尽式；留给为期数周的评估项目；预期会限流。

**工具：**

```bash
# Subfinder + brute-force with assetnote 100k
subfinder -d target.example -all -recursive | tee passive.txt
puredns bruteforce assetnote-best-dns-wordlist.txt target.example -r resolvers.txt | tee brute.txt
cat passive.txt brute.txt | sort -u > all-subs.txt

# Content brute-force on alive hosts
ffuf -u "https://target.example/FUZZ" -w raft-large-words.txt -mc 200,301,403 -t 50 -ac
```

---

## 28. 基础设施与攻击面 OSINT

- [Shodan](https://www.shodan.io/)、[Censys](https://search.censys.io/) —— 互联网设备 + 证书搜索。
- [GreyNoise](https://viz.greynoise.io/) —— 区分背景噪声与针对性扫描。
- [SecurityTrails](https://securitytrails.com/) —— 被动 DNS + 资产发现。
- [SpiderFoot](https://www.spiderfoot.net/) —— 自动化侦察 + 关联。
- [theHarvester](https://github.com/laramies/theHarvester) —— 子域、邮箱、元数据。
- [Recon-ng](https://github.com/lanmaster53/recon-ng) —— Web 侦察框架。
- [Amass](https://github.com/owasp-amass/amass) / [Subfinder](https://github.com/projectdiscovery/subfinder) —— 被动子域。
- [BuiltWith](https://builtwith.com/) —— 技术栈枚举。
- [Netlas](https://netlas.io/) —— 大规模 HTTP/DNS/证书转换。
- [BinaryEdge](https://www.binaryedge.io/) / [FOFA](https://fofa.so/) / [ZoomEye](https://www.zoomeye.org/) —— Shodan/Censys 的补充。
- [RiskIQ PassiveTotal](https://community.riskiq.com/) —— 被动 DNS/证书/主机转换。
- [Spur](https://spur.us/) —— IP 查询。
- [Robtex](https://www.robtex.com/) —— 被动 DNS + 基础设施。

### 28.1 ASN/BGP 与互联网测量

- [Hurricane Electric BGP Toolkit](https://bgp.he.net/)、[RIPEstat](https://stat.ripe.net/)、[BGPView](https://bgpview.io/)、[bgp.tools](https://bgp.tools/)、[PeeringDB](https://www.peeringdb.com/)。

**批量 IP → ASN —— 2026 年实际可用的方法：**

```bash
# Cymru bulk WHOIS (fastest; no rate-limit issues; no key required)
echo -e "begin\nverbose\n8.8.8.8\n1.1.1.1\nend" | nc whois.cymru.com 43
# Or one-shot:
whois -h whois.cymru.com " -v 8.8.8.8"

# RIPEstat (free; CORS-friendly; ~1 req/sec polite limit)
curl -sk "https://stat.ripe.net/data/network-info/data.json?resource=8.8.8.8" | jq '.data'

# bgp.tools per-IP API (free; light rate-limit; requires UA)
curl -sk -A "osint-recon/1.0 (contact@example.com)" "https://bgp.tools/api/ip/8.8.8.8" | jq .

# IPinfo Lite (free 50k req/month with free key)
curl -sk "https://ipinfo.io/8.8.8.8?token=<key>" | jq .
```

**注意：**

- `bgpview.io` API 有着激进且未文档化的速率限制（约每 IP 每分钟 1 次请求）；不适合批量。
- `bgp.he.net` 没有公开 API；只能 HTML 抓取 —— 脆弱。
- `PeeringDB` 用于机房/IX 信息，不用于逐 IP 的 ASN 查询。
- 批量（>50 个 IP）：使用上面的 **Cymru 批量格式**；它能在单个 TCP 会话中接受数百个 IP。

### 28.2 证书与 CT 监控

- [crt.sh](https://crt.sh/)、[Censys Certificates](https://search.censys.io/certificates)、[CertStream](https://certstream.calidog.io/)（实时 CT WebSocket）、[Rapid7 Open Data](https://opendata.rapid7.com/)、[Cert Spotter](https://sslmate.com/certspotter)（免费增值）。
- **Favicon mmh3 hash：** 跨主机聚类基础设施；搭配 Shodan/Censys 的 favicon 搜索发现共享基础设施。

### 28.3 Web 技术 / TLS / 指纹识别

- **httpx（ProjectDiscovery）** —— 兼容 Wappalyzer 的约 600 个签名、JARM、favicon mmh3、TLS 证书 SHA256、安全响应头、截图。推荐用于数千主机的单次探测包装器。
- **JARM** —— TLS 握手哈希；对每个服务器配置稳定；适合聚类。
- **Wappalyzer** 浏览器扩展或 CLI，用于技术枚举。

### 28.4 TLS 深度审计

除了证书 SAN + JARM 之外，还要检查密码套件、协议和配置质量。

**sslyze（最彻底）：**

```bash
pip install sslyze
sslyze --regular target.example:443
sslyze --json_out=tls.json target.example:443
```

报告内容：支持的协议（TLS 1.0/1.1/1.2/1.3）、每种协议的密码套件、证书链、OCSP、密钥信息、robot/heartbleed/lucky13/poodle/freak/logjam/drown/ccs/ticketbleed。

**testssl.sh（彻底且输出可读）：**

```bash
docker run --rm -ti drwetter/testssl.sh https://target.example
# Or native install: https://github.com/drwetter/testssl.sh
testssl.sh --jsonfile-pretty=tls-report.json target.example:443
```

**nmap 脚本替代方案（更轻量）：**

```bash
nmap --script ssl-enum-ciphers,ssl-cert -p 443 target.example
```

**检查以下问题：**

| 问题                                  | 严重性   | 需要留意的内容                      |
| ------------------------------------- | -------- | ----------------------------------- |
| 支持 TLS 1.0 / 1.1                    | MEDIUM   | 已弃用；PCI-DSS 禁止 TLS 1.0。      |
| 支持 SSL 3.0 / 2.0                    | HIGH     | 严重弃用。                          |
| 弱密码（RC4、3DES、CBC 模式）         | MEDIUM   | RC4 = NOMORE 攻击；3DES = SWEET32。 |
| 匿名 DH                               | HIGH     | 无认证。                            |
| 生产环境使用自签名证书                | MEDIUM   | 信任失败。                          |
| 证书已过期                            | MEDIUM   | 运维 + 信任失败。                   |
| 证书有效期过长（>397 天）             | LOW      | 自 2020 年起浏览器会警告。          |
| 覆盖关键主机的通配符证书              | INFO     | 若私钥泄露则带来运维风险。          |
| 密钥长度过弱（<2048 RSA、<256 ECDSA） | HIGH     | 密码学上过弱。                      |
| Heartbleed（CVE-2014-0160）           | CRITICAL | 内存泄露。                          |
| ROBOT（CVE-2017-13099）               | HIGH     | Bleichenbacher。                    |
| CCS 注入（CVE-2014-0224）             | HIGH     | OpenSSL 特有。                      |
| Ticketbleed（CVE-2016-9244）          | HIGH     | F5 特有的内存泄露。                 |
| 缺少 HSTS（见 §16.4）                 | MEDIUM   | 响应头审计。                        |

**JA3 / JA4 参考数据库：**

- [ja3er.com](https://ja3er.com) —— 社区维护的 JA3 → 客户端软件映射。
- [TLS Fingerprint DB](https://tlsfingerprint.io/) —— 研究聚合库。
- 服务器 JARM：在 Shodan 中搜索 `ssl.jarm:<hash>` 以发现共享基础设施 / 源站候选（见 §16.15）。

### 28.5 反向 DNS 扫描与 IPv6 枚举

当目标拥有一个 IP 段（其 ASN）时，对其进行枚举。

**反向 DNS 扫描（在范围内）：**

```bash
# Single /24
for i in $(seq 1 254); do
  IP="203.0.113.$i"
  PTR=$(dig +short -x $IP)
  [ -n "$PTR" ] && echo "$IP -> $PTR"
done

# Larger range with parallelism
prips 203.0.113.0/22 | xargs -I {} -P 50 sh -c 'PTR=$(dig +short -x {}); [ -n "$PTR" ] && echo "{} -> $PTR"'
```

**大规模 DNS 方式（更适合大网段）：**

```bash
# zdns: install via go install github.com/zmap/zdns/cmd/zdns@latest
prips 203.0.113.0/22 | zdns PTR
```

**仅 banner 扫描（无 DNS 往返）：**

```bash
# masscan + banner-grab
sudo masscan -p80,443 203.0.113.0/22 --rate=1000 --banners -oX masscan.xml
```

**IPv6 枚举：**

IPv6 的枚举传统较弱（巨大的地址空间排除了爆破），但 AAAA 记录和已知分配的前缀仍然有用。

```bash
# AAAA records for every discovered subdomain
for sub in $(cat all-subs.txt); do
  AAAA=$(dig +short AAAA $sub)
  [ -n "$AAAA" ] && echo "$sub -> $AAAA"
done

# IPv6 reverse DNS sweep is generally infeasible (2^64 host bits per subnet)
# Instead: extract IPv6 prefixes from the target's allocations
whois -h whois.cymru.com " -v target.example.com"   # gets ASN; then look up prefix
```

**BGP 路由观察：**

- **RouteViews** —— `http://archive.routeviews.org/`（免费；历史 BGP 路由表快照）。
- **RIPE RIS** —— `https://ris.ripe.net/`（免费；路由收集器）。
- 用它们检测针对目标前缀的路由劫持（防御性情报；有时也是 IOC）。

**从第三方 IP 做反向 DNS 转换：**

如果某个第三方在 PTR 记录中显示目标的域名（例如，某托管商的 IP 的 PTR 为 `customer-acme.example.com.hostingprovider.net`），那就成为同一托管商/数据中心内相邻客户基础设施的转换线索。

---
