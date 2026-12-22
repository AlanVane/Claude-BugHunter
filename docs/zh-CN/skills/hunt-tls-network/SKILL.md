---
name: hunt-tls-network
description: "Hunt TLS/SSL and DNS misconfigurations — missing HSTS (downgrade attack), weak cipher suites, expired/invalid certificates, mTLS bypass, missing SPF/DKIM/DMARC (email spoofing), DNS Zone Transfer (AXFR), dangling CNAME subdomain takeover, CAA records. Most of these are Info/Low on their own — this skill is opinionated about which findings actually pay (spoofable DMARC with delivered-to-inbox proof, AXFR returning internal hosts, dangling-CNAME takeover) versus which get rejected as best-practice noise (missing CAA, missing HSTS with no MitM position). Use during recon to find infrastructure weaknesses, and to TRIAGE them honestly before reporting."
report_count: 6
sources: portswigger_research, ssl_labs_research, hstspreload_org
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-tls-network/SKILL.md](../../../../skills/hunt-tls-network/SKILL.md)

# HUNT-TLS-NETWORK — TLS/SSL 与 DNS 安全

## 现实检查（先读）

这一类中的大多数发现都是 **Info/Low，且惯常被研判以"最佳实践"/"缺少加固"为由拒绝**。本技能的存在是为了防止你浪费一次提交。在此报告任何内容前先问两个问题：

1. **是否存在真实受害者和真实动作？** "缺少 HSTS"不是漏洞 — *从你实施 MitM 的受害者处捕获会话 cookie 的实证*才是。"缺少 CAA"永远不是你能够证明的漏洞。
2. **项目是否接受它？** 许多项目明确将缺少 SPF/DMARC、缺少安全响应头、无利用的弱加密套件以及 CAA 列为**范围外**。先读范围；在报告中引用范围内条款。

**这一类中真正会付款的内容（按顺序）：**

- **悬空 CNAME / 悬空 A 的子域接管** — 你控制 `target.com` 子域的内容。真实影响，真实赏金。（`hunt-subdomain` 深入涵盖；此处从 TLS/DNS 侦察角度覆盖。）
- **可伪造的 DMARC，通过实际投递到收件箱的邮件证明** — 不是 "p=none 存在"，而是一封来自 `ceo@target.com` 的真实邮件落入真实收件箱，且响应头中带有通过/none 的 DMARC 判定。
- **返回内部主机的 DNS AXFR** — 完整内部主机名/IP 地图。具体侦察价值，通常为 Medium。
- **内部服务上的 mTLS / 客户端证书绕过** — 无需证书即到达仅认证功能。真实授权绕过 = High。
- **有可用解密/MitM PoC 的已利用 TLS 弱点** — 在 2024-2026 年对已修补技术栈几乎从不可能远程实现；见阶段 1 注意事项。

**不会付款的内容（不要单独报告）：** 缺少 CAA、无 MitM PoC 的缺少 HSTS、仅缺少安全响应头、无利用的弱加密套件*支持*、非生产主机上的自签名证书、无降级受害者的 TLS 1.0/1.1 _启用_。

---

## 阶段 1 — TLS/SSL 审计

```bash
# Quick TLS test with testssl.sh
brew install testssl
testssl.sh --fast $TARGET 2>/dev/null | grep -E "CRITICAL|HIGH|MEDIUM|OK|NOT" | head -30

# Or use sslyze (Python)
pip3 install sslyze
python3 -m sslyze $TARGET --json_out /tmp/sslyze_$TARGET.json 2>/dev/null
cat /tmp/sslyze_$TARGET.json | python3 -m json.tool | grep -i "vulnerability\|insecure\|error" | head -20

# Check certificate expiry and chain
echo | openssl s_client -connect $TARGET:443 -servername $TARGET 2>/dev/null | \
  openssl x509 -noout -dates -subject -issuer 2>/dev/null

# Check for weak ciphers manually (a successful handshake = the cipher is OFFERED, not exploitable)
openssl s_client -connect $TARGET:443 -cipher RC4-SHA 2>/dev/null | grep -i "cipher\|handshake"
openssl s_client -connect $TARGET:443 -cipher DES-CBC3-SHA 2>/dev/null | grep -i "cipher\|handshake"

# Protocol downgrade surface — TLS 1.0/1.1 still negotiable?
openssl s_client -connect $TARGET:443 -tls1   2>/dev/null | grep -E "Protocol|Cipher"
openssl s_client -connect $TARGET:443 -tls1_1 2>/dev/null | grep -E "Protocol|Cipher"
```

**准确性/研判注意事项 — 不要过度声称 TLS 漏洞：**

- **提供 ≠ 可利用。** testssl/sslyze 标记 RC4、3DES 或 TLS 1.0 意味着服务器*可以协商*。这是加固发现，**不是**已证明的解密。没有 PoC 就是 Info/Low，且经常 OOS。
- **SWEET32 (CVE-2016-2183)** — 3DES 生日攻击。需要长寿命 TLS 会话、路径上的攻击者以及约数百 GB / 数小时的同密钥流量。在漏洞赏金中现实上无法证明；只报告 3DES 的*支持*，预期 Low/Info。
- **POODLE (CVE-2014-3566)** — SSLv3 CBC padding oracle。需要**实际启用 SSLv3**；现代技术栈几乎不提供它。用 `testssl.sh --poodle`（或 `nmap --script ssl-poodle`）确认 — 现代 OpenSSL 3.x 移除了 `-ssl3` 标志。如果 SSLv3 无法协商，就不存在 POODLE。
- **FREAK (CVE-2015-0204)** 和 **DROWN (CVE-2016-0800)** — 分别需要出口级 RSA / 共享 SSLv2 端点。两者都是你必须*证明存在*而非假设的前提条件。DROWN 需要在*某些*共享证书/密钥的主机上 SSLv2 可达 — 在声称之前用 `testssl.sh --drown`（或 `nmap --script sslv2-drown`）扫描证书的 SAN 列表；现代 OpenSSL 没有 `-ssl2` 标志。
- **Heartbleed (CVE-2014-0160)** — 如果你真的发现未修补的 OpenSSL 1.0.1 泄露内存，那*确实*是带真实 PoC 的 High/Critical（包含密钥/cookie 的转储）。用 `testssl.sh --heartbleed` 验证并捕获泄露字节；这是罕见的值得完整报告的 TLS 漏洞。

---

## 阶段 2 — HSTS 检查

```bash
# Check HSTS header on main domain and all subdomains
curl -sI "https://$TARGET/" | grep -i "strict-transport-security"
# Expected: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload

# Check critical subdomains (login, api, auth)
for sub in login auth api account pay www; do
  HSTS=$(curl -sI "https://$sub.$TARGET/" 2>/dev/null | grep -i "strict-transport-security")
  if [ -z "$HSTS" ]; then
    echo "[!] MISSING HSTS: https://$sub.$TARGET/"
  else
    echo "[OK] $sub.$TARGET: $HSTS"
  fi
done

# Check HTTP (non-HTTPS) redirect
curl -sI "http://$TARGET/" | grep -i "location"
# Should redirect to HTTPS immediately

# HSTS preload check
curl -s "https://hstspreload.org/api/v2/status?domain=$TARGET" | python3 -m json.tool 2>/dev/null
```

---

## 阶段 3 — DNS 区域传输（AXFR）

```bash
# Find nameservers
dig NS $TARGET +short

# Attempt zone transfer on each nameserver
for NS in $(dig NS $TARGET +short); do
  echo "=== Trying AXFR from $NS ==="
  dig AXFR $TARGET @$NS 2>/dev/null | grep -v "^;" | head -30
done

# Zone transfer via alternative tools
host -t AXFR $TARGET $(dig NS $TARGET +short | head -1) 2>/dev/null | head -30
nmap -sn --script dns-zone-transfer $TARGET 2>/dev/null | head -30

# If AXFR succeeds → full internal hostname map
# Look for: internal IPs, staging servers, admin hostnames, CI/CD servers
```

---

## 阶段 4 — 邮件安全（SPF/DKIM/DMARC）

```bash
# Check SPF record
dig TXT $TARGET +short | grep "v=spf1"
# Missing SPF → potential email spoofing

# Check DMARC
dig TXT _dmarc.$TARGET +short
# Missing DMARC → attacker can send as @target.com with no enforcement

# Check DKIM selectors (common: default, google, mail, k1)
for selector in default google mail k1 selector1 selector2 s1 s2 dkim; do
  RESULT=$(dig TXT $selector._domainkey.$TARGET +short 2>/dev/null)
  [ -n "$RESULT" ] && echo "DKIM selector found: $selector → $RESULT"
done

# --- Spoofability evaluation (heuristic only; PROOF is the swaks test below) ---
SPF=$(dig +short TXT $TARGET | tr -d '"' | grep -i "v=spf1")
DMARC=$(dig +short TXT _dmarc.$TARGET | tr -d '"' | grep -i "v=DMARC1")

# SPF "+all" / "all" with no qualifier = pass-everything = spoofable from any IP
echo "$SPF" | grep -Eq '[+ ]all($|[^-~?])' && echo "[CRITICAL] SPF passes all senders (+all)"
echo "$SPF" | grep -q "~all" && echo "[INFO] SPF softfail (~all) — may still deliver to inbox"
[ -z "$SPF" ] && echo "[INFO] No SPF record"

# Correct DMARC-absence check: test the variable for emptiness, do NOT pipe dig|wc -c
if [ -z "$DMARC" ]; then
  echo "[INFO] No DMARC record (no published policy)"
else
  POLICY=$(echo "$DMARC" | grep -oiE 'p=[a-z]+' | head -1)
  echo "[INFO] DMARC present: $POLICY"
  echo "$POLICY" | grep -qi "p=none" && echo "  -> p=none: monitors only, does NOT block spoofed mail"
  echo "$POLICY" | grep -qiE "p=(quarantine|reject)" && echo "  -> enforcing policy: spoofing likely blocked at receiver"
fi
```

**为什么原来的 `dig ... | wc -c | grep '^1$'` 检查是坏的：** 空的 `dig +short` 输出是零长度字符串；经 `wc -c` 管道通常产生 `0`，而周围换行处理依赖 shell，因此 `^1$` 匹配双向误判。始终捕获到变量并测试 `[ -z "$VAR" ]`。

### 可伪造性是接收方的决定，而非读记录练习

不要仅凭 `dig` 输出就报告"缺少 DMARC = 邮件伪造"。DMARC `p=none`（或不存在）意味着**发送域未发布强制策略** — 但**接收方**邮件提供商（Gmail、M365、项目自己的 MX）仍可能根据 SPF、自身启发式或 ARC 将你的伪造邮件送入垃圾箱或拒绝。唯一经得起研判的证明是一封**你投递到真实收件箱的邮件**。

```bash
# PROOF: send a spoofed mail and confirm INBOX delivery (use a tester account you own)
# Use an account on the receiver the program actually uses (check their MX: dig MX $TARGET)
swaks --to your-tester@gmail.com \
      --from "CEO <ceo@$TARGET>" \
      --header "Subject: [TEST] DMARC spoof PoC for $TARGET" \
      --body "Authorized bug-bounty test. Spoofed from-domain: $TARGET" \
      --server <an-smtp-relay-you-control-or-localhost>
```

**确认闸门 — 伪造 PoC 仅在你能展示以下内容时有效：**

1. 邮件落入**收件箱**（而非垃圾邮件/Spam），截图该文件夹。
2. 原始响应头：`Authentication-Results:` 显示 `dmarc=none|fail` 且邮件仍**已投递**（未退回）。退信或落入垃圾邮件文件夹不是发现 — 记录并继续。
3. 可见的 `From:` 向收件人显示 `@$TARGET`（头伪造，对钓鱼真正重要的那个），而不只是 `envelope-from` 花招。

严重性**最高为 Medium**，且仅在投递到收件箱时。许多项目直接将邮件认证发现标为 OOS — 先检查范围。

---

## 阶段 5 — 安全响应头审计

```bash
# Check all security headers
HEADERS=$(curl -sI "https://$TARGET/")

# Check each critical header
for HEADER in "Strict-Transport-Security" "Content-Security-Policy" "X-Frame-Options" \
              "X-Content-Type-Options" "Referrer-Policy" "Permissions-Policy"; do
  RESULT=$(echo "$HEADERS" | grep -i "$HEADER")
  if [ -z "$RESULT" ]; then
    echo "[MISSING] $HEADER"
  else
    echo "[OK] $HEADER: $RESULT"
  fi
done

# Automated security headers check
curl -s "https://securityheaders.com/?q=https://$TARGET&followRedirects=on" | \
  grep -oP "grade-\K[A-F+]" | head -3
```

---

## 阶段 6 — 证书透明度（子域发现）

```bash
# crt.sh — certificate transparency logs
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" | \
  python3 -m json.tool 2>/dev/null | grep "name_value" | \
  grep -oP '"name_value": "\K[^"]+' | \
  sed 's/\*\.//g' | sort -u > recon/$TARGET/ct-subdomains.txt

echo "[+] CT subdomains found: $(wc -l < recon/$TARGET/ct-subdomains.txt)"

# Compare with existing subdomain list
comm -23 <(sort recon/$TARGET/ct-subdomains.txt) \
         <(sort recon/$TARGET/subdomains.txt 2>/dev/null) | head -20
# New entries = recently issued certs = new services to investigate
```

---

## 阶段 6.5 — 悬空记录 → 子域接管（真正付款的发现）

这是整个技能中影响最高的项目。指向已下线第三方资源（S3 bucket、Azure CDN/App Service、GitHub Pages、Heroku、Fastly 等）的 CNAME/A 记录，让你可以认领该资源并从 `*.target.com` 提供内容。完整深度在 `hunt-subdomain`；此处是 TLS/DNS 侦察入口。

```bash
# For each subdomain from CT logs, resolve the CNAME chain and check for a live origin
while read sub; do
  CNAME=$(dig +short CNAME "$sub" | head -1)
  [ -z "$CNAME" ] && continue
  CODE=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 "https://$sub/" 2>/dev/null)
  echo "$sub -> $CNAME  [http $CODE]"
done < recon/$TARGET/ct-subdomains.txt | tee recon/$TARGET/cname-map.txt

# Flag CNAMEs that point at known takeoverable providers, then confirm the
# fingerprint string in the body (e.g. "NoSuchBucket", "There isn't a GitHub Pages site here",
# "Fastly error: unknown domain", "The specified bucket does not exist", Azure "Web App - Unavailable").
```

**验证闸门 — 接管声称要求你实际认领它：**

1. 确认悬空目标**未注册/可认领**（S3 bucket 名可用、Heroku 应用不存在等）— 仅提供商的错误指纹是必要但非充分的。
2. **自己注册该资源**并提供唯一 canary 文件，例如 `https://$sub/<random>.txt` 返回只有你知道的字符串。截图其通过合法 TLS 在受害者子域上提供。
3. PoC 后立即拆除；绝不让攻击者控制的内容留在目标域名上。

影响：cookie 范围窃取（为 `.target.com` 设置的 cookie）、OAuth `redirect_uri`/CORS 信任滥用、在受信来源上的钓鱼。通常 **High**（若位于 OAuth/SSO 重定向或共享会话 cookie 则 Critical）。

---

## 阶段 7 — CAA 记录（仅侦察信号 — 非可报告发现）

```bash
# CAA records DECLARE which CAs the domain owner permits to issue certs.
dig CAA $TARGET +short
dig CAA "*.$TARGET" +short
```

**不要将"缺少 CAA"作为漏洞报告。** 这是该类中最常见的误报。正确表述：

- **缺少 CAA 记录不会让任何攻击者获得证书。** 它只意味着所有者尚未*选择加入*限制哪些 CA 可签发。有无 CAA，攻击者仍需通过域控制验证（HTTP-01 / DNS-01 / 邮件） — 这需要已控制域、DNS 或 web root。
- "欺诈签发"场景需要 **CA 被攻陷或社工 CA** 误签发。这在几乎每个漏洞赏金项目中都超出范围，也不是你能证明的。CAA 强制是 CA 侧控制，而非攻击者面对的暴露面。
- CAA **至多是 Info 级加固**，且惯常以 Won't-Fix / OOS 关闭。若提及，放在侦察笔记附录；绝不要单独提交。

**CAA 侦察真正有用的地方（不是发现，只是情报）：** `issue`/`issuewild` 值告诉你组织使用哪个 CA（例如 `letsencrypt.org`、`digicert.com`、`amazon.com`）。这暗示自动化（ACME）以及*真正*接管（阶段 6.5 悬空记录）可能让你通过 DCV 铸造有效证书的位置，因为你会控制该主机。

---

## 阶段 8 — mTLS 绕过尝试

```bash
# Check if endpoint requires client certificate
curl -sk "https://$TARGET/internal/" 2>&1 | grep -i "ssl\|certificate\|403\|401"

# Try without client cert (should fail)
curl -sk --cert "" "https://$TARGET/internal/api" | head -5

# Try common bypass paths (some apps skip mTLS on health checks)
for path in /health /ping /status /metrics /api/health; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://$TARGET$path")
  echo "$path: $STATUS"
done

# Header-injection bypass — nginx/HAProxy/Envoy commonly terminate mTLS at the edge and
# forward the verdict as a request header the backend trusts. If the edge does NOT strip
# client-supplied copies of that header, you spoof a verified client. Try the real header
# names used by each proxy:
for combo in \
  "X-SSL-Client-Verify: SUCCESS|X-SSL-Client-S-DN: CN=admin" \
  "ssl-client-verify: SUCCESS|ssl-client-subject-dn: CN=admin" \
  "X-Client-Verify: SUCCESS|X-Client-DN: CN=admin,O=target" \
  "X-Forwarded-Client-Cert: By=spiffe://x;Hash=0;Subject=\"CN=admin\""; do
  H1="${combo%%|*}"; H2="${combo##*|}"
  echo "== $H1 / $H2 =="
  curl -sk "https://$TARGET/internal/api" -H "$H1" -H "$H2" -o /dev/null -w "%{http_code}\n"
done
```

**mTLS 绕过验证 — 这是真实授权绕过，所以证明访问权，而非仅状态码：**

- `200` 可能是通用页面。确认你到达了**仅认证功能**：展示没有客户端证书不可能获得的数据/动作（例如仅管理员对象、仅内部响应体）。
- 区分*服务器策略*与*服务器状态*：带伪造头从 `403` 翻转为 `200` 是有意义的；带与不带头都为 `200` 意味着该路径从未受保护（无发现）。
- 对绕过路径角度（`/health`、`/metrics`）：只有该端点暴露**敏感数据**（内部 IP、构建秘密、暴露内部拓扑的 Prometheus 指标）时才是发现 — 空 `200 OK` 健康探测不是。
- 在 Burp Repeater 中捕获请求/响应对，使伪造头 → 特权响应无歧义。

---

## 链式表

下表的严重性根据研判实际接受的内容校准。它们刻意保守；不要在报告中夸大。

| TLS/DNS 发现                                     | 现实独立严重性       | 说明 / 什么会提高它                                                                              |
| ------------------------------------------------ | -------------------- | ------------------------------------------------------------------------------------------------ |
| 悬空 CNAME 子域接管（已认领 + canary 已提供）    | **High**             | 若位于 OAuth `redirect_uri`/SSO 或共享 `.target.com` 会话 cookie 则 Critical                     |
| mTLS / 客户端证书绕过到达认证功能                | **High**             | 必须展示特权数据/动作，而非仅 200                                                                |
| AXFR 返回内部主机/IP                             | **Medium**           | 侦察价值；与内部服务发现配对                                                                     |
| 可伪造 DMARC，**投递到真实收件箱**（PoC 响应头） | **Medium**           | 常 OOS — 检查范围；要求收件箱（非垃圾邮件）+ 已投递。_仅凭 `dig` 读到 `p=none` = Info，不要提交_ |
| Heartbleed / 捕获到秘密的实时内存泄露            | **High–Critical**    | 仅在拥有包含密钥/cookie 的实际转储时                                                             |
| 认证子域缺少 HSTS                                | **Low / Info**       | 不是 High — 利用需要你无法远程证明的主动 MitM 位置；仅在拥有可用降级捕获 PoC 时报告              |
| 弱加密套件*支持*（RC4/3DES/SWEET32）且无解密 PoC | **Info / Low**       | 仅加固；经常 OOS                                                                                 |
| 缺少 CAA                                         | **Info（不要提交）** | 缺失并不促成签发；攻击者无法证明                                                                 |

---

## 工具

```bash
# testssl.sh — comprehensive TLS audit
brew install testssl
testssl.sh $TARGET

# sslyze — Python TLS scanner
pip3 install sslyze

# MXToolbox for email security
curl -s "https://mxtoolbox.com/api/v1/Lookup/spf?argument=$TARGET" 2>/dev/null

# dmarc-inspector
curl -s "https://dmarcian.com/dmarc-inspector/?domain=$TARGET" 2>/dev/null
```

---

## 验证

每个发现仅随列出的证明提交 — 绝不只交 `dig`/响应头输出。

- **子域接管：** 你注册了悬空资源并通过 `https://sub.target.com/` 提供带合法 TLS 的唯一 canary。截图 + canary 字符串。（之后拆除。）
- **mTLS 绕过：** 伪造的客户端验证头返回要求证书路径原本拒绝的*特权*数据/动作。Burp 请求/响应对。
- **AXFR：** 区域传输从权威 NS 返回内部主机名/IP。完整记录。
- **DMARC 伪造：** swaks 发送的邮件带 `From: @target.com` 并**投递到真实收件箱**（非垃圾邮件），附上原始 `Authentication-Results` 响应头。退信或垃圾邮件落点是无效发现。
- **HSTS 缺失：** 仅在拥有可用降级 PoC 于明文上捕获受害者 cookie 时可报告 — 否则是最佳实践噪音。

**严重性（保守 — 与链式表一致）：**

- 子域接管（已认领）：High（OAuth/SSO 重定向或共享会话 cookie 时 Critical）
- mTLS 绕过至认证功能：High
- AXFR 返回内部主机：Medium
- DMARC 伪造投递到收件箱：Medium（常 OOS — 核实范围）
- 认证缺少 HSTS（带降级 PoC）：Low–Medium；无 PoC：Info
- 无解密 PoC 的弱加密套件支持：Info–Low
- 仅缺少安全响应头 / 缺少 CAA：Info（通常不提交）

**提交前范围闸门：** 提交此处任何项目之前，确认项目未将其列为范围外（邮件认证、缺少头、无利用弱 TLS 以及 CAA 常为 OOS）。在报告中引用范围内条款。
