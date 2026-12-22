---
name: hunt-subdomain
description: Hunting skill for subdomain takeover vulnerabilities. Includes modern provider fingerprints — Microsoft Azure DevOps `cloudapp.azure.com` regional-pool re-issue (1-click OAuth ATO via wildcard `reply_to`, Binary Security), Zendesk help-desk takeover → email interception → password reset chain (0xprial writeup), Vercel `cname.vercel-dns.com` deleted-project takeover, plus general Fastly CDN service re-attach and S3 dangling-bucket cookie-scope techniques. Use when hunting subdomain takeover — emphasis on ATO-chain primitives (OAuth `redirect_uri`, cookie-domain, email DNS).
sources: github, hackerone_public, binarysecurity_research, can-i-take-over-xyz_research
report_count: 9
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-subdomain/SKILL.md](../../../../skills/hunt-subdomain/SKILL.md)

## 皇冠明珠目标

子域接管价值高，因为攻击者能够从一个**可信的、公司拥有的域名**提供内容 — 同时绕过浏览器同源信任、网络钓鱼过滤器和用户怀疑。

**赔付最高的上下文：**

- 大型 SaaS 品牌的子域（Shopify、Snapchat、Mozilla、Yelp），其可信域名带有用户会话上下文
- 由 CDN 支撑的子域（Fastly、CloudFront），其 CNAME 指向无人认领的源站
- 第三方服务集成：UserVoice、WordPress.com、GitHub Pages、GitLab Pages、Heroku、Zendesk
- 预览/预发布/开发子域（`new.`、`preview.`、`course.`、`delivery.`、`addons-preview.`）— 在功能上线后被废弃
- 用于 OAuth 重定向 URI 或 SSO 端点的子域 — 这些赔付最高

**最重要的资产类型：**

- 指向已下线第三方服务的 CNAME 记录
- 委派给废弃区域的 NS 记录
- 指向未分配云 IP 的 A 记录（较少见）
- 带有未认领项目命名空间的 GitLab/GitHub Pages

---

## 攻击面信号

**DNS 信号：**

- `CNAME` 指向 `*.github.io`、`*.gitlab.io`、`*.fastly.net`、`*.herokudns.com`、`*.wordpress.com`、`*.uservoice.com`、`*.zendesk.com`、`*.s3.amazonaws.com`、`*.azurewebsites.net`、`*.netlify.app`
- CNAME 目标返回 NXDOMAIN 或 `SERVFAIL`，而父记录仍然存在
- NS 记录委派给区域已不再注册的注册商

**HTTP 响应信号：**

- `"There isn't a GitHub Pages site here"`
- `"NoSuchBucket"`（S3）
- `"The specified bucket does not exist"`
- `"No such app"`（Heroku）
- `"Sorry, this shop is currently unavailable"`（Shopify）
- `"This UserVoice subdomain is available"`
- `"Do you want to register"`（任意域名停放页面）
- 带有提供商特有错误模板的 HTTP 404
- Fastly：`"Fastly error: unknown domain"`
- `"404 Web Site not found"`（Azure App Service）

**技术栈信号：**

- 响应头：`X-Served-By: cache-*`（Fastly）、`X-GitHub-Request-Id`、`Server: Netlify`
- `CNAME` 链解析到提供商基础设施，但返回提供商的 404
- SSL 证书签发给提供商通配符（`*.fastly.net`）而非公司域名

---

## 逐步挖掘方法论

1. **枚举目标的所有子域**，使用被动 + 主动来源：
   - `subfinder -d target.com -all`
   - `amass enum -passive -d target.com`
   - `assetfinder --subs-only target.com`
   - 证书透明度：`crt.sh/?q=%.target.com`

2. **解析所有子域**，标记以下情况：
   - 返回 NXDOMAIN 的响应
   - 指向第三方提供商的 CNAME

   ```bash
   cat subdomains.txt | dnsx -a -cname -o resolved.txt
   ```

3. **将 CNAME 与已知的易受攻击提供商指纹交叉比对**，使用 `nuclei` 或 `subjack`：

   ```bash
   subjack -w subdomains.txt -t 100 -timeout 30 -ssl -c fingerprints.json
   nuclei -l subdomains.txt -t takeovers/
   ```

4. **对每个被标记的子域进行手动验证**：
   - `dig CNAME subdomain.target.com` — 确认 CNAME 存在
   - `dig A <cname-target>` — 确认 NXDOMAIN 或无法解析
   - `curl -sk https://subdomain.target.com` — 检查提供商错误字符串

5. **确认可认领性** — 尝试注册该资源：
   - GitHub Pages：检查 `<username>.github.io/<repo>` 或组织页面是否未被认领
   - GitLab Pages：检查项目命名空间
   - S3：尝试 `aws s3api create-bucket --bucket <bucketname>`
   - UserVoice/Zendesk/WordPress：访问注册 URL
   - Fastly：检查源主机名是否未注册

6. **认领资源**（仅足以证明控制 — **不要**提供恶意内容）：
   - 创建一个最小索引页面，包含你的 HackerOne 用户名和时间戳
   - 截图展示你的内容在 `subdomain.target.com` 上被提供

7. **记录完整链条**：CNAME 记录 → 提供商目标 → 无人认领的资源 → 你的内容

8. **评估影响升级**：
   - 该子域是否出现在 OAuth 重定向允许列表中？
   - 它是否与父域共享 Cookie（`domain=.target.com`）？
   - 它是否被应用的 CSP 引用？
   - 它能否接收已认证的 API 调用？

9. **在释放认领之前撰写报告**（有些项目希望先验证）

---

## Payload 与检测模式

**批量 CNAME 提取与 NXDOMAIN 检测：**

```bash
# Extract CNAMEs and check if target resolves
while read sub; do
  cname=$(dig +short CNAME "$sub" | head -1)
  if [ -n "$cname" ]; then
    result=$(dig +short A "$cname")
    if [ -z "$result" ]; then
      echo "[POTENTIAL] $sub -> $cname (NXDOMAIN)"
    fi
  fi
done < subdomains.txt
```

**Nuclei 接管扫描：**

```bash
nuclei -l subdomains.txt -t ~/nuclei-templates/http/takeovers/ -severity medium,high,critical
```

**带 SSL 的 subjack：**

```bash
subjack -w subdomains.txt -t 100 -timeout 30 -ssl -c $GOPATH/src/github.com/haccer/subjack/fingerprints.json -v
```

**提供商指纹 grep 模式：**

```bash
curl -sk "https://$subdomain" | grep -iE \
  "there isn't a github pages|no such bucket|no such app|this uservoice|fastly error: unknown domain|do you want to register|sorry, this shop|project not found|404 not found|unclaimed"
```

**检查子域是否在 Cookie 范围内（共享父域）：**

```bash
curl -Isk "https://target.com" | grep -i "set-cookie" | grep "domain=.target.com"
```

**Fastly 特有检测：**

```bash
curl -sI "https://subdomain.target.com" -H "Host: subdomain.target.com" | grep -i "fastly\|x-served-by\|x-cache"
curl -sk "https://subdomain.target.com" | grep -i "fastly error"
```

**S3 未认领存储桶检查：**

```bash
aws s3api head-bucket --bucket <extracted-bucket-name> 2>&1 | grep -i "NoSuchBucket\|403\|404"
```

**GitLab Pages 特有：**

```bash
dig CNAME sub.target.com
# If pointing to *.gitlab.io — visit the gitlab.io URL directly
# 404 from gitlab.io project = claimable
```

---

## 常见根因

1. **服务下线但未清理 DNS** — 开发者删除 Heroku 应用、UserVoice 账户或 WordPress 站点，却从未删除 CNAME 记录。DNS 永久存在；服务不会。

2. **上线后被废弃的预发布/预览基础设施** — 为产品发布而配置的 `course.`、`new.`、`preview.`、`beta.` 子域指向第三方，活动结束后就被遗忘。

3. **子域由第三方团队配置** — 市场团队通过 IT 设置了 UserVoice 或 Zendesk 子域，产品停运将其废弃，但 DNS 由不知情的工程团队拥有。

4. **CDN 配置错误且无源站验证** — Fastly 及类似 CDN 历史上允许任何域名通过创建指向某源主机名的服务来“认领”它。未注册的源主机名变成可认领的。

5. **GitHub/GitLab Pages 命名空间未被保留** — 组织重命名、用户账户被删除，或仓库被设为私有/删除，而 Pages CNAME 仍指向旧命名空间。

6. **通配符 DNS 条目** — `*.target.com` 指向云提供商，意味着*任何*未被认领的子域都可能解析到可认领的基础设施。

7. **收购/剥离公司的 DNS 未清理** — 收购之后，前品牌子域（如 Shopify 下的 `oberlo.com`）仍保留指向不再付费的服务的 CNAME。

---

## 绕过技术

**防御：发布前手动审查指纹**

- 绕过：使用替代错误字符串 — 提供商会更改其 404 页面。维护最新的指纹列表。某些提供商在 HTTP 与 HTTPS 下显示*不同*错误。两者都测试。

**防御：范围限制（仅主域在范围内）**

- 绕过：仔细检查项目的资产列表 — `*.target.com` 通配符通常隐式包含子域。升级影响以使其进入范围。

**防御：因时间窗口导致“无法复现”的响应**

- 绕过：认领后立即截图。录制视频演示。热门子域的窗口可能很短。

**防御：HTTPS 证书不匹配阻碍证明**

- 绕过：某些提供商（GitHub Pages、Netlify）会为已认领域名自动签发 TLS。其他不会 — 展示 HTTP 接管并说明认领后 TLS 会由提供商解决。

**防御：提供商侧验证（Fastly 验证域名所有权）**

- 绕过：某些 Fastly 配置不验证源主机名。检查 CNAME 目标是一般 Fastly 后端主机名还是客户已验证的主机名。无论如何尝试认领并观察行为。

**防御：子域枚举速率限制**

- 绕过：使用仅被动来源（SecurityTrails、Shodan、crt.sh、VirusTotal）以避免触发 WAF/IDS。DNS 解析不会触及 Web 服务器。

**防御：项目声称“低严重性 / 无影响”**

- 绕过：演示同源 Cookie 窃取、OAuth 重定向滥用或 CSP 绕过以升级。查找该子域是否出现在 JS 中任何 `postMessage` 的 `targetOrigin` 检查里。

---

## Gate 0 验证

1. **攻击者现在能做什么？**
   你能否注册该未认领资源（GitHub 仓库、S3 存储桶、Heroku 应用、UserVoice 账户）并在目标的可信域名下提供任意内容 — 包括钓鱼页面、凭据收集器或恶意脚本？

2. **受害者会失去什么？**
   用户失去信任和安全：他们看到公司品牌 URL 提供攻击者内容。公司损失品牌完整性，如果该子域位于 `domain=.target.com` 作用域内可能泄露会话 Cookie，并且 OAuth/SSO 流程可能被劫持。取决于 CSP 配置，可能对主应用实现 XSS。

3. **能否从零开始在 10 分钟内复现？**
   - `dig CNAME subdomain.target.com` → 确认 CNAME 指向提供商
   - `curl -sk https://subdomain.target.com` → 确认提供商错误字符串
   - 访问提供商注册页面 → 确认命名空间可用
   - 三个步骤的截图 = 10 分钟内可复现

如果你无法证明提供商资源*当前未被认领且可认领*，这就不是有效报告。

---

## 真实影响示例

**场景 A — 通过废弃 SaaS 实施可信品牌钓鱼（Snapchat/UserVoice）**
攻击者发现 `feedback.snapchat.com` 的 CNAME 指向一个 UserVoice 子域。该 UserVoice 账户已被取消，但 DNS 记录仍在。攻击者免费注册匹配的 UserVoice 子域，从而获得 `feedback.snapchat.com` 的控制权。任何访问该 URL 的用户 — 也许来自旧书签或 Google 结果 — 都会在 Snapchat 品牌域名上看到攻击者控制的内容。由于该域名被浏览器信任，从这个子域发出的钓鱼活动可以绕过检查域名声誉的邮件安全过滤器。

**场景 B — CDN 源站接管实现同源攻击（Mozilla/Fastly）**
`addons-preview-cdn.mozilla.net` 有一条 CNAME 指向不再属于 Mozilla 的 Fastly 账户的 Fastly 源主机名。攻击者可以创建一个 Fastly 服务来认领该源主机名，使所有对 `addons-preview-cdn.mozilla.net` 的请求被路由到攻击者控制的 Fastly 基础设施。由于该子域共享 `mozilla.net` 域，它可被用来提供看似来自 Mozilla 基础设施的恶意 CDN 资产，可能绕过允许 `*.mozilla.net` 的 CSP 规则。

**场景 C — 产品迁移后被废弃的预发布子域（Rails/GitHub Pages）**
`new.rubyonrails.org` 曾指向一个网站改版项目的 GitHub Pages 部署。新站点上线且旧 GitHub 仓库被删除或设为私有后，DNS CNAME 仍然保留。攻击者可以 fork 或创建匹配的 GitHub Pages 仓库并认领该命名空间，在 `new.rubyonrails.org` 下提供内容。由于这是官方 Ruby on Rails 域名，在那里提供的任何内容 — 包括伪造的下载链接或恶意 gem — 都带有 Rails 品牌的全部信任。

---

## 已披露报告引用（2022-2023）

以下协调披露 / writeup 案例为本技能补充了**现代提供商指纹**（Vercel/Azure cloudapp/Zendesk 时代）和明确的 ATO 链示例。引用 #12 和 #13 是外部 writeup（并非已披露的 HackerOne 报告）— 将其赔付数字视为未核实；只有 #14 有公开的 H1 报告 ID。

12. **Microsoft Azure DevOps — 两个 `cloudapp.azure.com` 子域 + 通配符 `*.visualstudio.com` OAuth reply_to → 一键 ATO**（[Binary Security writeup](https://www.binarysecurity.no/posts/2022/11/azure-devops-takeover)）
    - 子类：Azure `cloudapp.azure.com` 区域池悬空 CNAME — 链接到 ATO
    - ATO 链：**是** — `app.vssps.visualstudio.com/_signin?reply_to=https://feedsprodwcus0dr.feeds.visualstudio.com/` 将任何 `*.visualstudio.com` 列入白名单。攻击者认领了悬空的 Azure VM 主机名，然后构造登录 URL，将 JWT + FedAuth 令牌返回到攻击者控制的端点
    - 认领流程：识别悬空的 `cloudapp.azure.com` CNAME，在同一 Azure 区域部署免费层 VM 并请求确切的已释放主机名，Azure 按先到先得原则重新签发该名称
    - 年份：2021 年 2 月报告，2022 年 11 月披露 — MSRC 明确判定范围外（依赖子域接管），$0

13. **匿名 H1 — `admin-support.xyz.com` → 未认领 Zendesk → 邮件拦截 → ATO**（[0xprial 的 writeup](https://0xprial.com/the-art-of-zendesk-hijacking/)）
    - 子类：通过 `xyzdocs.zendesk.com` 主机映射实施的 Zendesk 帮助台接管
    - ATO 链：**是** — 研究人员在被劫持的 Zendesk 实例上配置了邮件转发，拦截了包含支付信息的 `support@xyz.com` 工单 + 密码重置邮件，然后触发客户账户的密码重置，将重置链接送入攻击者的 Zendesk 收件箱
    - 认领流程：`dig CNAME` 返回 `xyzdocs.zendesk.com`（未注册）→ 注册免费 Zendesk 试用 → 添加 `xyzdocs` 作为子域 → 为 `admin-support.xyz.com` 启用主机映射
    - 年份：2023 — 赔付依据 0xprial writeup（博客来源；无公开 HackerOne 报告 ID，视为未核实）

14. **Vercel 已删除项目接管** — 一条指向已移除 Vercel 项目的悬空 `cname.vercel-dns.com` CNAME，可通过部署同名新项目重新认领。
    - 子类：项目删除后的 Vercel 悬空 CNAME（`cname.vercel-dns.com`）
    - 影响：加密 DEX 钓鱼 — `proxies.` 子域因 RPC 代理路由而被信任；攻击者可在“可信”子域下提供恶意钱包盗取 JS
    - 认领流程：子域返回 Vercel 404 `DEPLOYMENT_NOT_FOUND` → 创建免费 Vercel 项目 → Settings → Domains → 添加 `proxies.sifchain.finance` — Vercel 验证已有 CNAME 并自动签发 TLS，无需带外所有权证明
    - 年份：2022 — Sifchain 被视为 Critical（web3 钓鱼载体）

**Fastly CDN 悬空服务技巧（通用，非单笔已披露报告）：**

- 指纹：子域返回 `Fastly error: unknown domain. Please check that this domain has been added to a service`
- 认领流程：注册 Fastly 免费试用 → 创建新的 CDN 服务 → 将该悬空主机名附加为服务域名
- 根因：Fastly 历史上在创建服务时不验证 CNAME 所有权；任何指向 Fastly anycast 的 CNAME 都可被附加到新服务
- 潜在 ATO 链：如果父域信任 `assets.`/CDN 主机用于 `script-src`，可链接到 CSP 绕过 + JS 注入

---

## 链与组合（高级挖掘）

子域接管本身在大多数成熟项目中是 Low-Medium / Informational — 一个非业务关键子域的篡改并不吸引人。链式赔付是独立报告的 10-100 倍。**每个接管在提交前都应针对以下五条链进行评估。** 如果一条都不适用，你只有 Low；如果适用一条，你有 High；如果两条组合，你有 Critical。

### 链 1 — 接管 + OAuth `redirect_uri` 白名单 → 授权码窃取 → 一键 ATO

- **A.** 通过 `/oauth/authorize` 流程枚举 OAuth `redirect_uri` 允许列表。寻找任何 `*.target.com` 通配符或静态列表中任何可被接管的候选主机名（例如 `feedsprod.feeds.visualstudio.com`、`legacy.target.com`）。
- **B.** 在该允许列表中找到一个可接管的子域。通过提供商的入驻流程认领它（Vercel 项目、Azure cloudapp 区域池、S3 存储桶、Heroku 应用、Zendesk、Shopify 店面 — 参见上文的已披露报告引用）。
- **C.** 在已认领的子域上托管 OAuth 回调接收器。将受害者发送到 `/oauth/authorize?redirect_uri=https://legacy.target.com/cb&response_type=code&client_id=<legit>`。受害者浏览器已带有会话 → 认证透明完成 → 授权码落在攻击者主机上。通过令牌端点交换 → ATO。
- **影响：** 针对目标每位用户的持久一键 ATO。OAuth 流程对用户是隐式的（若之前已同意则无同意屏幕），因此只需要受害者单击攻击者链接一次。
- **真实形态：** Microsoft Azure DevOps `cloudapp.azure.com` + 通配符 `*.visualstudio.com` reply_to 链（Binary Security，2022 年 11 月 — 已披露报告引用 #12）。多个 H1 披露涉及带有宽松 OAuth 允许列表的 SaaS 项目。

### 链 2 — 同级子域接管 + Cookie 域通配符 → 父应用会话固定

- **A.** 检查主应用（`app.target.com`）设置的 Cookie。如果 `Set-Cookie` 带有 `Domain=.target.com`（父作用域）而非 host-only，Cookie 会泄露到每个同级子域 — 包括被接管的子域。
- **B.** 接管任何同级子域（`legacy.target.com`、`feedback.target.com`、`assets.target.com`）。被接管的宿主现在可以为父域设置 `Set-Cookie`。
- **C.** 通过被接管主机上的脚本植入 `Set-Cookie: SESSIONID=<attacker_session>; Domain=.target.com`。受害者访问 `app.target.com` 时会附带攻击者的会话 Cookie。服务器将其视为攻击者的账户 → 会话固定 ATO。
- **影响：** 无需 OAuth 或密码重置的 ATO — 纯 Cookie 域泄露。当父应用使用非 `__Host-` 前缀的会话 Cookie 时尤其有效。
- **真实形态：** 在 `hunt-auth-bypass` Duende BFF Attack Class 2 中有广泛讨论（Cookie 域通配将子域接管变为会话固定）。模式类别：S3 存储桶接管结合父作用域（`Domain=.target.com`）Cookie。

### 链 3 — 接管 + CSP `script-src` 包含被接管主机 → 主应用持久存储型 XSS

- **A.** 检查主应用 HTML 响应上的 CSP 响应头。寻找 `script-src 'self' assets.target.com cdn.target.com legacy.target.com ...`。
- **B.** 接管其中一个 CSP 允许列表中的子域（尤其常见：指向已删除 CDN 的陈旧 CNAME、已删除的 Vercel/Netlify 项目、已归档的分析服务）。
- **C.** 在被接管主机上托管攻击者控制的 JavaScript。主应用的每次页面加载都会获取 `<script src="//taken-over-host/x.js">`，因为该主机在 CSP 允许列表中。JS 以主应用源执行 — 完全会话访问权限，可调用任何同源 API。
- **影响：** 主应用每个页面上的存储型 XSS 等价物，持续到 CSP 更新为止。绕过所有输入清理器，因为 JS 来源按 CSP 是“可信”的。
- **真实形态：** Sifchain `proxies.sifchain.finance` Vercel 接管 — 已披露报告引用 #14（web3 钓鱼）；该模式在 2020-2024 年多个 H1 披露中有记录。

### 链 4 — 接管 + CORS `Access-Control-Allow-Origin` 正则匹配 → 带凭据的跨源 API 读取

- **A.** 检查 API 的 CORS 配置。寻找 `Access-Control-Allow-Origin` 中任何包含 `*.target.com` 或 `target.com.*` 的正则 / 通配符 / 后缀匹配（后者是常见 bug）。
- **B.** 接管 CORS 正则愿意接受的任何子域（或如果后缀匹配有缺陷，则注册新的 `target.com.attacker.com` 主机）。
- **C.** 托管在已被接管子域上的攻击者页面发出 `fetch('https://api.target.com/account', {credentials:'include'})`。CORS 预检通过。服务器返回带凭据的响应。攻击者的 JS 读取它。
- **影响：** 使用凭据的大规模跨租户 API 读取 — 会话、PAT、账户数据、账单记录 — 全部可从单个攻击者页面访问。
- **真实形态：** 多个已披露案例；交叉参考 `hunt-api-misconfig` 的 CORS 小节。与 `hunt-misc` 第 1 步（CORS 正则枚举）配合。

### 链 5 — 邮件 DNS 处的接管（DKIM / SPF / MX）→ 邮件伪造 → 被父品牌信任的钓鱼

- **A.** 枚举目标的邮件 DNS — DKIM 选择器（`selector1._domainkey.target.com`）、SPF include（`include:_spf.takeover-candidate.com`）、MX 记录（`mx.target.com → defunct-provider.example`）。
- **B.** 接管任何 DKIM 选择器或 SPF include 主机。现在攻击者可以发布授权自己的服务器“从” `@target.com` 发送邮件的 DKIM/SPF 记录。
- **C.** 向受害者发送 `From: support@target.com` 的钓鱼邮件。收件人邮件服务器通过 SPF + DKIM 检查（因为被接管服务器现在已被授权）。邮件带着 `target.com` 品牌落入收件箱，没有安全警告。
- **影响：** 利用父品牌的高效钓鱼活动。受害者信任邮件，因为所有认证检查都通过。凭据收集、BEC 欺诈、供应链访问。
- **真实形态：** DKIM 选择器接管 / SPF include 链劫持的多个历史披露。交叉参考 `offensive-osint` 中的 DMARC / SPF / DKIM 小节。

### 操作者级模式

以下五条链在实践中是穷尽的 — 几乎每一笔高级别的子域接管赔付都映射到其中之一。报告任何接管之前，逐项检查清单：

1. **OAuth `redirect_uri` 允许列表** — 被接管主机是否出现？→ 链 1，Critical。
2. **父域 Cookie** — 主应用是否设置 `Domain=.target.com`？→ 链 2，High。
3. **CSP `script-src`** — 被接管主机是否出现在允许列表中？→ 链 3，Critical。
4. **CORS 允许列表** — 是否有任何正则匹配被接管主机？→ 链 4，High。
5. **邮件 DNS（DKIM 选择器 / SPF include）** — 被接管主机是否出现？→ 链 5，High。

如果一条都不适用，按 Low/Informational 提交。**没有演示上述任一链时不要按 Critical 提交** — 否则研判人员会很快降级。

交叉引用：

- `hunt-oauth` — 链 1（`redirect_uri` 绕过类）
- `hunt-auth-bypass` Duende BFF Attack Class 2 — 链 2（Cookie 作用域）
- `hunt-xss` Chain 4 — 链 3（通过可信源 JS 的 CSP 绕过）
- `hunt-api-misconfig` CORS 小节 — 链 4
- `offensive-osint` 邮件安全小节 — 链 5

---

## 相关技能与链

- **`hunt-cloud-misconfig`** — 大多数陈旧 CNAME 指向已删除的云资产（S3、CloudFront、Heroku）。链原语：云配置错误（已删除 S3）+ `hunt-subdomain` → 未认领 CNAME 指向存储桶 → 认领存储桶名称 → 完全子域控制。
- **`hunt-oauth`** — 对 OAuth `redirect_uri` 主机的接管 = 跨整个 SSO 攻击面的持久 ATO。链原语：`auth.target.com` 处的子域接管 + OAuth redirect_uri 允许列表 → 授权码窃取 → 每个重新认证用户的 ATO。
- **`hunt-api-misconfig`** — CORS 正则经常将可接管子域列入允许列表。链原语：子域接管 + 带凭据的 CORS `*.target.com` → 带凭据的跨源 API 读取 → 大规模 IDOR。
- **`hunt-xss`** — 被认领的子域与会话 Cookie 域内的同级子域同源。链原语：`feedback.target.com` 处的子域接管 + Cookie 作用域 `.target.com` → 被接管主机上托管的 JS 读取主应用 Cookie → 会话劫持。
- **`security-arsenal`** — 加载 27+ 子域接管指纹表（NoSuchBucket、“no such app”、GitHub Pages 404 字符串、Heroku、Shopify、Fastly）以及 `subzy`/`subjack` 自动化模式。
- **`triage-validation`** — 应用 Unique-Marker 闸门：接管声明本身是信息性的；只有在已认领主机上发布唯一 HTML 标记**并且**演示下游影响（Cookie 读取、OAuth 链、CSP 绕过）后才提交。
