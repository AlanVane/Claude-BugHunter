> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/breach-and-credentials.md](../../../../../skills/offensive-osint/references/breach-and-credentials.md)

# 泄露数据、邮箱模式推断、邮箱采集

> `offensive-osint` 技能的参考内容。原为单块 SKILL.md 的 §15 + §11 + §12（为体积/加载效率于 2026-05-02 重构）。

## 15. 泄露与泄漏数据

- [Have I Been Pwned](https://haveibeenpwned.com/) —— 泄露查询；Pwned Passwords API（k-匿名）。
- [Dehashed](https://dehashed.com/) —— 凭据搜索（付费）。
- [IntelX](https://intelx.io/) —— 数据情报。
- [LeakCheck](https://leakcheck.io/)、[Snusbase](https://snusbase.com/)、[BreachDirectory](https://breachdirectory.org/)、[Scattered Secrets](https://scatteredsecrets.com/)、[Phonebook](https://phonebook.cz/)、[LeakPeek](https://leakpeek.com/)。
- [Cavalier (Hudson Rock)](https://cavalier.hudsonrock.com/) —— **信息窃取日志查询；免费；是寻找企业 SSO 中已泄露员工凭据时投资回报率最高的单一来源**。

### 15.0.1 HudsonRock Cavalier —— 直接 API 配方

其 Web UI 封装了一个**公开、无需认证的 JSON API**。直接请求它：

```bash
# By domain (canonical first call)
curl -sk -m 30 "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=target.com" | jq .

# By email (single-account check)
curl -sk -m 30 "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=alice@target.com" | jq .

# By URL (when target's app is the breach victim)
curl -sk -m 30 "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-url?url=https://app.target.com" | jq .
```

PowerShell：

```powershell
$hr = Invoke-RestMethod -Uri "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=$D" -TimeoutSec 30
"Employees: $($hr.employees) | Users: $($hr.users) | Third-party: $($hr.third_parties) | Total: $($hr.total)"
$hr.data.employees_urls | Sort-Object -Property occurrence -Descending | Select-Object -First 20
$hr.data.clients_urls   | Sort-Object -Property occurrence -Descending | Select-Object -First 15
```

**顶层 JSON 字段：**

- `total` —— 涉及该域名的窃取器条目总数。
- `totalStealers` —— 全局窃取器日志语料库规模（仅作文脉）。
- `employees` —— 发现的 `<*>@<domain>` 账户数量。
- `users` —— 域名作为*访问过的* URL 出现的账户数量（客户/供应商）。
- `third_parties` —— 涉及该组织相邻域名的账户。
- `data.employees_urls[]` —— `{occurrence, type, url}` —— 员工被盗时正在登录的内部应用。**此处出现子域名 = 侦察金矿。**
- `data.clients_urls[]` —— 相同结构；面向用户的应用（常揭示未记录的公开门户）。
- `data.stealer_families[]` —— `{_key, _value}` → 哪种窃取器（RedLine / Lumma / StealC / Vidar / Raccoon）。
- `data.dates_compromised[]` —— `{_key, _value}` → 时间分布。

**免费层注意事项（必须知道）：**

- `data.*_urls[]` 中前几个之外的子域名主机名会用**星号遮盖**（`*****.target.com`）。要获取未遮盖的，转向付费 Cavalier 层或其他来源。
- 免费端点只返回计数 + 样本 URL。明文密码 + 邮箱**绝不**出现在免费响应中。
- 速率限制约 1 req/sec/IP；突发会收到 429。调用之间休眠 1 秒。
- 需要未遮盖凭据 + 批量枚举 → 付费 Cavalier 门户。

**严重性映射（依据 §15.1 + §15.2）：** `employees ≥ 10` → CRITICAL，**无论被泄露的服务是否仍在线**（旧版 Lotus Domino / 本地部署邮件已下线 + 云 SSO 迁移 → 员工几乎总会重用密码 → SSO_EXPOSURE 升级为 CRITICAL）。

### 15.1 域名级泄露严重性映射

按域名查询泄露语料库时，像这样把结果映射到严重性：

| 统计                         | 严重性       |
| ---------------------------- | ------------ |
| ≥ 10 名员工泄露              | **CRITICAL** |
| 1–9 名员工泄露               | **HIGH**     |
| ≥ 1 名终端用户（非员工）泄露 | **MEDIUM**   |
| 域名出现在泄露中但无具名账户 | **INFO**     |

**员工与终端用户的区分：** 员工账户是 `<anything>@<target-domain>`（泄露受害者是目标自己的员工）。终端用户账户是复用密码的目标客户——对凭据填充风险认知有用，但不能直接攻破目标的身份结构。

### 15.2 SSO_EXPOSURE 发现项

当发现的 SSO 租户（Entra GUID / Okta slug / Google Workspace 域名）与其域名在泄露语料库中交叉命中 → `SSO_EXPOSURE` 发现项，严重性 **CRITICAL**。证据：租户 ID + 产品 + 员工数量 + 逐账户来源归属。

**旧邮件已下线的模式（高价值变体）：**

如果 `mail.<domain>` / `webmail.<domain>` 今天返回 **NXDOMAIN**，但 HudsonRock/HIBP 语料库仍有针对它的历史员工凭据，且 `autodiscover.<domain>` 解析到 Microsoft IP（M365）或 `aspmx.l.google.com` MX（Workspace），则组织已从本地迁移到云端——而被盗密码几乎肯定通过密码重用在迁移中存活下来。即使旧主机已死，也**升级为 CRITICAL `SSO_EXPOSURE`**。

具体触发条件（三者同时满足）：

1. `Resolve-DnsName mail.<domain> -Type A` → NXDOMAIN（旧主机已消失）
2. HudsonRock 语料库有针对*旧*主机的员工 URL（例如 Lotus Domino 的 `mail.<domain>/names.nsf`、Exchange 的 `mail.<domain>/owa/`、iNotes 的 `mail.<domain>/iwaredir.nsf`、Zimbra 的 `mail.<domain>/zimbra/`）
3. 当前 MX → M365 / Google Workspace / Zoho 云（DNS 确认迁移）

证据包：租户 GUID + 泄露计数 + 语料库中 3+ 条旧 URL + autodiscover Microsoft IP + 当前 MX。建议强制密码轮换 + MFA 审计 + Conditional Access 复核。

---

## 11. 邮箱模式推断（暂定候选）

给定 `(first_name, last_name, domain)`，生成以下 8 个候选地址，用于泄露预先命中、钓鱼名单整理和下游富化。在被佐证之前标记为 **TENTATIVE** 置信度。

```
{first}.{last}@{domain}        # john.doe@example.com
{first}{last}@{domain}         # johndoe@example.com
{first}@{domain}               # john@example.com
{first[0]}{last}@{domain}      # jdoe@example.com
{first}.{last[0]}@{domain}     # john.d@example.com
{last}@{domain}                # doe@example.com
{first}_{last}@{domain}        # john_doe@example.com
{first}-{last}@{domain}        # john-doe@example.com
```

查询前转为小写。去除变音符号作为 ASCII 回退。如果组织使用已知模式（例如 Hunter.io 显示 `{first}.{last}` 占主导），优先使用该模式并标记为 FIRM。

---

## 12. 邮箱采集来源栈

六个并行来源，最后去重：

1. **IntelX phonebook API** —— 两步搜索 + 轮询。泄露时代地址的最大单一来源。
2. **Hunter.io** —— domain-search 端点。约 25 次免费/月。返回已验证邮箱 + 角色。
3. **crt.sh** —— 提取 X.509 SAN 扩展。许多证书包含管理/联系人邮箱。
4. **DuckDuckGo SERP 抓取** —— 对 `"@{target-domain}"` 结果进行 HTML 抓取。
5. **Bing SERP 抓取** —— 相同查询，互补索引。
6. **Wayback CDX** —— 目标首页 / 联系 / 关于页面的历史快照常包含已从实时站点移除的邮箱。

**邮箱正则：**

```regex
\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b
```

**噪声过滤（拒绝纯数字本地部分）：**

```regex
^[0-9]+$
```

（丢弃来自随机 token 的 `12345@example.com` 之类垃圾。）

---
