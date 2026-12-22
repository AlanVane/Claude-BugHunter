---
name: recon-scope-triage
description: Triage ASM/recon output for ownership before testing — separate the target's real assets from namespace-collision noise. Automated recon keyword-matches on the brand name, so for any target whose name is a common/dictionary word, the output is dominated by assets belonging to UNRELATED same-named companies (repos, cloud buckets, mobile apps, breach corpora, typosquats). Built from an authorized engagement where an ASM report's "Criticals" were overwhelmingly false positives and the combo/repos/mobile/bucket lists were polluted with unrelated same-named orgs. Use at the START of any engagement, immediately on receiving any ASM/recon/OSINT dataset, BEFORE testing anything.
sources: authorized-engagement
report_count: 1
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/recon-scope-triage/SKILL.md](../../../../skills/recon-scope-triage/SKILL.md)

## 何时使用本技能

触发条件：

- 目标品牌是常见词/词典词或共享术语（例如 `apex`、`summit`、`vertex`、`nova`、`core`、`orbit`、`pulse`、`unity`……）
- 你收到需要处置的 ASM 报告、侦察导出、泄露 combo、仓库列表、bucket 列表或移动应用列表
- 对于该组织的规模，“Critical” 数量高得离谱（数百个）
- 某个资产的所有权由工具断言，但并未被*证明*

本技能防范的两种失败模式：

1. **浪费评估项目时间**：测试/研判并不属于目标的资产。
2. **攻击无辜的第三方**：对方仅仅是重名 —— 既超出范围，又造成真实伤害。

**规则：所有权有罪推定直到被证明。只有当具体的所有权信号把资产与目标关联起来时，它才属于目标 —— 绝不能因为扫描器的关键词匹配就认定归属。**

---

## 碰撞来源（关键词匹配在哪里说谎）

| 侦察来源                  | 如何发生碰撞                                                                                        | 如何验证所有权                                                                                                                                                                   |
| ------------------------- | --------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **GitHub 仓库**           | 搜索在仓库名 / topic / 字符串中匹配到品牌词                                                         | 仓库所有者是该组织的 GitHub 组织；提交来自组织邮箱；代码引用了组织的真实域名/基础设施。随机用户创建的名为 `<word>-backend` 的仓库 = 噪音。                                       |
| **云 bucket**（S3/GCS）   | bucket 名称是一个**全局命名空间**；`<word>-static`、`<word>-data`、`<word>-public` 总归是*某个人的* | bucket 内容引用了目标；bucket 名称与*已确认*的目标子域相关联（`x.target.com` ↔ `x-public`）且内容匹配；ACL/所有者元数据。通用内容（其他语言、其他行业）= 不是他们的。            |
| **移动应用**              | 商店搜索在应用名 / 包名中匹配到品牌词                                                               | 发布者账号 = 该组织；包名反向 DNS = 自有域名（`com.<owneddomain>.app`）；开发者证书；应用调用自有 API 主机。成熟的 ASM 工具会输出 "apps_accepted=0" / 归属置信度字段 —— 读取它。 |
| **泄露语料库 / combo**    | 邮箱的本地部分或域名包含品牌词                                                                      | 只接受**精确**的自有域名匹配（`@target.com`），而不是 `@<word>group.com` / `@something<word>.com`。包含该词的其他域名属于别的组织。                                              |
| **仿冒域名（typosquat）** | 名称的生成排列组合                                                                                  | 这些是*防御性*/品牌保护的发现项，不属于攻击范围 —— 记录后继续。                                                                                                                  |
| **Stack/论坛/paste 命中** | 正文中出现品牌词                                                                                    | 正文引用了目标的真实域名/子域/员工/机密。归属置信度 < 阈值 = 丢弃。                                                                                                              |

---

## Web “Critical” 研判 —— soft-404 对照

自动扫描报出的 `.env` / `.git` / `actuator` / 管理面板 “Critical” 绝大多数是**soft-404**：SPA/框架对*每一个*路径都返回 HTTP 200（或 403）的兜底响应。在相信任何一个之前，逐一验证：
```bash
# the "finding"
curl -s -o /tmp/a -w "%{http_code} %{size_download}\n" https://host.target.com/.env
# a junk control on the same host
curl -s -o /tmp/b -w "%{http_code} %{size_download}\n" https://host.target.com/zzz-nonsense-$RANDOM
# identical byte length / body  →  FALSE POSITIVE (catch-all), discard
cmp -s /tmp/a /tmp/b && echo "SOFT-404 false positive" || echo "differs — investigate"
```
真实暴露的内容类型 + 特征与兜底响应不同（`.git/config` 以 `[core]` 开头；`.env` 包含 `KEY=value`；phpinfo 带有 XHTML-transitional doctype + `PHP Version`）。物理存在的 `.php`/`phpinfo.php` 若返回比垃圾对照*更大/不同*的响应体，就是区分真实暴露与 soft-404 的线索。

---

## 研判工作流

1. **首先确认规范的自有域名集合**（SOW/项目域名 + 其已验证的子域 + 已验证的 Entra/Okta/Google 租户品牌名）。这是你的归属锚点。
2. **对每个资产类别，应用上表中的验证依据列。** 没有信号 → 隔离，不要测试。
3. **仅针对自有资产重新建立严重性计数基线**。报告*差值* —— “N 个 Critical → 归属 + soft-404 研判后为 M 个”本身就是一条关于该 ASM 项目的发现项。
4. **显式隔离碰撞资产**（写入 `loot/quarantined_<source>.txt`），使审计时能看出你看到了它们并选择不将其作为目标。
5. **呈现元发现：**如果提供的 ASM/侦察数据源大多是误报，会错误分配所有者的修复预算并掩埋真实风险 —— 将其成文（Medium/Strategic）。

---

## 反模式

- **信任工具的 “owned” 标签。** 工具做的是关键词匹配；它们并不证明所有权。要验证。
- **因为某个同名第三方“在报告里”就把它作为目标。** 超出范围 + 造成真实伤害。combo 里的一条 `user@<word>company.com` 是另一家公司员工的记录。
- **把 soft-404 当作暴露上报。** 始终运行垃圾路径对照。
- **把仿冒域名 / 缺少安全响应头 / 品牌碰撞仓库算作攻击性发现项。** 它们属于防御性/卫生/噪音内容 —— 只会给报告注水并损害可信度。
- **“为了省时间”跳过研判。** 不研判，你会把整个评估项目耗在别人的资产上，找不到真正的东西。

---

## 为什么这很重要（校准）

当目标品牌是常见词时，可以预期自动化标出的 “owned” 资产大部分是碰撞：

- **仓库**：只是包含该词、实则无关的开源项目（广告拦截列表、爬虫、学生项目、另一家公司的 SDK）。
- **移动应用**：完全不同的公司发布了同名应用 —— 银行、信用社、约会应用、大麻药房、居家护理服务都是现实中的碰撞类别。（好的 ASM 工具会告诉你它接受为自有的数量是*零*。）
- **云 bucket**：位于全局命名空间、存放着某个无关组织的内容（其他语言的文档、演示/样例数据、另一个行业的文件）。
- **泄露 combo**：满是名称相近但实际不同的公司的邮箱（`<word>group.com`、`<region><word>.com`）。

在一次针对词典词品牌的真实评估项目中，清理掉这些噪音后，唯一真正属于目标的高严重性发现项只能靠手工技巧发现（从 JS 包 → API 发现，见 `hunt-spa-api`）—— 它并不在扫描器报出的数百个 “Critical” 之中。先研判才让这个评估项目富有成果，而不是一场徒劳追逐。

---

## 相关技能与利用链

- **`triage-validation`** —— 资产归属研判（本技能）先于发现项有效性研判（7-Question Gate）。先确认归属，再确认有效性。
- **`redteam-mindset`** —— “默认积极”意味着探测每一个*自有*的在线暴露面；本技能界定哪些暴露面是自有的，以免把坚持浪费在碰撞资产上。
- **`hunt-spa-api`** —— 一旦 API 主机通过归属研判，这就是测试它的方法。
- **`offensive-osint` / `osint-methodology`** —— 把来自 OSINT 的归属锚点（已验证域名、租户品牌、开发者账号）输入到本研判流程。
