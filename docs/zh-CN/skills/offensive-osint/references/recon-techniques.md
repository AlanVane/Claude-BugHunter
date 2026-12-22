> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/recon-techniques.md](../../../../../skills/offensive-osint/references/recon-techniques.md)

# 专项侦察技术

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §41 + §42 + §43 + §44 + §45（于 2026-05-02 重构以提升大小/加载效率）。

## 41. LinkedIn 员工枚举

LinkedIn 是外部红队工作中员工枚举的最高信号来源。可用于：目标名单生成、角色优先级排序、邮箱模式推导、借口（pretext）构建。

### 41.1 搜索技术

**免费 LinkedIn（无 Sales Navigator）：**

- 按公司搜索人员：`https://www.linkedin.com/search/results/people/?currentCompany=["<company-id>"]`。从公司的 LinkedIn URL 或个人资料 JSON 中获取 company-id。
- 绕过人脉度数过滤：搜索默认仅显示一度/二度人脉；改用 Google dorking。

**用于 LinkedIn 员工枚举的 Google dork：**

```
site:linkedin.com/in "<company name>"
site:linkedin.com/in "<company name>" "engineer"   # role filter
site:linkedin.com/in "<company name>" "<location>" # location filter
site:linkedin.com/in "<company name>" -inurl:/posts
```

**Bing/DuckDuckGo 等价语法** — 有时返回不同的结果集；跨引擎取并集。

**LinkedIn Sales Navigator（付费）：**

- 如果可用则最高效。按公司 × 角色 × 资历导出线索列表。导出 CSV。

**工具：**

- **theHarvester**，使用 `-b linkedin` 来源（基于搜索引擎驱动的枚举）。
- **CrossLinked** — `https://github.com/m8r0wn/CrossLinked` — 执行 LinkedIn dorking 的 CLI 工具。
- **LinkedInDumper** / **Linkook** — 开源枚举工具（核实其可用性；它们经常失效）。
- **PhantomBuster** / **Apollo.io** / **RocketReach** / **Hunter.io Email Finder** — 付费 SaaS，在一个工作流中完成枚举 + 邮箱推导。

### 41.2 用于优先级排序的角色推断

对每位枚举到的员工，记录：

- **姓名**（规范形式：First Last；去掉 "PMP"、"PhD" 等后缀以便邮箱模式匹配）。
- **职位**（原始职位 + 归一化后的角色层级）。
- **任期**（在公司年数；越长通常权限越大）。
- **位置**（城市 / 地区；有助于判断钓鱼邮件的发送时段）。
- **近期活动**（帖子、评论、文章 — 有助于构建借口）。

**用于泄露查询 + 钓鱼目标名单的角色优先级：**

| 角色层级 | 示例                                                        | 原因                                                      |
| -------- | ----------------------------------------------------------- | --------------------------------------------------------- |
| **P0**   | CEO, CFO, CTO, CISO, CIO, COO, GC, CRO                      | 高管账户；BEC + 财务 + 法务权限。                         |
| **P1**   | VP / Director of IT / Security / Engineering / Finance / HR | 特权工具访问；重置流程。                                  |
| **P2**   | DevOps, SRE, Platform, Security Engineer, DBA               | GitHub / 云 / CI 访问；其账户中的密钥。                   |
| **P3**   | Software Engineer, Architect, Senior Developer              | 代码 + 偶尔的云访问。                                     |
| **P4**   | Sales, Marketing, HR, Finance Analyst, Customer Support     | SaaS 访问（Salesforce、HubSpot、Workday）；BEC 促成因素。 |
| **P5**   | 普通个人贡献者、实习生、外包人员                            | 单账户价值最低，但覆盖面很重要。                          |

### 41.3 从确认的姓名推导邮箱模式

对每个记录的姓名，使用 §11 模板推导候选邮箱。交叉比对：

- Hunter.io 的 `domain-search` 以确认模式。
- 泄露语料库（HudsonRock + HIBP + DeHashed + IntelX）以寻找匹配。

### 41.4 小号（sock-puppet）注意事项

- **绝不要从企业人设连接。** LinkedIn 会显示“查看了你的个人资料”通知。
- **使用小号**，并配上可信的个人资料（5 年以上构建的历史、类似行业、共同联系人以混淆关联）。工具：persona-builder 工作流。
- **LinkedIn “隐私模式”（匿名浏览）** — 在设置中切换；不过 Sales Navigator 仍能看到匿名化的“有人查看了你的个人资料”。
- **连接请求是可检测的。** 侦察期间不要发送任何连接请求。
- **个人资料浏览会累积嫌疑**，如果你一天内查看同一公司 100+ 名员工。限速：每个小号 <20/天。

### 41.5 输出

对每位发现的员工：

```
Person:
  name:        "Alice Doe"
  title:       "Senior DevOps Engineer"
  role_tier:   P2
  company:     "Acme Corp"
  location:    "Boston, MA"
  linkedin_url: https://www.linkedin.com/in/alicedoe
  derived_emails:
    - alice.doe@acme.com    (TENTATIVE)
    - adoe@acme.com         (TENTATIVE)
    - alice@acme.com        (TENTATIVE)
  breach_hits:
    - alice.doe@acme.com    (HudsonRock; cleartext password redacted; FIRM)
  pretext_hooks:
    - "DevOps tooling vendor evaluation" (recent posts)
    - "Boston DevOps Days speaker" (conference activity)
```

---

## 42. 招聘职位技术栈分析

招聘职位能相当精确地揭示目标的内部技术栈。免费、公开，而且包含确切的供应商名称。

### 42.1 来源

| 平台                  | URL                                                                | 备注                          |
| --------------------- | ------------------------------------------------------------------ | ----------------------------- |
| LinkedIn Jobs         | `https://www.linkedin.com/jobs/search/?keywords=&f_C=<company-id>` | 最新；需要 LinkedIn 账户。    |
| Indeed                | `https://www.indeed.com/cmp/<company>`                             | 带职位信息的公司页面。        |
| Glassdoor             | `https://www.glassdoor.com/Jobs/<company>-Jobs-E<id>.htm`          | 外加薪资数据 + 员工评论。     |
| Lever (ATS)           | `https://jobs.lever.co/<company>`                                  | 直连 ATS — 完整职位描述。     |
| Greenhouse (ATS)      | `https://boards.greenhouse.io/<company>`                           | 直连 ATS。                    |
| Workable (ATS)        | `https://apply.workable.com/<company>/`                            | 直连 ATS。                    |
| AshbyHQ (ATS)         | `https://jobs.ashbyhq.com/<company>`                               | 直连 ATS。                    |
| AngelList / Wellfound | `https://wellfound.com/company/<company>/jobs`                     | 聚焦初创公司。                |
| BuiltIn               | `https://builtin.com/companies/view/<company>`                     | 聚焦科技行业。                |
| Stack Overflow Jobs   | （2022 年已废弃，但存档可用）                                      | 历史技术栈数据。              |
| 公司招聘页面          | `https://careers.<target>.com` 或 `https://<target>.com/careers`   | 直接来源；有时比 ATS 更详细。 |

### 42.2 要提取什么

对每个招聘职位，收集：

- **必需技术**（“必须具备 X、Y、Z 的经验”）→ 确认正在使用。
- **加分技术** → 可能在使用但也许在过渡中。
- **供应商名称**（Workday、Salesforce、Snowflake、Databricks、Datadog 等）→ SaaS 租户。
- **内部工具 / 项目代号**（常溜进“你将参与 Project Aurora”）→ 侦察词汇。
- **团队规模线索**（“12 人平台团队的一员”）→ 组织架构情报。
- **办公地点**（“每周 3 天在波士顿办公室混合办公”）→ 物理侦察。
- **云与本地比例线索**（“从本地迁移到 AWS”）→ 态势情报。
- **提及的合规框架**（SOC2、FedRAMP、HIPAA、PCI）→ 防御重点 + 报告背景。

### 42.3 工具

- **scrapy / BeautifulSoup** — 针对各 ATS 的自定义爬虫。
- **theHarvester**，配以相应来源。
- GitHub 上的 **JobScraper** 脚本。
- **手动** — 对于小目标，人工审查 20–30 个职位既快又高保真。

### 42.4 输出

每个发现的技术提及：

```
Tech_inferred:
  product:     "Snowflake"
  category:    "data warehouse"
  source:      "linkedin job posting #<id>"
  source_url:  https://www.linkedin.com/jobs/view/...
  confidence:  TENTATIVE  (job listing implies in-use; not yet confirmed by direct probe)
  posting_date: 2026-03-15
  required_or_nice: "required"
```

聚合为一份**目标技术栈画像**，用于指导：

- 要寻找哪些密钥模式（Snowflake 专用密钥、Databricks 令牌）。
- 要指纹识别哪些 SaaS 租户（Snowflake 账户 URL 模式）。
- 要探测哪些供应商产品指纹（JS 中的 Snowflake DSN 路径）。

---

## 43. Slack / Discord / Telegram 工作区发现

### 43.1 Slack

- **公开工作区搜索**（有限；Slack 曾有一个但已废弃）：
  - **Slofile**（第三方）：`https://slofile.com/` — 社区 Slack 工作区目录。
  - **Slacklist** / **Slack Communities** — 社区整理的列表。
- **邀请链接枚举** — Slack 邀请 URL 格式为 `https://join.slack.com/t/<workspace-slug>/shared_invite/<token>`。常见发现方式：
  - Google：`site:join.slack.com "{target}"` 或 `inurl:slack.com inurl:shared_invite "{target}"`。
  - GitHub：`"join.slack.com/t/<target-stem>"` filename:README。
  - Twitter/X / Reddit：搜索分享的邀请链接。
- **确认工作区存在**：访问 `https://<slug>.slack.com/api/auth.test`（在已认证会话调用时返回工作区元数据，但页面本身会因工作区是否存在而有不同返回）。
- **高价值发现**：任何绕过目标正常成员审批流程的开放邀请链接 → 操作者可在未经授权的情况下加入工作区 → MEDIUM/HIGH 发现项（取决于工作区中的内容）。

### 43.2 Discord

- **Discord 服务器发现**更难（没有集中的公共目录）。
- **DiscordServers.com** — 第三方目录。
- **Discord.me** / **Top.gg** — 社区目录。
- Google：`site:discord.gg "{target}"` 或 `site:discord.com "{target}"`。
- **确认服务器**：邀请 URL `https://discord.gg/<token>` 可通过 `https://discord.com/api/v9/invites/<token>?with_counts=true` 解析为 JSON。返回服务器名称、ID、成员数、频道信息。
- **Bot 枚举**：如果你找到 bot 令牌（目录 §17 第 47 行），使用 `getMe` 获取 bot 身份 + 它加入的服务器（只读检查）。

### 43.3 Telegram

已在 §38 中覆盖。快速参考：

- TGStat — 频道分析 + 搜索。
- Telemetr — 频道增长 + 重叠。
- Combot — 群组分析。
- 查看公开频道：`https://t.me/s/<channel>`。
- 邀请链接枚举：Google 搜索 `site:t.me "{target}"`。

### 43.4 Microsoft Teams（联盟）

- 参见配套方法论技能 §11.10。
- 通过 Microsoft Graph 检查联盟状态（需要认证）。
- 默认开放联盟 = 任何人都可以用 `<email>@<target>` 查找与目标用户聊天。

### 43.5 Mattermost / Rocket.Chat / 自托管

- `https://mattermost.<target>.com` 或 `chat.<target>` 模式。
- 开放注册检查：探测 `/signup` 页面；如果无需邀请即可访问 → 任何人都能加入。
- 检查版本披露（`/api/v4/system/ping`）以寻找已知 CVE。

---

## 44. 包仓库泄露挖掘

公共包仓库（npm、PyPI、RubyGems、Docker Hub 等）经常在已发布的包中包含无意泄露的密钥。

### 44.1 npm

- **按组织 / scope 搜索包：**
  ```bash
  npm search "<target-keyword>"
  npm view @<scope>/<package-name>
  ```
- **列出组织的包：** `https://www.npmjs.com/org/<org>` 或 `https://registry.npmjs.org/-/org/<org>/package`。
- **每个包的历史版本：** `https://registry.npmjs.org/<package>` — 包含所有版本的 JSON。
- **下载 tarball 进行扫描：**
  ```bash
  npm pack <package>@<version>
  tar -xzf package-version.tgz
  # Run secret catalog (§17) on extracted files
  ```
- **常见泄露：** `.env` 文件被包含在已发布的 tarball 中、`package.json` 的 `scripts` 引用内部 CI 密钥、`dist/` 构建中硬编码的 API 密钥。

### 44.2 PyPI

- **搜索包：** `https://pypi.org/search/?q=<target>`。
- **每个包的元数据 + 历史：** `https://pypi.org/pypi/<package>/json`。
- **下载 wheel/sdist 进行扫描：**
  ```bash
  pip download <package>==<version> --no-deps -d /tmp/pkg
  unzip /tmp/pkg/*.whl -d /tmp/pkg/extracted
  # Run secret catalog
  ```
- **常见泄露：** 带有硬编码 URL 的 `setup.py`、嵌入真实凭据的测试夹具、意外包含的 `.pypirc` 文件。

### 44.3 RubyGems

- **搜索：** `https://rubygems.org/search?query=<target>`。
- **每个 gem 的元数据：** `https://rubygems.org/api/v1/gems/<gem-name>.json`。
- **下载：**
  ```bash
  gem fetch <gem-name>
  gem unpack <gem-name>-<version>.gem
  ```

### 44.4 Cargo（Rust crates）

- **搜索：** `https://crates.io/search?q=<target>`。
- **每个 crate 的元数据：** `https://crates.io/api/v1/crates/<crate-name>`。

### 44.5 Packagist（PHP / Composer）

- **搜索：** `https://packagist.org/search/?q=<target>`。
- **每个包的元数据：** `https://packagist.org/packages/<vendor>/<package>.json`。

### 44.6 NuGet（.NET）

- **搜索：** `https://www.nuget.org/packages?q=<target>`。

### 44.7 Maven Central（Java）

- **搜索：** `https://search.maven.org/?q=<target>`。

### 44.8 Docker Hub / Quay / GHCR / ECR Public

已在 §16.18 中覆盖；为注册表清点工作流的完整性值得提及。

### 44.9 工作流

对每个注册表，对每个目标拥有的候选包：

1. 列出所有历史版本（通常 `<package>@1.0.0` 是干净的，但 `<package>@0.9.0` 泄露了密钥）。
2. 下载每个版本的归档。
3. 解压；对所有文件运行密钥目录（§17）。
4. 注意 `.env`、`package.json`/`setup.py`/`Cargo.toml` 中的硬编码值。
5. 对 Docker 镜像：扫描每一层（使用 `dive` 或 `skopeo` + `docker save` + 提取层）。

### 44.10 仿冒域名包监控

对目标拥有的每个已发布包，生成仿冒候选（相似名称、常见替换），并检查它们是否已被攻击者注册（供应链攻击面）。

```bash
# Example: target package "acme-utils"
# Candidates: acme-util, acmeutils, acme_utils, acme.utils, ac-me-utils, etc.
for candidate in acme-util acmeutils acme_utils acme.utils ac-me-utils; do
  npm view $candidate 2>&1 | head -3
done
```

如果某个候选被非目标方注册 → MEDIUM 发现项（仿冒域名包，可能的供应链攻击载体）。

---

## 45. 用于物理侦察的卫星影像

对于包含物理接触环节的评估项目（门禁卡、尾随、翻垃圾桶、现场网络），公共影像有助于侦察目标。

### 45.1 卫星影像来源

| 来源                            | URL                             | 备注                                                                          |
| ------------------------------- | ------------------------------- | ----------------------------------------------------------------------------- |
| **Google Earth Pro**            | 桌面应用                        | 历史时间线；主要城市高分辨率（亚米级）。                                      |
| **Google Maps**                 | maps.google.com                 | 当前；卫星图层；有时有建筑大堂内部的街景。                                    |
| **Bing Maps Bird's Eye**        | bing.com/maps                   | 许多地区的斜视/45 度影像；有时比俯视图更能看清建筑立面。                      |
| **Apple Maps Look Around**      | （iOS / Mac）                   | 街道级；主要城市有 3D。                                                       |
| **Yandex Maps Panorama**        | yandex.com/maps                 | 俄罗斯 + 全球；街景分辨率有时高于 Google。                                    |
| **NearMap**（付费）             | nearmap.com                     | 最高分辨率的商业影像；服务地区更新频繁（主要为美国/澳大利亚/新西兰/加拿大）。 |
| **Maxar / Planet Labs**（付费） | maxar.com / planet.com          | 任务编排 + 近期影像。                                                         |
| **Sentinel Hub EO Browser**     | apps.sentinel-hub.com           | 免费 Sentinel-2（10 米）；适合变化检测。                                      |
| **NASA Worldview**              | worldview.earthdata.nasa.gov    | 免费；多种传感器。                                                            |
| **Wayback ArcGIS**              | livingatlas.arcgis.com/wayback/ | 历史卫星影像。                                                                |
| **OpenStreetMap**               | openstreetmap.org               | 带建筑轮廓的众包地图数据。                                                    |

### 45.2 物理侦察要提取什么

- **建筑入口数量 + 位置** — 主入口、员工入口、装卸码头、消防出口。
- **停车场进出通道** — 单一有人值守入口 vs 开放停车场。
- **围栏线 + 摄像头位置** — 物理周界。
- **暖通空调 / 公用设施访问** — 屋顶通道、服务入口。
- **相邻占用者** — 同一建筑 / 商务园区内的其他租户。
- **停车场车辆类型** — 高管在场情况 + 员工数量的代理指标。
- **吸烟区位置** — 常见的社会工程摆点区域。

### 45.3 卫星之外的 OSINT 衍生物理情报

- **LinkedIn 员工照片** — 在办公室拍摄的个人资料照片中经常能看到工牌模板。
- **Glassdoor “办公室参观”照片** — 员工发布的室内照片。
- **Indeed / Glassdoor 评论** — 有时描述安全文化（“工牌检查松散”、“尾随很常见”）。
- **Instagram 带地理标签的照片** — 在办公室地址；揭示内部布局、工牌设计、厨房 / 公共区域位置。
- **公开新闻稿** — 常包含新办公室的“剪彩”照片，展示布局 + 高管面孔。
- **IT/安全人员的会议演讲** — 有时描述物理安全设置。
- **Meetup / 工作坊活动列表** — 在目标办公室举办；可能包含照片。

### 45.4 车辆 / 车队情报

- **LinkedIn/Instagram 背景中的车牌** — 有时能关联到特定高管。
- **卫星影像中的公司品牌车辆** — 车队数量 + 位置。
- **直升机停机坪** / **高管停车区** — 高层领导日常行程的线索。

### 45.5 纪律

- 记录影像 + 照片均为公开来源。
- 不要为了“验证”而擅闯 — OSINT 阶段的物理侦察 = 只看。
- 注明影像日期 — 建筑会变化。

---
