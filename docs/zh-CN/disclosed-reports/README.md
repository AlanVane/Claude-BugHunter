> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/README.md](../../disclosed-reports/README.md)

# 已公开披露报告模式库

这里的每个 `hunt-<class>.md` 都是对应 `skills/hunt-<class>/SKILL.md` 背后的**引用依据**。SKILL.md 保存操作者执行的方法论；这些文件保存*证明这些模式真实存在的公开披露*。内容经过提炼并附引用，从不逐字复制：价值在于技术，而不在于受害者。

## `report_count` 约定

一项技能的 `report_count:` frontmatter 等于**其模式库中引用的不同已公开披露报告 URL 数量**（`grep -oE 'reports/[0-9]+'` → 去重）。它可被 grep 审计：该数字始终等于文件中可数出的数量。不会断言任何读者无法点击核实的内容。

- 数量**上升** = 新增了真实引用的报告。
- 数量**下降**（例如 `hunt-source-leak` 31→7）= 之前的数字是*在没有*支撑语料库的情况下断言的，现已与实际引用的内容核对一致。这是诚实，而不是覆盖范围缩水：**SKILL.md 的方法论正文未改变**；只是引用依据计数现在与事实相符。

全仓库的 `681` 标题数字是另一种度量：核心类别中提炼出的**模式**数量，因此保持原样。`633` 是现在可审计的**逐条引用的已公开披露报告**数量。两个数字并列呈现，各自含义如实。

## 当某个类别没有可引用的公开披露时

有些技术确实存在，但从未单独披露：NTLM 信息泄露会作为中继、AD 或 SSRF 报告中的一个步骤出现，隐藏的 SPA API 会出现在它所促成的访问控制漏洞报告中。再多的采集也无法产生一篇以该类别命名的报告，因此在那里填写 `report_count` 会断言一个不可能存在的语料库，而填 `0` 又会被解读为“这种技术不存在”。

这些技能改为声明 `curation: uncited`，而不声明 `report_count`：

```yaml
sources: github, authorized-engagement
curation: uncited
```

该状态表示计数是有意缺省的。`scripts/lint_skills.py` 会拒绝任何其他 `curation` 值，也会拒绝同时声明 `curation: uncited` 和 `report_count` 的技能。技能目录会将这类技能的数量单元格渲染为 `—`。当前使用该状态的类别：`hunt-ntlm-info`、`hunt-spa-api` 和 `hunt-misc`。

## 两层引用依据（Web + API）

深度 API 漏洞（mass-assignment、BOLA/BFLA、影子/僵尸 API、GraphQL 深度查询）很少被公开披露，因此 H1 报告对它们的覆盖不足。此类技能依据的是**第二层**依据，引用在 SKILL.md 的 `sources:` 下（PortSwigger / Assetnote 研究、具名 CVE），而不是 `report_count`。两层依据使用不同标签，绝不混为一谈：`report_count` = 仅限已公开披露报告；`sources:` = 研究 / CVE 依据。

## 可信度闸门

`research/reports/verify_citations.py` 是让这些文件可信的检查。它会对每篇引用的报告抓取**公开**主题（标题 + `<meta>` 摘要），对该内容重新运行类别路由器，并标记任何实际主题无法佐证其所引用技能的报告：

```
python3 research/reports/verify_citations.py            # verify all
python3 research/reports/verify_citations.py --skill hunt-saml
```

当前状态：**633 篇唯一引用报告**，每一篇都是真实的公开 HackerOne 报告，其主题均已阅读并确认能够佐证其所归属的类别。`verify_citations.py` 中的自动路由器仍会将少量残余标记为 `weak` 或 `mismatch`：这些是真正正确的引用上的分类器伪影（例如路由器归入通用类别的 Node 路径遍历、被它读作 JWT 的 Laravel 认证漏洞），而不是错误引用。添加任何引用后请重新运行此脚本，并在信任任何新标记之前确认它属于伪影而非错误引用。

## 泛化规则

目标始终会被泛化：受害者的主机名/公司名会被移除，而**技术**和**报告 URL**会被保留。`scripts/scan_identifiers.py`（泄漏防护）会对每次变更运行；正文中出现真实目标名称是一个缺陷，而不是引用。
