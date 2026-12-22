> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/people-osint.md](../../../../../skills/offensive-osint/references/people-osint.md)

# 人员、用户名、电话、社交、公开记录 OSINT

> `offensive-osint` 技能的参考内容。原为单块 SKILL.md 的 §7 + §8 + §9 + §10 + §13 + §14（为体积/加载效率于 2026-05-02 重构）。

## 7. 搜索引擎

| 工具                                                                        | 备注                             |
| --------------------------------------------------------------------------- | -------------------------------- |
| [Carrot2](https://search.carrot2.org/#/search/web)                          | 按主题对结果聚类                 |
| [etools](https://www.etools.ch/)                                            | 元搜索                           |
| [Kagi](https://kagi.com/)                                                   | 隐私优先、非个性化               |
| [Brave Search](https://search.brave.com/)                                   | 独立索引；Goggles 用于自定义排序 |
| [PDF Search](https://www.pdfsearch.io/)                                     | PDF + 目录                       |
| [Google Fact Check Explorer](https://toolbox.google.com/factcheck/explorer) | 跨站点事实核查                   |

---

## 8. 用户名与邮箱调查

| 工具                                                                      | 用途                   |
| ------------------------------------------------------------------------- | ---------------------- |
| [Sherlock](https://github.com/sherlock-project/sherlock)                  | 跨社交网络的用户名搜索 |
| [Maigret](https://github.com/soxoj/maigret)                               | 按用户名收集资料       |
| [What's My Name](https://whatsmyname.app/)                                | 用户名搜索             |
| [Holehe](https://github.com/megadose/holehe)                              | 邮箱注册检查           |
| [Epieos](https://epieos.com/)                                             | 邮箱转向与元数据       |
| [OSINT Industries](https://osint.industries/)                             | 邮箱/用户名/电话查询   |
| [Hunter.io](https://hunter.io/)                                           | 域名 → 邮箱            |
| [EmailRep](https://emailrep.io/)                                          | 邮箱声誉               |
| [Emailable](https://emailable.com/)                                       | 邮箱验证               |
| [Mugetsu](https://mugetsu.io/)                                            | X/Twitter 用户名历史   |
| [RocketReach](https://rocketreach.co/) / [Apollo](https://www.apollo.io/) | 邮箱富化 + 模式猜测    |
| [PhoneInfoga](https://github.com/sundowndev/phoneinfoga)                  | 电话号码情报           |

浏览器扩展：[GetProspect](https://chromewebstore.google.com/detail/email-finder-getprospect/bhbcbkonalnjkflmdkdodieehnmmeknp)、[SignalHire](https://chrome.google.com/webstore/detail/signalhire-find-email-or/aeidadjdhppdffggfgjpanbafaedankd)。

---

## 9. 人物搜索

- [TruePeopleSearch](https://www.truepeoplesearch.com/) —— 免费的美国人物搜索。
- [WhitePages](https://www.whitepages.com/)、[Spokeo](https://www.spokeo.com/)、[Webmii](https://webmii.com/)、[Pipl](https://pipl.com/)（付费）。
- [Clearbit](https://clearbit.com/) —— 公司/个人数据富化。
- [FaceCheck](https://facecheck.id/) / [FaceSeek](https://faceseek.online/) —— 反向人脸搜索。

---

## 10. 电话号码 OSINT

- [TrueCaller](https://www.truecaller.com/) —— 来电显示 + 垃圾信息拦截。
- [ThatsThem](https://thatsthem.com/) —— 反向电话搜索。
- [Infobel](https://infobel.com/) —— 非美国电话搜索。
- [FreeCarrierLookup](https://freecarrierlookup.com/) —— 运营商/类型（美国）。
- [NumlookupAPI](https://numlookupapi.com/) [Freemium] —— 程序化运营商查询。
- [CallerIDTest](https://calleridtest.com/)、[Advanced Background Checks](https://www.advancedbackgroundchecks.com/)。

---

## 13. 社交媒体

| 平台             | 工具                                                                                                                                                                                                 |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Instagram        | [Picuki](https://www.picuki.com/) —— 无需账户查看资料                                                                                                                                                |
| X/Twitter        | [snscrape](https://github.com/snscrape/snscrape) —— 首选 CLI 抓取器；Twint 作为回退                                                                                                                  |
| Facebook         | [Graph Search](https://inteltechniques.com/tools/Facebook.html)、[sowsearch.info](https://sowsearch.info/)、[lookup-id.com](https://lookup-id.com/)、[whopostedwhat.com](https://whopostedwhat.com/) |
| Facebook（研究） | [Meta Content Library](https://transparency.meta.com/researcher) —— CrowdTangle 继任者（研究者准入）                                                                                                 |
| YouTube/Twitch   | [Social Blade](https://socialblade.com/) —— 分析数据                                                                                                                                                 |
| TikTok           | [Tokboard](https://tokboard.com/) —— 趋势 + 资料分析                                                                                                                                                 |
| Reddit           | [Reveddit](https://www.reveddit.com/) —— 被移除内容；[RedTrack.social](https://redtrack.social/) —— 用户历史                                                                                         |
| Bluesky          | [Firesky](https://firesky.tv/) —— 实时 firehose；[SkyView](https://bsky.jazco.dev/) —— 关注者图谱                                                                                                    |
| Mastodon         | [FediSearch](https://fedisearch.skorpil.cz/) —— 跨实例搜索；[Fedifinder](https://fedifinder.glitch.me/) —— 查找 Twitter 用户在 Mastodon 上的账号                                                     |
| 人脸             | [Search4Faces](https://search4faces.com/)                                                                                                                                                            |

---

## 14. 公开记录与公司信息

- [OpenCorporates](https://opencorporates.com/) —— 全球最大的开放公司数据库。
- [SEC EDGAR](https://www.sec.gov/edgar.shtml) —— 美国公司备案。
- [OpenOwnership Register](https://register.openownership.org/) —— 受益所有权。
- [MuckRock](https://www.muckrock.com/) —— FOIA 资料库 + 申请追踪。
- [EU Tenders (TED)](https://ted.europa.eu/) —— 欧盟采购公告。
- [World Bank Projects](https://projects.worldbank.org/) —— 项目 + 采购记录。
- [UK Companies House](https://find-and-update.company-information.service.gov.uk/) —— 英国公司 + 高管 + 备案。

### 14.1 俄罗斯注册处

[Rusprofile](https://www.rusprofile.ru/)、[Kontur.Focus](https://focus.kontur.ru/)（freemium）、[zakupki.gov.ru](https://zakupki.gov.ru/)（采购）、EGRUL/EGRIP（官方，有验证码闸门）。

### 14.2 中国注册处 + USCC + ICP

- **GSXT** —— [gsxt.gov.cn](https://www.gsxt.gov.cn/) 国家企业信用信息公示；与天眼查 / 企查查交叉核对。
- **USCC（统一社会信用代码）** —— 分配给所有中国法律实体的 18 字符实体 ID。格式：`<region:6><authority:2><type:1><serial:9>`。用于把 GSXT 记录与 ICP 备案关联起来。
- **ICP Beian** —— [beian.miit.gov.cn](https://beian.miit.gov.cn/) —— 在中国大陆提供流量的每个域名都必须办理 ICP 备案；备案将域名关联到 USCC，进而关联到 GSXT 中的法律实体。
- 工作流：`target.cn` 域名 → ICP 查询 → USCC → GSXT → 实体名称 + 高管 + 相邻注册实体。

### 14.3 制裁与合规

- [OFAC SDN List](https://sanctionssearch.ofac.treas.gov/)、[EU Sanctions Map](https://www.sanctionsmap.eu/)。
- [OpenSanctions](https://www.opensanctions.org/) —— 聚合数据。
- [OCCRP Aleph](https://aleph.occrp.org/) —— 调查性文件、泄漏材料、公司记录。

---
