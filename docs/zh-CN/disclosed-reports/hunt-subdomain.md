> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-subdomain.md](../../disclosed-reports/hunt-subdomain.md)

# hunt-subdomain：模式库

> `hunt-subdomain` 背后的引用公开示例。**以下引用的 9 篇**均为可点击、内容经核实的 HackerOne 披露报告；操作者执行的方法论位于 `skills/hunt-subdomain/SKILL.md`。本技能此前声称 `report_count: 3` 且本目录中没有支撑语料库；现按本目录 README 的约定，核对为实际引用的数量（9）。

## 引用公开示例

### 指向已下线服务的悬空 CNAME

- **来源：** 一个漏洞赏金平台自己的资源子域仍指向一个未被认领的 HubSpot 风格落地页服务（<https://hackerone.com/reports/863551>，$500）；一个计时服务子域指向未被认领的 Heroku 应用（<https://hackerone.com/reports/424669>，$500）；一个 Mozilla CDN 预览子域被 CNAME 到攻击者可认领的暂存域（<https://hackerone.com/reports/2706358>，$500）。广泛引用但未付费的案例：同一赏金平台因 Instapage 过期的接管（<https://hackerone.com/reports/159156>）、一家咖啡零售商的 Azure Traffic Manager CNAME（<https://hackerone.com/reports/570651>）、GitLab Pages 上悬空的自定义域（<https://hackerone.com/reports/2523654>）、指向可认领主机的 SaaS 演示子域（<https://hackerone.com/reports/407355>），以及一个云资产通配区域下悬空 DNS 记录的六份报告集群，此处引用其第一份（<https://hackerone.com/reports/2269867>）。
- **模式形态：** CNAME 比服务存活更久。当 SaaS 账户、Heroku 应用、Pages 项目或 Traffic Manager 配置文件被删除后，DNS 记录仍然存在，任何人都可以注册目标名称并在受害者的子域上提供内容：作用于父域的 cookie、使用真实 URL 的钓鱼、CSP 绕过。
- **关键技巧：** 枚举子域，对所有子域进行 CNAME 解析，并将每个目标与可认领服务的指纹列表匹配（“Non-hub domain”风格的错误页面）。通配 DNS 区域会批量滋生此类问题，正如那份六报告集群所示。

### 悬空 NS 记录（区域接管）

- **来源：** 一个子域的 NS 记录指向未被认领的 DNS 区域，使攻击者获得整个区域而不仅仅是一个名称（<https://hackerone.com/reports/1342422>）。
- **模式形态：** 比悬空 CNAME 更罕见也更严重：子域本身的委派指向攻击者可注册的域名服务器，因此其下每条记录都由攻击者控制。
- **关键技巧：** 当子域的 NS 查询失败或由意外的提供商应答时，在继续之前检查该区域是否可在该提供商处认领。
