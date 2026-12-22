> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-springboot.md](../../disclosed-reports/hunt-springboot.md)

# hunt-springboot — 模式库

> `hunt-springboot` 背后的引用公开示例。**下面引用的 9 个**是可点击、经内容验证的 HackerOne 披露；操作者运行的方法论位于 `skills/hunt-springboot/SKILL.md`。本技能此前断言 `report_count: 16`，但本目录中没有支撑语料库；现按本目录 README 的约定，与实际引用的数量（9）对齐。

## 引用的公开示例

### 暴露的 Spring Boot Actuator 端点

- **来源：** 平台上最大的两笔 actuator 赏金：`/heapdump` 及其同类在认证失效的情况下可公开访问，出现两次——持有会话密钥和凭证的内存转储（<https://hackerone.com/reports/838635>，$12,500；<https://hackerone.com/reports/862589>，$5,000，升级为账户接管）。同一暴露类别但无赏金：极度敏感的 actuator 端点开放（<https://hackerone.com/reports/1022048>）、内存转储和 `/env` 泄露（<https://hackerone.com/reports/1019367>），以及列出所有端点的裸 `/actuator` 根路径（<https://hackerone.com/reports/1662474>）。
- **模式形态：** Spring Boot 的 actuator 自带端点（`/heapdump`、`/env`、`/beans`、`/mappings`、`/gateway/routes`），它们假设前方有一层认证。在仅保护应用路由的代理之后，它们会匿名响应。
- **关键技巧：** 获取 `/actuator` 查看索引，再获取 `/actuator/heapdump` 获取核心机密：在转储中 grep `Authorization:`、`password=` 和云密钥。ATO 报告展示了标准利用链：heapdump、会话 cookie 或重置令牌、登录。

### Jolokia 与 Spring Boot Admin

- **来源：** 通过验收主机上暴露的 Jolokia 端点实现本地文件包含（<https://hackerone.com/reports/1641661>），以及 Jolokia 端点上的反射型 XSS（<https://hackerone.com/reports/1714563>）。Spring Boot Admin 仪表板使用默认凭证，出现两次（<https://hackerone.com/reports/1417635>，<https://hackerone.com/reports/954818>）。
- **模式形态：** Jolokia 通过 HTTP 暴露 JMX（读取 bean、调用操作，有时可部署）；Spring Boot Admin 将 actuator 数据聚合在随附已知默认值的登录之后。
- **关键技巧：** 在每个 Java 风格主机上探测 `/jolokia` 和 `/jolokia/list`，并在继续之前对任何 Spring Boot Admin 登录尝试 `admin:admin`；两者都是五分钟检查，却可能带来严重结果。
