> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-xxe.md](../../disclosed-reports/hunt-xxe.md)

# hunt-xxe — 模式库

> `hunt-xxe` 背后的已引用公开示例。下方**引用的 21 篇**是可点击、经内容核验的 HackerOne 披露；操作者运行的方法论位于 `skills/hunt-xxe/SKILL.md`。本技能此前断言 `report_count: 10`，但本目录并无支撑语料库；现已按本目录 README 的约定与实际引用的数量（21）核对一致。

## 引用的公开示例

### 生产端点与 API 中的 XXE

- **来源：** 被广泛引用的零售案例：一家咖啡零售商中国招聘站点上的 ASPX 端点（<https://hackerone.com/reports/500515>），以及同一家零售商的新加坡 REST API（<https://hackerone.com/reports/762251>）。某社交网络的 SXMP 图像处理器解析了外部实体（<https://hackerone.com/reports/248668>）。某搜索引擎的 `x.js` 端点存在 XXE，其修复被一次盲 XXE 部分绕过击破（<https://hackerone.com/reports/483774>, <https://hackerone.com/reports/486732>）。两台美国国防部 Web 服务器（<https://hackerone.com/reports/227880>, <https://hackerone.com/reports/188743>）、一家数据集成供应商的登录、搜索和市场 API（<https://hackerone.com/reports/105753>, <https://hackerone.com/reports/106797>）、一家运输公司的营销站点存在盲带外 XXE（<https://hackerone.com/reports/154096>, $500）、一个 XML 解析器缺陷被提升为 RCE（<https://hackerone.com/reports/55431>）、一个从本地文件读取到反序列化再到 XXE 再到 RCE 的完整利用链（<https://hackerone.com/reports/415501>），以及一个具有 RCE 潜力的企业套件 CVE（<https://hackerone.com/reports/710654>）。
- **模式形态：** 任何解析 XML 的端点——SOAP 服务、接收 XML 请求体的 REST API、SAML 相邻处理器、图像处理器——在解析器保持默认配置时都可能解析外部实体。当响应不显示任何内容时，盲变体通过 DNS/HTTP 外泄。
- **关键技巧：** 测试端点接受的每一种 content-type，而不只是文档中声明的那一种；声称 JSON 的 API 往往仍会将 XML 请求体路由到解析器。当没有任何回显时，使用外部 DTD 走带外并观察你的监听器——DuckDuckGo 那对案例表明，首次修复通常只杀死了反射型案例而遗漏了盲型。

### 通过文件上传触发 XXE

- **来源：** 一个 XMP 元数据携带 payload 的 JPEG（<https://hackerone.com/reports/836877>）、一个作为 zip 打开并将 payload 写入 `sheet1.xml` 的 XLSX（<https://hackerone.com/reports/105434>）、一个通用文件上传功能（<https://hackerone.com/reports/105787>）、上传的 SVG 文件（<https://hackerone.com/reports/130661>），以及某社交平台上传管道中文档处理环节的盲 XXE（<https://hackerone.com/reports/296622>, $500）。
- **模式形态：** Office 文档、图像和 SVG 都是 XML 容器。上传管道在服务端用库解析它们，而这些库的 XXE 默认配置恰恰是没人会检查的。
- **关键技巧：** 在真实文件格式内部构造 payload：解压 docx/xlsx，将实体植入工作表或 core-properties 部分，再重新打包。对于图像，XMP 元数据能挺过大多数重新编码器；对于 SVG，文件本身就是 XML。

### 爬虫、连接器和审计工具中的 XXE

- **来源：** 一个站点审计功能解析攻击者提供的 `sitemap.xml`，从而暴露文件和目录（<https://hackerone.com/reports/312543>）；一个企业搜索爬虫抓取并解析恶意站点地图（<https://hackerone.com/reports/1156748>）；一个连接器设计工具允许任意文件读取（<https://hackerone.com/reports/112116>）。
- **模式形态：** 抓取你提供的 URL 并解析返回内容的功能（爬虫、导入器、审计工具、webhook 测试器）会把 XXE 变成带文件读取的 SSRF：你托管在 XML 中的实体让解析器指向 `file:///` 或内部主机。
- **关键技巧：** 自己托管恶意站点地图/feed，让该功能指向它，并把第一个实体设为指向你监听器的金丝雀，这样在尝试 `file:///etc/passwd` 之前就能了解解析器的行为。
