> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-laravel.md](../../disclosed-reports/hunt-laravel.md)

# hunt-laravel — 模式库

> `hunt-laravel` 背后的已引用公开示例。下方**引用的 3 篇**是可点击、经内容核验的 HackerOne 披露；操作者运行的方法论位于 `skills/hunt-laravel/SKILL.md`。本技能此前断言 `report_count: 14`，但本目录并无支撑语料库；现已按本目录 README 的约定与实际引用的数量（3）核对一致。

## 引用的公开示例

### 调试模式与日志暴露

- **来源：** 一家咖啡零售商的地方性 Laravel 实例暴露了应用日志与配置（<https://hackerone.com/reports/401098>）；另一个处于调试模式的 Laravel 实例泄露了环境变量，并为 Ignition RCE 类别打开了大门（<https://hackerone.com/reports/2765259>）。
- **模式形态：** 生产环境中的 `APP_DEBUG=true` 会将每个异常变成配置转储：数据库凭据、应用密钥、云密钥。`storage/logs` 下的日志文件通常可被 Web 读取，而 Ignition 调试工具在历史上可将暴露的调试页面转化为远程代码执行。
- **关键技巧：** 触发一个异常（畸形 JSON 请求体、错误路由）并阅读响应；然后探测 `/_ignition/execute-solution`、`/storage/logs/laravel.log` 和 `/.env`。仅应用密钥本身即可实现会话伪造；Ignition 路径则是 RCE。

### 框架包的认证缺陷

- **来源：** Laravel Passport 入门套件中的不当认证，通过已发布包中的硬编码密钥追踪到（<https://hackerone.com/reports/748214>）。
- **模式形态：** Laravel 应用继承其入门套件和包的认证态势；已发布的样板带有可预测密钥和不完整的防护。
- **关键技巧：** 对技术栈进行指纹识别（cookie、响应头、错误页面），拉取匹配入门套件的公开源码，并对比部署行为与其默认值。
