> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-nodejs.md](../../disclosed-reports/hunt-nodejs.md)

# hunt-nodejs — 模式库

> `hunt-nodejs` 背后的已引用公开示例。下方**引用的 28 篇**是可点击、经内容核验的 HackerOne 披露；操作者运行的方法论位于 `skills/hunt-nodejs/SKILL.md`。本技能此前断言 `report_count: 24`，但本目录并无支撑语料库；现已按本目录 README 的约定与实际引用的数量（28）核对一致。

## 引用的公开示例

### npm 生态中的原型污染

- **来源：** 定义这一类的 lodash 报告——对 `Object.prototype` 的属性注入（<https://hackerone.com/reports/712065>, <https://hackerone.com/reports/380873>, <https://hackerone.com/reports/310443>, <https://hackerone.com/reports/864701>）——以及整个生态中的相同原语：jQuery `$.extend`（<https://hackerone.com/reports/454365>）、`merge`（<https://hackerone.com/reports/381194>）、`dot-prop`（<https://hackerone.com/reports/719856>）、`nested-property`（<https://hackerone.com/reports/788883>）、`i18next`（<https://hackerone.com/reports/968355>）、`property-expr`（<https://hackerone.com/reports/910206>）、`fastify-multipart` 多部分解析（<https://hackerone.com/reports/804772>）、`typeorm`（<https://hackerone.com/reports/869574>，被提升为 SQL 注入/DoS）、Node 核心中 `console.table` 的 `properties` 参数（<https://hackerone.com/reports/1431042>），以及 lodash 的 `_.template` 被转化为服务端模板注入（<https://hackerone.com/reports/904672>）。
- **模式形态：** 任何递归合并、深度设置或模板辅助函数，只要遍历攻击者控制的键而未过滤 `__proto__`、`constructor` 和 `prototype`，就能让攻击者改变进程中的每个对象。影响从来不是污染本身，而是读取被污染属性的下游注入点。
- **关键技巧：** 追踪一个被污染的属性到读取它的注入点：模板渲染（SSTI）、查询构造器（SQLi/NoSQLi）、子进程派生选项（通过 `shell` 或 `env` 实现 RCE），或 HTML 清理器的允许列表（存储型 XSS）。止步于“我污染了 `Object.prototype`”而没有注入点的报告会被当作信息类关闭；注入点才是缺陷。

### 生产应用中串联到 XSS 的原型污染

- **来源：** 某搜索提供商的安装脚本用有漏洞的 `deparam` 解析 `location.hash`，将原型污染转化为一个高流量博客上的 XSS（<https://hackerone.com/reports/998398>）。某 Git 托管平台的 Mermaid 图表渲染被污染为存储型 XSS 两次——最初的向量以及对其修复的绕过（<https://hackerone.com/reports/1106238>, $3,000; <https://hackerone.com/reports/1280002>, $3,000）。某网约车资产管道中携带的旧版 lodash 导致 DOM XSS（<https://hackerone.com/reports/248560>）。
- **模式形态：** 客户端原型污染是一种 XSS 投递机制：污染模板或清理器代码所信任的属性（`html`、`allowlist`、`srcdoc`），然后等待框架将其渲染。
- **关键技巧：** 在目标的 JS 中搜索对解析后输入（hash、query、JSON、postMessage）的 merge/extend 调用，污染渲染层读取的属性，并把每个“已修复”的污染缺陷都当作寻找第二个向量的邀请——Mermaid 那一对案例就是这种模式。

### 构建与打包工具中的命令注入

- **来源：** 针对 AWS CDK 库的两份报告：在资产构建期间将未清理的打包选项传给 shell，出现了两次（<https://hackerone.com/reports/3637898>, <https://hackerone.com/reports/3558713>）。
- **模式形态：** 基础设施即代码和构建工具会通过 shell 执行由攻击者能影响的配置文件（仓库内容、PR diff、环境）拼装的选项。构建服务器是拥有云凭据的特权身份。
- **关键技巧：** 阅读工具从选项到 argv 的拼装过程。任何落入 shell 字符串或未校验的 `spawn` 选项的对象属性都是注入；带 IAM 角色的 CI runner 会使其变成 RCE。

### Node.js 运行时与权限模型缺陷

- **来源：** Node 自身安全项目的披露：完整性策略检查被绕过（<https://hackerone.com/reports/2208860>, $1,270）、权限模型通过未检查的 Unix 域套接字被绕过（<https://hackerone.com/reports/3465156>）以及通过其错误阻止的路径遍历被绕过（<https://hackerone.com/reports/2225660>, $2,330）、通过存储在 `Uint8Array` 中的路径进行路径遍历（<https://hackerone.com/reports/2256167>, $3,495）、在 `Connection: close` 之后用制表符进行 HTTP 请求走私（<https://hackerone.com/reports/3723248>）、对 TLS 回调崩溃的不完整修复（<https://hackerone.com/reports/3781015>）、URL 格式化中的断言失败（<https://hackerone.com/reports/3546390>），以及 `async_hooks` 下无法捕获的栈溢出错误（<https://hackerone.com/reports/3456295>）。
- **模式形态：** 运行时本身就是攻击面：权限模型、HTTP 解析和错误处理都带有绕过类别，而 Node 版本指纹能准确告诉你哪些是敞开的。
- **关键技巧：** 从错误页面、响应头或泄露的 `package.json` 中识别运行时版本指纹，然后按该版本的已披露缺陷列表对照暴露面逐项排查。不完整修复是反复出现的子类：针对一个回调崩溃的补丁遗漏了其同类。
