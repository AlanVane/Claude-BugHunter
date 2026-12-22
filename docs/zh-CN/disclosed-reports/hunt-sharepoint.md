> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-sharepoint.md](../../disclosed-reports/hunt-sharepoint.md)

# hunt-sharepoint：模式库

> `hunt-sharepoint` 背后的引用公开示例。**下文引用的 5 个** 是可点击、经内容核实的 HackerOne 披露；操作者执行的方法论位于 `skills/hunt-sharepoint/SKILL.md`。该技能此前断言 `report_count: 1`，但本目录中没有支撑语料库；现按本目录 README 中的约定，与实际引用的内容（5）核对一致。

## 引用的公开示例

### 暴露给匿名访问的 SharePoint Web 服务

- **来源：** 反复出现的披露：SharePoint 的 Web 服务（`.asmx`/`.wsdl`）在 ACL 遗漏的子域或路径上未认证应答，横跨不同环境的三个独立实例（<https://hackerone.com/reports/761158>，<https://hackerone.com/reports/807915>，<https://hackerone.com/reports/300539>）。
- **模式形态：** SharePoint 暴露数十个 SOAP 端点（`_vti_bin/*.asmx`），它们不均匀地继承站点权限。配置错误的匿名访问或薄弱的路径 ACL 会暴露列表内容、用户枚举和搜索。
- **关键技巧：** 扫查 `/_vti_bin/` 下的服务名称，并匿名请求每个服务的 `?wsdl`；返回 200 且带有服务描述即为发现项，其中 `Lists.asmx` / `UserGroup.asmx` 是高价值目标。

### 未认证 RCE 与凭据卫生

- **来源：** 通过 CVE-2019-0604 背后的 SharePoint 反序列化类别实现未认证远程命令执行（<https://hackerone.com/reports/534630>），以及一个集成应用在异常中记录了包含明文连接凭据的日志（<https://hackerone.com/reports/1652903>）。
- **模式形态：** SharePoint 的反序列化端点是一个常驻的 RCE 类别，拥有公开利用链；而处理 SharePoint 凭据的附加应用常常把日志当作存放密钥的安全之地。
- **关键技巧：** 对构建版本做指纹识别（`/_layouts/15/`、文档元数据、错误字符串），并在进行任何实时测试之前与公开 CVE 列表匹配；对于集成应用，触发一次认证失败并读取错误路径写入的内容。
