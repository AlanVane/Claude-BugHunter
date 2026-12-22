> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-grpc.md](../../disclosed-reports/hunt-grpc.md)

# hunt-grpc — 模式库

> `hunt-grpc` 背后的已引用公开示例。**下方引用的 1 个**是可点击、内容已核验的 HackerOne 披露；操作者所运行的方法论位于 `skills/hunt-grpc/SKILL.md`。本技能此前声称 `report_count: 6` 且本目录中没有支撑语料库；现按本目录 README 的约定，已与实际引用的数量（1）对齐。

## 引用的公开示例

### 未经身份验证的 gRPC 服务

- **来源：** 某支付 CLI 的本地守护进程暴露了一个无需身份验证的 gRPC 服务器，允许任何本地应用驱动它（<https://hackerone.com/reports/1369191>）。
- **模式形态：** gRPC 服务默认没有应用层身份验证；开发者假定 TLS 终止、服务网格或 localhost 就是边界。随后服务器反射（server reflection）会把每个方法通告给任何连接者。
- **关键技巧：** 首先探测反射（`grpcurl <host> list`）；若有响应，就枚举服务并在无凭据的情况下调用方法。对于 localhost 守护进程，要问的是哪些其他进程或网页能够访问该端口：绑定到所有接口或可通过 DNS 重绑定访问的套接字，会把本地假设变成远程漏洞。
