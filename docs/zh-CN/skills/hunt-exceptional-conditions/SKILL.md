---
name: hunt-exceptional-conditions
description: "Hunt mishandling of exceptional conditions — feed an endpoint malformed/unexpected input (wrong type, broken JSON, oversized field, null byte) and make it fail OPEN or leak internals: a verbose stack-trace / framework error page that discloses ORM internals, server file paths, library versions, or a language traceback. Use on any input-accepting endpoint (JSON APIs, forms, query params). Medium-High when the leak exposes internal structure that arms a deeper attack."
report_count: 0
sources: hackerone_public
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-exceptional-conditions/SKILL.md](../../../../skills/hunt-exceptional-conditions/SKILL.md)

# HUNT-EXCEPTIONAL-CONDITIONS — 详细错误 / 失效开放（Fail-Open）(A10:2025)

## 真正有价值的是什么

构建良好的应用会捕获错误并返回干净、通用的消息。有缺陷的应用在收到意料之外的输入时，会抛出未处理异常，并直接向客户端渲染**开发者错误页面**，泄露堆栈跟踪、ORM/查询内部细节、服务器端文件路径以及框架/库版本。这种泄露本身就是发现项（并为后续的 SQLi/RCE/路径攻击提供条件）。

## 侦察

任何解析输入的端点都是候选；最有价值的是：

```
JSON APIs that expect typed fields:  POST /api/* with {numbers, ids, enums}
Endpoints with numeric/id path or query params:  /item/{id}, ?page=, ?quantity=
Search / filter / sort params
File or content-type sensitive uploads
```

## 攻击 — 发送代码未预料到的内容

取一个已知正常的请求，每次只破坏一个假设：

- **错误类型：** 应用期望为数字/字符串的字段被发送为数组或对象，例如 `{"rating":"x","comment":[1,2,3]}`、`{"quantity":{}}`。
- **畸形请求体：** 截断/无效的 JSON、未终止的字符串、多余的大括号、错误/缺失的 Content-Type。
- **边界/超大值：** 超长字符串、巨大/负数/溢出的数字。
- 嵌入值中的 **空字节 / 控制字符**。

```
POST /api/Feedbacks   {"rating":"notanumber","comment":[1,2,3]}
GET  /item/' OR /item/%00   (also exercises the error path)
```

关注响应体，而不仅仅是状态码：500（甚至 200/400）且响应体包含堆栈跟踪或框架错误页面，才是信号。

## 什么算作泄露（成功信号）

当响应体包含跨框架的错误泄露特征时，发现项即被确认：

- **Node/Express + Sequelize：** `SequelizeDatabaseError`、`node_modules/sequelize`、包含内部路径的 JS 堆栈。
- **PHP：** `<b>Warning</b> ... /var/www/.../file.php on line N`。
- **Python：** `Traceback (most recent call last)`、`werkzeug.exceptions`。
- **Java：** `at com.app.Foo(Foo.java:42)` 堆栈帧。
- **.NET：** `Server Error in '/' Application`、`[System.XxxException: ...]` YSOD。

干净的 JSON 错误（`{"error":"Invalid input"}`）不包含内部信息，**不**构成发现项，那是正确的处理。泄露内部结构才算。

## 验证规范

- 捕获确切的泄露产物（路径、ORM 类、版本、堆栈帧），那才是证据。仅“返回了 500”不构成泄露。
- 记录该泄露为下一步提供了什么条件（例如泄露的 SQL 错误 → hunt-sqli；泄露的绝对路径 → hunt-lfi）。
