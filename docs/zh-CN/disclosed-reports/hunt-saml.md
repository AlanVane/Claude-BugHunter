> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-saml.md](../../disclosed-reports/hunt-saml.md)

# hunt-saml — 模式库

> `hunt-saml` 背后的模式与可验证的公开示例。面向操作者的参考，并非完整枚举。这里引用的示例是学术研究、CVE 条目以及任何读者都能搜索并核实的广泛讨论行业类别；未引用的模式则来自公开 SAML 库公告、OASIS 规范以及会议研究的一般操作者知识。

SAML 攻击能带来顶级赏金，因为一份伪造的断言可静默冒充目录中的任何用户——通常包括管理员——而且 SP 侧授权往往把 SSO 之后的会话视为完全可信。缺陷几乎从不位于密码学本身；它位于签名验证器与随后*读取*该文档的应用逻辑之间的解析器分歧中。下方的模式围绕真实披露中反复出现的原语聚类：XML 签名包装、签名剥离、注释注入、缺少受众/接收方校验、密钥信任过度接受，以及重放窗口。每条条目都包含确切的 XML 操作，因为 SAML 在网络上只是惰性文本，而缺陷通常是一次元素移动或一次属性翻转。

## 引用的公开示例

### XML 签名包装研究 — Juraj Somorovsky 等（波鸿鲁尔大学）

- **来源：** 波鸿鲁尔大学网络与数据安全教席的学术研究，始于 2012 年的论文 "On Breaking SAML: Be Whoever You Want to Be"（Somorovsky、Mayer、Schwenk、Kampmann、Jensen — USENIX Security '12）。后续工作编目了八种 XSW 变体，并针对主要 SAML 框架进行了演示。可通过论文以及实现这些变体的 SAML Raider Burp 扩展进行核实。
- **模式形态：** 攻击者取一份合法签名的 `<Response>` 或 `<Assertion>`，移动已签名元素，同时注入应用逻辑会先读取的伪造 Assertion。签名仍能验证，因为验证器按 ID 定位其引用的元素，但应用按文档位置读取了不同的元素。
- **关键技巧：** 八种编目变体（XSW1–XSW8）的区别在于包装元素的放置位置，以及解析器遍历树以提取 NameID 和 AttributeStatement 的方式。
- **为何重要：** 这是经典的 SAML 缺陷类别。每个 SAML 库都至少有过一个与 XSW 相关的 CVE；变体持续有效，是因为库作者修复了一条路径却未修复全部八种。SAML Raider 工作流（循环 XSW1–XSW8）是必备的基准工作。

### NameID 中的注释注入（行业类别，2018 年）

- **来源：** 2018 年 2 月跨 SAML 库的协同披露——Duo Security 的 "Duo Finds SAML Vulnerabilities Affecting Multiple Implementations" 公告以及 CVE-2018-0489（Shibboleth）、CVE-2017-11427（OneLogin python-saml）、CVE-2017-11428（OneLogin ruby-saml）。引用该类别——许多 CVE 在同一波中落地，因为各库的根因完全相同。
- **模式形态：** 签名基于规范化 XML 计算，而规范化会跨注释保留文本节点值。随后读取 `NameID` 的应用代码使用不同的 DOM 遍历原语，它只返回第一个文本节点，_在注释处停止_。因此 `<NameID>admin@target.com<!---->@attacker.com</NameID>` 对完整字符串签名，但 SP 只读取 `admin@target.com`。
- **关键技巧：** 空的 `<!---->` 足以切分文本节点流。当签名方和读取方使用相同的规范化时此方法失效，但签名方与下游 getNameID() 经常不一致。
- **为何重要：** 纯粹的解析器分歧，无需破坏签名。可借此转向攻击任何其 NameID 前缀可由攻击者构造的用户。

### CVE-2023-40337 — Citrix ADC / Gateway SAML 注销断言处理

- **来源：** NVD CVE-2023-40337 与 Citrix 公告 CTX583755。Citrix ADC / Gateway 在配置为 SAML SP 时，在注销期间处理断言字段的方式允许已认证攻击者提升权限。可通过 Citrix 的安全公告和 NVD 条目核实。
- **模式形态：** 注销端点经常重新解析断言数据，却不重新运行登录路径所做的全部校验——接收方、受众、重放。能生成针对该 SP 的任何有效断言的攻击者可操纵注销相关声明以改变会话状态。
- **关键技巧：** 登录路径的 SAML 验证器受到审查；注销路径 / 重新认证路径的验证器则不会。测试每个接受 `SAMLResponse` 或 `SAMLRequest` 的端点，而不只是 AssertionConsumerService。
- **为何重要：** SAML 攻击面是解析断言的任何地方。`/saml/acs` 之外的代码路径通常校验不足。

### OWASP SAML 安全备忘单

- **来源：** OWASP SAML Security Cheat Sheet，可在 cheatsheetseries.owasp.org 获取。它枚举了 SAML SP 必须执行的每一步校验：签名验证、签发者检查、接收方检查、受众限制、NotBefore / NotOnOrAfter、重放保护、主体确认方法。
- **模式形态：** 该备忘单是一份检查清单。对每一项问：“这个 SP 是否强制执行了它？”每个未强制执行的项都至少对应一个缺陷类别。
- **关键技巧：** 把备忘单当作反向缺陷列表来读。每个“MUST”在某处都是反复出现的缺陷。
- **为何重要：** 权威参考。撰写报告时，引用被违反的具体 OWASP 建议能迅速结束大量研判争论。

## 已披露的 HackerOne 报告（已支付赏金的示例）

此类别的已支付赏金公开披露，作为上述研究/CVE 依据之上的补充。目标已泛化；每项均链接其来源。

### 签名验证绕过 / XSW → 以任意用户身份认证（已披露赏金示例）

- **来源：** 跨多个项目披露（<https://hackerone.com/reports/223014>, <https://hackerone.com/reports/2579939>, <https://hackerone.com/reports/136169>）。
- **模式形态：** SP 接受签名未被正确校验的断言——未签名断言、对错误元素的签名（XSW），或被绕过的验证——因此攻击者伪造 `NameID` 并以任何人的身份登录。
- **关键技巧：** 捕获一份有效的 SAMLResponse，然后：剥离签名、包装已签名元素并注入伪造断言（XSW），或替换 `NameID`。任一被接受的变体 = 完全认证绕过。
- **为何重要：** 以包括管理员在内的任意用户身份认证；企业级关键问题，稳定获得四到五位数赏金。

### RelayState / ACS URL 校验 → ATO / 开放重定向

- **来源：** 跨多个项目披露（<https://hackerone.com/reports/1923672>, <https://hackerone.com/reports/2101076>）。
- **模式形态：** 对 RelayState 或 ACS/返回 URL 校验不足，让攻击者把已认证流程重定向到受控端点，或将 SSO 绑定到攻击者选择的账户。
- **关键技巧：** 篡改 RelayState 和 ACS URL；检查断言或会话是否落在攻击者源上。在 SSO 自动开通账户的场景中，可串联注册域名强制绕过。
- **为何重要：** 捕获 SSO 断言或劫持开通流程 → 在 SSO 联邦面上实现 ATO。

### 更多已公开披露报告（此类）

- <https://hackerone.com/reports/171398>

---

## 模式库

### XSW1 — 在签名上方注入兄弟节点

- **何时怀疑：** SP 接受由合法 IdP 签名的 SAML 响应，并从断言中读取 NameID / AttributeStatement。你拥有有效登录。
- **测试：** 捕获你自己的合法 SAML 响应。在 SAML Raider 中应用 "XSW1"。手动操作：克隆现有已签名 `<Assertion>`，在克隆中将 `NameID` 改为 `admin@target.com`，将克隆的 `ID` 设为新值，将克隆作为原始 `<Assertion>` 的兄弟节点插入到已签名元素*之前*。保持签名指向原始 `Assertion` ID。
  ```xml
  <samlp:Response>
    <saml:Assertion ID="evil">
      <saml:Subject><saml:NameID>admin@target.com</saml:NameID></saml:Subject>
      <saml:AttributeStatement>
        <saml:Attribute Name="Role"><saml:AttributeValue>Administrator</saml:AttributeValue></saml:Attribute>
      </saml:AttributeStatement>
    </saml:Assertion>
    <saml:Assertion ID="legit-original">
      <saml:Subject><saml:NameID>you@target.com</saml:NameID></saml:Subject>
      <ds:Signature>...covers ID=legit-original...</ds:Signature>
    </saml:Assertion>
  </samlp:Response>
  ```
- **验证：** 重新编码（仅 base64——除非原始内容为 base64+gzip），URL 编码，POST 到 `/saml/acs`。如果 SP 以 `admin@target.com` 身份让你登录，而签名库报告响应已签名，则 XSW1 成功。尽可能使用带唯一标记的管理员测试账户；否则检查目录中你可验证其存在性的 NameID。
- **赏金等级依据：** Critical。接管包括管理员在内的任意用户。

### XSW2–XSW8 — 变体放置位置

- **何时怀疑：** XSW1 未成功。不同库以不同方式遍历文档——first-Assertion、last-Assertion、深度优先、广度优先。
- **测试：** SAML Raider 提供一键变体。手动操作：将恶意断言放置在 (a) 原始 Response 的 `<Extensions>` 内，(b) 包装在原始已签名 Assertion 的 `Object` 元素内，(c) 作为父元素包装在原始已签名 Assertion _之外_，(d) 作为签名下方的兄弟节点，等等。每种变体存在，都是因为某些解析器以该特定顺序遍历 DOM。
- **验证：** 与 XSW1 相同——SP 以伪造的 NameID 让你登录，同时签名验证报告成功。
- **赏金等级依据：** Critical。

### NameID 中的注释注入

- **何时怀疑：** 库版本早于 2018 年补丁，或者自定义 SAML 实现在签名验证后使用 `node.textContent` / `getTextContent()` 提取 NameID。
- **测试：** 在合法 SAML 响应中修改 NameID（不重新签名）：
  ```xml
  <saml:NameID>admin@target.com<!---->@attacker.com</saml:NameID>
  ```
  签名基于原始 NameID 计算，但如果你能用自己的合法 IdP 密钥对重新签名（因为你控制自己的合法 SAML 流程），请在*你自己的* NameID 内使用注释注入。签名的规范化形式是 `admin@target.com@attacker.com`；SP 的读取器可能停在注释处，看到 `admin@target.com`。
- **验证：** SP 将你识别为 `admin@target.com`。检查会话 cookie payload、`/api/me`、响应头。
- **赏金等级依据：** 可触达时为 Critical。接管任何其 NameID 本地部分可由你构造的用户。

### 签名剥离 — 接受无签名响应

- **何时怀疑：** 自定义 SAML 实现，或 SP 声称“由 IdP 签名”但你怀疑它从不检查签名是否存在。
- **测试：** 取你的合法 SAML 响应，删除整个 `<ds:Signature>` 元素，将 NameID 改为受害者，重新编码，提交。
  ```bash
  base64 -d <<< "$SAML" | xmllint --format - > saml.xml
  # delete <ds:Signature>...</ds:Signature>
  # change NameID
  cat saml.xml | base64 -w0
  ```
- **验证：** SP 接受未签名断言并以该用户身份登录。
- **赏金等级依据：** Critical。比 XSW 更罕见，但一旦成功则极具破坏性。

### 响应已签名但断言未签名 — 签名落在错误元素上

- **何时怀疑：** SP 声称“响应均已签名”。检查签名引用 URI——它覆盖的是 `<samlp:Response>` 元素，还是 `<saml:Assertion>` 元素？
- **测试：** 当只有 Response 被签名（内部 Assertion 未签名）时，在已签名 Response 内注入额外的未签名 Assertion。Response 的签名仍然有效（已签名元素未变），但 SP 会读取注入的 Assertion。
- **验证：** 伪造的 NameID 被接受，同时签名报告有效。
- **赏金等级依据：** Critical。隐蔽且常被代码审查忽视。

### 未签名断言绕过 — 响应和断言都未检查

- **何时怀疑：** SP 集成文档说“我们信任网络通道”或“IdP 在内网”。
- **测试：** 伪造一份完全没有任何签名的 SAML 响应并提交到 `/saml/acs`。
- **验证：** SP 接受。
- **赏金等级依据：** Critical。SP 可触达的任何人都能成为任意用户。

### 缺少接收方 / 受众限制校验

- **何时怀疑：** SP 和 IdP 跨多个共享同一 IdP 的 SP 部署（企业环境中常见）。你有一份针对 SP-A 的合法断言。
- **测试：** 将 SP-A 的断言（未修改）提交到 SP-B 的 `/saml/acs`。签名有效（由共享 IdP 合法签名）。`<SubjectConfirmationData>` 中的 `Recipient` 属性和 `Audience` 元素都指向 SP-A。如果 SP-B 不检查，它就会接受。
- **验证：** 你用以 SP-A 为目标签发的断言登录 SP-B。
- **赏金等级依据：** 取决于 SP-B 的权限模型为 High 到 Critical。

### KeyInfo 信任 — 攻击者嵌入自己的证书

- **何时怀疑：** SP 从响应自身的 `<ds:KeyInfo>` 块提取验证密钥，而不是从配置的信任锚提取。
- **测试：** 生成你自己的密钥对。用你的私钥签名伪造响应。将匹配的公共证书嵌入响应 `<ds:KeyInfo>` 内的 `<ds:X509Certificate>`。提交。
- **验证：** SP 使用攻击者提供的证书验证签名并接受断言。
- **赏金等级依据：** Critical。

### IdP 混淆 — 接受错误的 Issuer

- **何时怀疑：** 多 IdP SP 不强制哪种断言由哪个 IdP 签发。你控制一个 IdP（联邦 IdP、社交登录或自托管 Shibboleth）。
- **测试：** 用你自己 IdP 的密钥签名一个断言，将 `<saml:Issuer>` 设为你 IdP 的实体 ID，将 NameID 设为*另一个* IdP 命名空间中的目录用户。提交给 SP。
- **验证：** SP 将 NameID 映射到错误的目录并授予另一 IdP 用户的会话。
- **赏金等级依据：** Critical。

### 重放攻击 — NotOnOrAfter 无界或远在未来

- **何时怀疑：** SP 不跟踪 Assertion ID 以防止重放，且 `Conditions/NotOnOrAfter` 设在数小时或数天之后。
- **测试：** 捕获一份合法 SAML 响应（你的，或若被截获则是受害者的）。稍后重放，可能从不同 IP。如果被接受，重放可行。
- **验证：** 重放产生新会话。
- **赏金等级依据：** Medium 到 High。与暴露断言的原语（日志、referer 泄露、中间代理）串联时更高。

### SAML 断言中的 XXE

- **何时怀疑：** SAML 处理器使用较旧的 XML 解析器（libxml2 pre-2.9、未限制实体的默认 Java XMLInputFactory、未设置 `XmlResolver = null` 的 .NET XmlDocument）。
- **测试：** 注入外部实体：
  ```xml
  <?xml version="1.0"?>
  <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
  <samlp:Response>
    <saml:Assertion>
      <saml:Subject><saml:NameID>&xxe;</saml:NameID></saml:Subject>
    </saml:Assertion>
  </samlp:Response>
  ```
- **验证：** SP 错误消息反射文件内容，或 `http://collaborator.attacker.com/x` 的带外回调触发。
- **赏金等级依据：** 文件读取时为 High；盲 SSRF 或 RCE 链时为 Critical。

### 通过 SAML 即时开通实现预账户接管

- **何时怀疑：** SP 同时支持密码登录和 SAML，并带即时开通（Just-In-Time provisioning）。
- **测试：** 在合法用户注册之前，通过 SAML 以他们的 NameID 登录。SP 自动开通绑定该 SAML 身份的账户。当合法用户稍后通过密码注册时，SP 要么合并（攻击者获得访问）要么拒绝覆盖（受害者被锁定）。
- **验证：** 展示账户合并或受害者锁定。
- **赏金等级依据：** 取决于合并语义为 High 到 Critical。

### 加密断言降级

- **何时怀疑：** SP 同时支持仅签名和签名+加密断言。加密是可选的。
- **测试：** 捕获一份加密断言响应。在不带加密封套的情况下重新编码（将 `<saml:EncryptedAssertion>` 替换为你伪造的明文 `<saml:Assertion>`）。提交。
- **验证：** 尽管先前操作是加密的，SP 仍接受明文断言。
- **赏金等级依据：** High；在先前受保护的通道上打开了 XSW 和解析攻击。

---

## 反模式（误报陷阱）

### “签名存在因此签名已校验”

- **看起来像：** 你提交带有原始签名的篡改 SAML 响应。SP 不报错，响应被接受，你便假定签名检查已损坏。
- **实际是：** 某些 SP 解析签名元素但并不实际运行验证例程——它们只检查该元素存在。要证明缺陷，你需要展示*计算值与规范化正文不匹配的签名*仍被接受。这是解析器与验证器的分歧，而不是签名破解。
- **如何证伪：** 取一份合法响应，在不重新签名的情况下更改断言体中的*一个字节*，提交。如果被接受，签名实际上未被验证。如果被拒绝，验证器正在运行——转而研究 XSW 变体。在报告中引用你更改的具体字节。

### XSW“成功”但你以自己身份登录

- **看起来像：** 你应用 NameID 为 `admin@target.com` 的 XSW1，提交，到达已登录仪表盘。看起来像是接管了管理员。
- **实际是：** 若干 SP 库找到*已签名的* Assertion（你的原始断言）并从那里提取 NameID。伪造的 Assertion 被解析但被忽略。你以自己身份登录——XSW 并未成功。
- **如何证伪：** 检查 `/api/me`、会话 cookie payload、审计日志，或任何显示当前用户名的 UI 元素。如果显示你自己的账户，则没有 XSW。尝试其他 XSW 变体——不同库选择不同的 Assertion。用 NameID 本地部分与你自己的不冲突的、带唯一标记的管理员测试账户确认。

### 注释注入未挺过规范化

- **看起来像：** 你在 NameID 中注入 `<!---->` 且响应被接受。你怀疑 SP 读取了截断形式。
- **实际是：** 某些库在将解析值传给应用逻辑之前调用 `c14n`（规范化）——注释被签名方和读取方以相同方式规范化掉。接受并不能证明注释利用；SP 可能只是读取完整 NameID。
- **如何证伪：** 检查实际会话——SP 存储了什么 NameID？如果存储了完整的 `admin@target.com@attacker.com`，注释注入没有绕过读取器。如果存储了 `admin@target.com`，读取器停在注释处。会话/审计日志检查是唯一的事实依据。

### SAML 响应返回 HTTP 400 — 误以为是签名拒绝

- **看起来像：** 你提交了伪造响应，得到 HTTP 400，便假定 SP 拒绝了签名。
- **实际是：** 400 经常来自流水线中更早失败的 XML schema 校验（畸形时间戳、缺少必需属性、意外元素顺序）。签名检查可能根本没运行。要走签名路径，先让响应符合 schema。
- **如何证伪：** 用 `xmllint --schema saml-schema-protocol-2.0.xsd` 运行伪造响应（从 OASIS 下载）。修复所有 schema 错误。重新提交。如果 schema 干净的输入仍返回 400，则 SP 在更后层拒绝——可能是签名检查，也可能是接收方/受众检查。仔细阅读错误响应体，或通过其他缺陷触达 `/var/log/` 后检查它。

### 受众不匹配“被接受”是因为 SP 不在该流程上运行校验

- **看起来像：** 你在 SP-B 重放 SP-A 的断言并获得会话。看起来像缺少受众校验。
- **实际是：** 某些 SP 只在主登录流程强制受众检查，但在备份流程（移动应用登录、API 密钥引导）接受任何已签名断言。受众检查可能存在于 `/saml/acs` 但不在 `/api/saml/bootstrap`。该缺陷真实存在，但范围比“SP-B 不检查受众”更窄——是“这个特定端点不检查”。
- **如何证伪：** 在主 `/saml/acs` 尝试同样的重放。如果被拒绝，则受众校验存在于主路径。报告跳过检查的具体端点，并追踪引导流程会话授予了哪些会话能力（通常是子集）。根据 7-Question Gate，严重性应反映实际可触达的功能。
