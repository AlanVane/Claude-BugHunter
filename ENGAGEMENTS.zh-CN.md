> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[ENGAGEMENTS.md](ENGAGEMENTS.md)

# 评估项目（ENGAGEMENTS）

本文件记录了推动本技能包技能开发的**授权评估项目（engagement）**。它的存在是为了让读者能够将 README 中"经过实战检验"（battle-tested）的表述与真实目标进行校准，而不是与那些故意留有漏洞的公开训练平台（DVWA、OWASP Juice Shop、testphp.vulnweb、Hacker101）对照，尽管本技能包也在这些平台上进行过演练。

根据已签署的工作说明书（SoW）/ 保密协议（NDA），具体细节被有意隐去。保留的内容足以让未来的读者判断本技能包的内容是否针对真实的、有防御的、暴露于互联网的企业基础设施经过测试，还是仅仅针对实验环境目标测试过。

---

## 脱敏规则

**此处保留：**

- 评估项目**类型**（漏洞赏金 / WAPT / 红队 / 渗透测试）
- 仅到**季度**粒度（不含具体日期）
- **洲级区域**（欧洲 / 亚洲 / 北美洲等）
- **技术栈类别**，其抽象程度足以校准影响，同时不会点名可唯一识别目标的厂商与版本组合
- 由此**产出或扩展**的技能（这些技能本身已在本仓库中公开）
- **按严重等级划分的发现项数量**（不含单个发现项的细节）
- **经验叙述**，描述该评估项目暴露了技能包中的哪些空白

**有意不包含：**

- 客户 / 公司 / 品牌 / 产品 / 员工名称
- 具体 URL、IP 地址、主机名、内部 AD 域名
- 移动应用包标识符
- 单个发现项的 payload、请求体、截图、待分配 CVE 编号、公告 ID
- 季度内的具体月份（有意抽象）
- 任何攻击者可在发布后结合 Wayback / 泄露语料库 / OSINT 进行关联以识别目标的信息

---

## 评估项目索引

| #   | 时期    | 类型                 | 区域 | 技术栈类别                                                   | 发现项（C/H/M/L） | 产出/扩展的技能 |
| --- | ------- | -------------------- | ---- | ------------------------------------------------------------ | ----------------- | --------------- |
| 01  | 2026 Q2 | WAPT（漏洞赏金模式） | 欧洲 | 暴露于互联网的本地部署 CMS 集群，自 2023 年起停止支持（EoL） | 3 / 0 / 2 / 6     | 新增 3 + 扩展 2 |
| 02  | 2026 Q2 | 外部红队             | 亚洲 | 移动端占比较高的外部攻击面 + 云身份体系                      | 2 / 4 / 5 / 3     | 新增 4 + 扩展 1 |

_未来将在授权允许的情况下补充更多评估项目；部分先前项目未列出，因为 SoW / NDA 甚至不允许以抽象形式披露。_

---

## 评估项目 01（2026 Q2 · WAPT，漏洞赏金模式）

**区域：**欧洲

**技术栈类别：**

- 暴露于互联网的 Microsoft SharePoint Server 集群，其版本线已于 2023 年初结束扩展支持（end-of-extended-support）
- 位于美国公有云服务商欧盟区域的七层负载均衡器之后，前端对接本地部署的 IIS 后端
- 双认证配置（自定义 Forms 认证界面 + 每个 API 端点均提供 NTLM 质询）
- 内部 Active Directory 是上级企业 AD 林中的子域

**发现项：** **3 个严重（Critical）** · **0 个高危（High）** · **2 个中危（Medium）** · **6 个低危 / 信息（Low / Informational）**（共 11 个）

这三个严重发现项均使用两种独立的复现工具进行了验证（依据本技能包的 Multi-Tool Reproduction Bar，采用 `curl` + Python 原始套接字 + Burp Repeater）。两个中危发现项包括 EoL 软件暴露，以及通过 NTLM Type-2 质询导致的 Active Directory 拓扑泄露。六个低危/信息类发现项涵盖堆栈跟踪泄露面、宽松的 CSP、匿名 API 元数据枚举，以及负载均衡下的 ViewState 交接失败。

**产出的技能：**

- `hunt-sharepoint`：新增（SharePoint Server 攻击面）
- `hunt-aspnet`：新增（ASP.NET 特有攻击面：ViewState、machineKey、请求验证器、双解析器反模式）
- `hunt-ntlm-info`：新增（NTLM Type-2 质询的 AD 拓扑泄露）

**扩展的技能：**

- `bb-methodology`：新增 PART 0（模式确认闸门 Mode-Confirmation Gate）、PART 4（方法论纪律：Marker / Body-Diff / Statistical-Sample / Shell-Loop 规则）、Pushback Protocol、Multi-Tool Reproduction Bar
- `triage-validation`：新增 Pre-Severity Gate 与 Retraction Discipline
- `hunt-auth-bypass`：新增 Legacy-Protocol Matrix（将目标技术映射到旧版登录端点，例如 SharePoint 的 `/_vti_bin/Authentication.asmx` 相当于 WordPress 的 XMLRPC）

**暴露的空白 → 技能包改动：** 该评估项目影响最大的发现项源于探测一个旧版 SOAP 登录端点，品牌化的登录界面让人们几乎忘记了它的存在，这正是 WordPress XMLRPC 绕过模式在 SharePoint 上的应用。该评估项目实施期间技能包已加载了 `hunt-auth-bypass`，但该技能只描述了 WordPress / XMLRPC。事后加入了 Legacy-Protocol Matrix，以便今后针对任何自定义品牌登录界面的评估项目都会立即触发对平台旧版登录端点的探测。

对该评估项目的第一轮工作产出了五个卫生/合规级别的发现项（EoL 软件、宽松的 CSP、堆栈跟踪），并按红队报告的形式撰写。在受到质疑后，第二轮工作采用漏洞赏金纪律（仅关注影响），并端到端走完了另外 3 个 `hunt-*` 技能清单，最终产出了上述 11 个发现项。这段经历促成了模式确认闸门（Mode-Confirmation Gate，`bb-methodology` 的 PART 0）和 Pushback Protocol 的诞生。

该评估项目实施期间还出现了四个误报，每个都在验证后撤回：一个标记碰撞的反射 bug、一个仅凭状态码判定且响应体字节完全相同的 Host 请求头"绕过"、一个在 n=80 次复现下不成立的单样本时序泄露，以及一个被误认为文件存在性预言机的服务器策略黑名单。这四个案例都成为了添加到 `bb-methodology` PART 4 纪律规则中的 `feedback-false-positive-discipline` 内容。

---

## 评估项目 02（2026 Q2 · 外部红队）

**区域：**亚洲

**技术栈类别：**

- 某企业组织的公网攻击面，该组织拥有大量移动应用（多款通过 Google Play 分发的 Android 应用）
- 深入使用云身份体系（Entra / M365 / OAuth），包括对 claim 字段采用子串匹配进行扫描的 OAuth 流程
- 本地部署与云端资产并存；身份提供方与内部 AD 做了联合（federation）
- 常规边界（SSL VPN、Web 门户、ERP 周边端点）以及移动端攻击面

**发现项：** **2 个严重（Critical）** · **4 个高危（High）** · **5 个中危（Medium）** · **3 个低危 / 信息（Low / Informational）**（共 14 个）

发现项被打包成面向客户的红队交付物，并附有内嵌截图（格式依据 `redteam-report-template` 中的记录）。严重性分布偏向高危和中危，因为该项目以外部红队为范围（此类项目接受卫生类与侦察类发现项作为交付物），这与驱动评估项目 01 的漏洞赏金模式不同。

**产出的技能：**

- `apk-redteam-pipeline`：新增（Android APK 获取、jadx 反编译、密钥 grep、固定证书提取、导出组件枚举、Frida 插桩模板）
- `mid-engagement-ir-detection`：新增（用于检测红队评估项目进行期间发生的客户 SOC 修补、攻击者活动及安全状态变化的方法论）
- `redteam-mindset`：新增（将进攻性测试与防御性 WAPT 区分开来的操作者纪律纠正）
- `redteam-report-template`：新增（面向客户的红队交付物格式：Subject / Observations / Description / Impact / Recommendation / PoC 结构，含 DOCX 渲染流水线）

**扩展的技能：**

- `bb-methodology`：新增 Pushback Protocol 的完整示例（该经验指出："如果用户已授权整个评估项目，就不应在运行中途设置许可闸门，纪律规则约束的是发现项的正确性，而不是对投入力度的限制"）

**暴露的空白 → 技能包改动：**

1. **评估期间的安全状态变化**：在测试过程中，客户的 SOC 在首次探测后约 30 分钟内即检测到并**修补了一处已确认的 SQLi**，同时还观察到另一名外部攻击者在测试会话期间锁定合法用户的账户（评估期间 IR 活动）。起初这被当作"测试失效，撤回"处理。修正后的处理方式是保留该发现项并附上带时间戳的修补前证据，同时将 IR 检测本身记录为一项交付观察，这成为了 `mid-engagement-ir-detection`。"不要仅仅因为已确认的发现项不再复现就撤回，应假定客户已修补"这条规则是该技能的核心。

2. **对操作者能力的假设**：该评估项目的授权范围比最初保守的默认假设更广，导致第一轮遗漏了多个发现项。经验教训：当用户说"我有凭据"时，默认按最小能力（LEAST capability）处理（仅有凭据，没有 MFA 设备、没有端点失陷、没有浏览器会话），并在描述操作者协助的流程之前先询问。这成为了 `feedback_operator_capability_assumption`，并塑造了 `redteam-mindset`。

3. **OAuth claim 字段的子串陷阱**：Microsoft 的 MFA 必需（AADSTS50076）以及条件访问（Conditional Access）claims-challenge 响应体在 claims-challenge JSON 中包含字面文本 `access_token` 作为子串，而并非真正签发的令牌。工具中朴素的使用子串匹配的做法会将其误判为"认证绕过成功"。经验教训：始终进行 JSON 解析，绝不用子串匹配。这成为了记忆层中的 `feedback_oauth_substring_trap`，并为 `hunt-oauth` 和 `m365-entra-attack` 中的 OAuth 与身份体系覆盖提供了依据。

4. **APK 获取流水线的空白**：多个目标 APK 通过标准工具（apkpure / apkmirror）下载时出现截断，需要一条回退链（Play Store 提取器 → apkpure → apkmirror）并进行人工校验。这一经验成为了 `apk-redteam-pipeline` 的获取章节，该章节现在固化了回退顺序以及触发重试的截断检测步骤。

5. **8.5/10 的诚实复评经历**：在此次评估项目之后，一次内部"本技能包是否如我们宣称的那样强"的复评将技能包的自我评价从 10/10 下调至 8.5/10。这触发了公开批评响应周期（本仓库提交历史中的 Workstreams A 到 F），本文件正是该周期的产物。

---

## 技能到评估项目的映射（反向索引）

| 技能（位于 `skills/`）                                                             | 编写 / 扩展来源                       |
| ---------------------------------------------------------------------------------- | ------------------------------------- |
| `hunt-sharepoint`                                                                  | 评估项目 01                           |
| `hunt-aspnet`                                                                      | 评估项目 01                           |
| `hunt-ntlm-info`                                                                   | 评估项目 01                           |
| `bb-methodology`（PART 0、PART 4、Pushback Protocol、Multi-Tool Reproduction Bar） | 评估项目 01（+ 评估项目 02 完整示例） |
| `triage-validation`（Pre-Severity Gate、Retraction Discipline）                    | 评估项目 01                           |
| `hunt-auth-bypass`（Legacy-Protocol Matrix）                                       | 评估项目 01                           |
| `apk-redteam-pipeline`                                                             | 评估项目 02                           |
| `mid-engagement-ir-detection`                                                      | 评估项目 02                           |
| `redteam-mindset`                                                                  | 评估项目 02                           |
| `redteam-report-template`                                                          | 评估项目 02                           |

`skills/` 中的其他所有技能都是**基于报告整理（report-curated）**的（构建自公开披露的漏洞赏金 / 协同披露 / CVE 语料库，参见每个技能的 `## Disclosed Report Citations` 章节和 frontmatter 中的 `sources:`），而非来自评估项目。两类技能都很有价值；这一区分之所以重要，是因为它们的校准方式不同。来自评估项目的技能承载了一次真实 PoC 分量的证据和一个真实目标的经验教训。基于报告整理的技能则承载了许多真实目标的模式深度，但没有第一手复现。

---

## 关于 README 中"经过实战检验"说法的校准说明

README 中称该技能包"在授权的红队和漏洞挖掘评估项目，以及公开训练平台（DVWA、OWASP Juice Shop、Hacker101、testphp.vulnweb.com）上经过了实战检验"。

具体而言，"经过实战检验"意味着：

- **本文件记录了两个授权评估项目**（出于 SoW 原因还有更多未列出）。
- **一个发布前复评周期**（评估项目 02 之后诚实的 8.5/10 重新评分），推动了 Workstreams A-F 中的实质性内容补充（为 11 个技能回填报告整理内容、补充 5 个缺失的 2024-2026 攻击面、将 3 个零报告技能提升至每个至少 6 条引用、为高容量技能新增 5 个利用链组合章节、为 `hunt-race-condition` 新增 HTTP/2 单包深度参考资料）。
- **训练平台演练**另有其用处，主要面向学习使用本技能包的新操作者，但不应将其与授权评估项目混为一谈。训练平台是故意留有漏洞的；在其中发现 bug 验证的是操作者，而不是技能包。

"经过实战检验"并不意味什么（有意保持坦诚）：

- 它并不意味着本技能包中的每个 `hunt-*` 技能都在每次评估项目中被使用过。评估项目的数量很少，而技能包覆盖面很广。这里的大多数技能尚未经历过真实评估项目中的复现，这一点可以从每个技能的 `sources:` frontmatter 中看出（`engagement_*` 与 `hackerone_public` / `github_security_advisories` 的对比）。
- 它并不意味着这些评估项目是对那些客户的全面渗透测试。它们是有特定交付物、划定范围的评估项目；所测试的内容体现在产出的技能中，而不是客户攻击面的全部内容。

本文件是校准的来源。想知道"本技能包的内容是否有真实评估项目证据支撑"的读者可以在此阅读，并在 SoW 允许的抽象层级上自行判断。

---

## 如何解读单个技能 frontmatter 中的 `sources:` 字段

每个 `skills/*/SKILL.md` 都声明了其证据基础。本仓库采用的约定是：

- `sources: hackerone_public, github_security_advisories, ...`：该技能是**基于报告整理**的，来源于公开披露的语料库。引用位于该技能的 `## Disclosed Report Citations` 章节中。
- `sources: authorized-engagement`：该技能**源自评估项目**，来自上述列出的某个评估项目。技能中固化的经验教训来自在真实目标上的第一手复现，而非公开报告。
- `sources: <mixed>`：该技能同时包含基于报告整理的模式和源自评估项目的章节（例如 Workstream B 添加 Cognito Identity Pool 利用链之后的 `cloud-iam-deep`）。

对本技能包中任何技能，诚实的声明就是其 `sources:` 字段所写的内容，而不是 README 的标题宣传。README 是营销，技能的 frontmatter 才是契约。
