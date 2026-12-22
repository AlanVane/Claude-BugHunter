> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/sector-notes.md](../../../../../skills/offensive-osint/references/sector-notes.md)

# 行业特定侦察笔记

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §47（2026-05-02 为体积/加载效率而重构）。

## 47. 行业特定侦察笔记

大多数侦察方法具有通用性；但某些行业有值得特别指出的独特攻击面要素。

### 47.1 医疗健康

- **DICOM**（医学影像）— 端口 11112，有时是 4242（测试）。
- **HL7 v2**（临床消息）— 端口 2575（TCP，通常为明文）。
- **HL7 FHIR**（现代 REST API）— 通常为 `/fhir/R4/<resource>` 路径；OAuth / SMART-on-FHIR 的认证姿态差异极大。
- **PACS / RIS / EHR 系统** — Epic（`*.epic.com` SaaS）、Cerner/Oracle Health、Allscripts/Veradigm、Athenahealth、NextGen、Meditech、eClinicalWorks。各自都有已知的 CVE 历史。
- **搜索：** `site:{domain} ("EHR" OR "PACS" OR "PHI" OR "HIPAA")`, `intitle:"Epic Systems" "{target}"`.
- **严重性升级：** 任何 PHI 暴露 → CRITICAL（监管 + 声誉）；未认证即可访问的 HL7/DICOM → CRITICAL。

### 47.2 金融

- **SWIFT 终端** — 通常仅限内部；如果面向外网，则 CRITICAL。注意查找 SWIFT Alliance Web Platform。
- **FIX 协议**（电子交易）— 端口 9876（常见）；明文传输。
- **Bloomberg 终端** — 通常为 VDI；检查与 `bloomberg.com` 相关的认证面。
- **交易平台供应商** — Fidessa、Charles River、Eze Software、Aladdin（BlackRock）。
- **银行中间件** — Temenos T24、Finacle（Infosys）、FIS、Jack Henry、Fiserv。各自都有已知的 CVE 历史。
- **搜索：** `site:{domain} ("PCI" OR "SOX" OR "GLBA" OR "MAS")`, `intitle:"Temenos" "{target}"`.
- **严重性升级：** 任何账户/余额数据暴露 → CRITICAL；SWIFT 暴露 → CRITICAL；交易执行面暴露 → CRITICAL。

### 47.3 ICS / SCADA / OT

> **注意：** ICS/SCADA 资产通常运行在遗留系统上，即使被动扫描也可能造成中断。**在没有明确 RoE 授权且未与 OT 团队协调操作者的情况下，不要主动探测 ICS。**

- **Modbus** — 端口 502（TCP）。
- **BACnet** — 端口 47808（UDP）。
- **Siemens S7** — 端口 102（ISO-TSAP）。
- **DNP3** — 端口 20000（TCP）。
- **EtherNet/IP** — 端口 44818（TCP）。
- **Niagara Framework** — 端口 1911、4911、5011、502。
- **Honeywell EBI / Tridium** — 视情况而定。
- **GE Proficy / iFIX** — 视情况而定。
- **常见发现项：** 未认证的读取访问（BACnet 点位列表、Modbus 寄存器读取）、HMI 面板上的默认凭据、暴露在公网的工程工作站。
- **来源：** Shodan ICS 专用过滤器（`port:502`、`tag:ics`）、Censys、Onyphe。
- **可检测性：** 中到高；ICS 网络通常背景流量较低且受到严密监控。

### 47.4 IoT / 消费级 / SOHO

- **MQTT** — 端口 1883（明文）、8883（TLS）。主题通常无需认证即可读取。
- **CoAP** — 端口 5683（UDP）。
- **UPnP / SSDP** — 端口 1900（UDP）；常会泄露内部设备拓扑。
- **常见路由器管理路径模式：** `/cgi-bin/`、`/setup.cgi`、`/admin/index.html`。默认凭据是常态。
- **摄像头 DVR / NVR** — Hikvision、Dahua、Axis。存在多个 CVE。
- **智能家居中枢** — 暴露的 API 有时会泄露认证令牌。

### 47.5 政府

- **`.gov` 和 `.mil` 域名**需要特别的评估项目范围纪律。
- **FedRAMP / FISMA / DoD CMMC** — 防御姿态通常高于基线。
- **OSINT 数据源：** USAspending.gov、SAM.gov（System for Award Management）、FBO.gov / sam.gov（采购）。
- **常见发现项：** 公开合同中披露的登记供应商 → 向相邻供应商转向。
- **严重性：** 与商业目标一样高或更高；政治敏感性叠加在技术影响之上。

### 47.6 海事 / 航空 / 汽车

- **海事：** AIS（自动识别系统）— 船舶位置；工具 MarineTraffic、VesselFinder。发动机遥测有时通过 VSAT 暴露。
- **航空：** ADS-B（已在 §32.3 涵盖）；运营商/航空公司特定的 OPS 数据有时会暴露。
- **汽车：** OEM 车联网后端（Tesla、GM OnStar 等）— 通常需要认证，但 API 可通过移动应用逆向工程泄露。

### 47.7 通用行业注意事项

**大多数外部侦察技术普遍适用。** 行业特定的协议增加了攻击面；行业特定的合规制度增加了报告要求。不要假设“医疗/金融等行业有不同的 OSINT” — OSINT 本身是相同的，变化的只是目标服务。

---
