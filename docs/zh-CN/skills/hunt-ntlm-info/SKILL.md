---
name: hunt-ntlm-info
description: "Hunt NTLM/Negotiate information disclosure on internet-reachable IIS/SharePoint/Exchange. Anonymous NTLM Type-2 challenge capture leaks NetBIOS domain, internal DNS forest, computer name, AD timestamp via AV_PAIRS structure. Default Windows-installer hostnames (WIN-XXXXXXXXXXX pattern) signal lazy provisioning. Use when target advertises `WWW-Authenticate: NTLM` or `Negotiate` headers anonymously."
sources: github, authorized-engagement
curation: uncited
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/hunt-ntlm-info/SKILL.md](../../../../skills/hunt-ntlm-info/SKILL.md)

## 高价值目标

NTLM 信息泄露**在结合上下文时是 Medium 严重性发现项**——泄露本身是有意的协议行为（符合 RFC 的 NTLMSSP 挑战），但在暴露于互联网的企业基础设施上，它为攻击的下一阶段提供精确的侦察信息。最高价值目标：

- **可从互联网访问的 IIS / SharePoint / Exchange / OWA**，使用双认证（Forms + NTLM，或 NTLM + Kerberos）
- **Citrix NetScaler / VMware Horizon View** 面向互联网的网关，后端使用 NTLM 的 AD 认证
- **Lync / Skype for Business / Teams On-Prem** 边缘服务器
- **WSUS / Windows Update Services**，管理路径受 NTLM 保护
- **CIFS 风格文件共享代理**（HCL Sametime、IBM Notes Domino），代理 NTLM
- **遗留 SharePoint 场**，在公共区 IIS 绑定上遗留启用 NTLM

**为什么有利可图：**

- 内部 AD 域泄露（父林映射，例如 `customer.parent-corp.example` → 位于企业 AD 树内的租户）
- 默认 Windows 主机名泄露（`WIN-XXXXXXXXXXX` 模式表明配置仓促 → 可能存在默认服务账户密码）
- 时间戳泄露（用于加速 NTLMv2 哈希破解）
- 结合 `hunt-auth-bypass` 的 Legacy-Protocol Matrix，直接丰富凭据喷洒的攻击地图

---

## 攻击面信号

**表明 NTLM 可用的响应头：**

```
WWW-Authenticate: NTLM
WWW-Authenticate: Negotiate
WWW-Authenticate: NTLM, Negotiate
WWW-Authenticate: Negotiate, NTLM
```

**常见暴露 NTLM 的 URL 模式：**

```
/_api/web/CurrentUser                  (SharePoint REST)
/_vti_bin/*.asmx                       (SharePoint legacy SOAP)
/EWS/Exchange.asmx                     (Exchange Web Services)
/Autodiscover/Autodiscover.xml         (Exchange autodiscover)
/owa/                                  (Outlook Web App)
/Microsoft-Server-ActiveSync           (ActiveSync)
/PowerShell                            (Exchange Mgmt Shell over HTTPS)
/api/v3/                               (TeamCity, Atlassian)
/wsus/                                 (Windows Server Update Services)
/manager/html                          (some Tomcat behind IIS)
/iisstart.htm                          (default IIS, sometimes reveals NTLM upstream)
```

**技术栈信号：**

- 公共互联网上的 IIS（几乎总是支持 NTLM，即使前端是 Forms）
- SharePoint Web Front End（几乎总是双认证 Forms + NTLM）
- Exchange 边缘传输
- Server 头 `Microsoft-HTTPAPI/2.0`、`Microsoft-IIS/*`、`IIS/*`

---

## 分步漏洞挖掘方法论

1. **探测每个匿名端点的 `WWW-Authenticate: NTLM`。** 发送普通 GET 并检查响应头。如果提供 NTLM，继续。

2. **匿名发送有效的 NTLMSSP Type-1 消息。** 下面的 Type-1 base64 会向服务器请求 NetBIOS 域和 Workstation 信息：

   ```
   Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==
   ```

   这是标准的测试 Type-1，协商标志为 `NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_OEM | NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_ALWAYS_SIGN | NTLMSSP_NEGOTIATE_KEY_EXCH | NTLMSSP_NEGOTIATE_56 | NTLMSSP_NEGOTIATE_128 | NTLMSSP_NEGOTIATE_TARGET_INFO`。`OS Version` 字段（`06 01 B1 1D 00 00 00 0F`）是 Windows 7 build 7601——几乎被所有 NTLM 响应者接受。

3. **使用 keep-alive 原始套接字，而非 Python requests / curl 一次性请求。** 大多数 HTTP 库会在发送 Type-1 与接收 Type-2 之间关闭连接。使用以下之一：
   - Burp Repeater 并显式设置 `Connection: keep-alive`
   - Burp `mcp__burp__send_http1_request`（原生处理 keep-alive）
   - Python 原始 `socket` + `ssl.wrap_socket`（见 payload 章节）

4. **从 `WWW-Authenticate: NTLM <base64>` 响应头解析 Type-2 挑战。** 对值进行 Base64 解码。结构遵循 MS-NLMP 的 NTLMSSP：
   - 字节 0-7：字面量 `NTLMSSP\0`
   - 字节 8-11：MessageType = `\x02\x00\x00\x00`
   - 字节 12-19：TargetName SecurityBuffer（len, alloc, offset）
   - 字节 20-23：NegotiateFlags
   - 字节 24-31：Server Challenge（8 字节——离线破解时有用）
   - 字节 40-47：TargetInfo SecurityBuffer（len, alloc, offset）
   - TargetInfo 主体：`AV_PAIRS` 数组，元素为 (AvId u16, AvLen u16, Value)

5. **解码 AV_PAIRS。** 你关心的 AvId：
   - `1` = NetBIOS Computer Name
   - `2` = NetBIOS Domain Name
   - `3` = DNS Computer Name（响应服务器的 FQDN）
   - `4` = DNS Domain Name（AD 域）
   - `5` = DNS Tree Name（AD 林根）
   - `7` = Timestamp（FILETIME，对 NTLMv2 哈希中继 / 破解有用）
   - `9` = Target Name（较新 NTLMSSP 中）

6. **将发现映射到严重性等级：**
   - 暴露于互联网 + 默认 `WIN-XXXXXXXXXXX` 主机名 + 企业 AD 树泄露 → **Medium**
   - 暴露于互联网 + 命名服务器主机名（`SPWEB01.corp.example`）+ 企业 AD 树 → **Low-Medium**
   - 仅内网 + 任意泄露 → **Informational**
   - 与同一主机上的 `hunt-auth-bypass` Legacy-Protocol Matrix 发现结合 → **提升该认证绕过发现的严重性**，因为攻击者已掌握 UPN/SAM 格式

7. **检查时间戳。** 如果 `AV[7]` 返回的当前 FILETIME 与 `Date:` 头相差约 5s 以内，说明系统时钟同步——这是 Kerberos 黄金票据伪造的有用情报（超出漏洞赏金范围，但红队相关）。

8. **与子域名枚举交叉引用。** DNS Tree 名称通常揭示*父林*——例如 `customer.parent-corp.example` 表明客户是企业父级 AD *内部*的子域，而非独立租户。这是一种隐私/拓扑泄露升级，项目有时会按 Medium 接受。

---

## Payload 与检测模式

**通用 NTLM Type-1 匿名探测（curl + 原始套接字回退）：**

```bash
# Most one-shot curl runs DON'T return Type-2 because the connection closes.
# Use this as a quick probe to confirm NTLM is offered:
curl -sk -I -H "Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==" \
  "https://target.example/_api/web/CurrentUser" 2>&1 | grep -i "WWW-Authenticate"
```

**Burp `send_http1_request`（推荐用于完整捕获 Type-2）：**

```
GET /_api/web/CurrentUser HTTP/1.1
Host: target.example
Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==
Connection: keep-alive
User-Agent: Mozilla/5.0

```

**Python 原始套接字 + AV_PAIR 解码器：**

```python
import socket, ssl, base64, struct, re
from datetime import datetime, timezone

HOST = "target.example"
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

s = ctx.wrap_socket(socket.create_connection((HOST, 443)), server_hostname=HOST)
s.sendall(
    f"GET /_api/web/CurrentUser HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    "Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==\r\n"
    "User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n".encode()
)
data = b""
while True:
    chunk = s.recv(8192)
    if not chunk: break
    data += chunk
    if b"\r\n\r\n" in data: break

m = re.search(rb"WWW-Authenticate:\s*NTLM\s+([A-Za-z0-9+/=]{20,})", data, re.I)
if m:
    b = base64.b64decode(m.group(1).decode("ascii"))
    assert b[:8] == b"NTLMSSP\x00"
    tn_len, _, tn_off = struct.unpack_from('<HHI', b, 12)
    ti_len, _, ti_off = struct.unpack_from('<HHI', b, 40)
    print(f"TargetName: {b[tn_off:tn_off+tn_len].decode('utf-16-le', errors='ignore')!r}")
    av_types = {1:'NetBIOS Computer Name', 2:'NetBIOS Domain Name',
                3:'DNS Computer Name', 4:'DNS Domain Name',
                5:'DNS Tree Name', 7:'Timestamp', 9:'Target Name'}
    i = 0
    ti = b[ti_off:ti_off+ti_len]
    while i < len(ti):
        av_id, av_len = struct.unpack_from('<HH', ti, i)
        if av_id == 0: break
        val = ti[i+4:i+4+av_len]
        if av_id == 7:
            ts = struct.unpack('<Q', val[:8])[0]
            secs = (ts - 116444736000000000) / 10000000
            vs = datetime.fromtimestamp(secs, tz=timezone.utc).isoformat()
        else:
            vs = val.decode('utf-16-le', errors='ignore')
        print(f"  AV[{av_id}] {av_types.get(av_id, '?'):28s}: {vs!r}")
        i += 4 + av_len
```

此发现类别**不需要 Burp Collaborator**——数据泄露位于同步响应中，而非通过 OOB。

---

## 常见根本原因

1. **公共区上的双认证 IIS 绑定。** 即使预期入口是 Forms 认证，管理员仍在面向公众的 IIS 站点上保留启用 NTLM。内部用户获得 SSO；外部攻击者获得 AD 拓扑泄露。

2. **默认 IIS 应用程序池标识保留为 `ApplicationPoolIdentity`。** 结合默认主机名，表明配置从未超出首次启动阶段。

3. **服务器从未从 Windows 安装程序生成的主机名重命名。** Microsoft 默认的 `WIN-XXXXXXXXXXX` 11 字符模式是直接线索。较旧机器上有时还有 `WORKGROUP\WIN-...`。

4. **子域加入企业林但未做区域隔离。** 欧洲集成商案例：一家欧洲进口商的 SharePoint 测试环境是企业全局 AD 内的子域，通过 NTLM DNS Tree Name 被披露。客户可能意图让 `customer.parent-corp.example` 在运营上独立，但 NTLM Type-2 向任何探测者揭示了其林成员关系。

5. **未启用 IIS 扩展保护。** 当 `<system.webServer><security><authentication><windowsAuthentication extendedProtection>` 为 `None`（默认值）时，NTLM 挑战会发送给任何匿名客户端。设置为 `Required` 时，NTLM 仅限已认证调用者——AV-pair 泄露得到缓解。

6. **面向互联网的站点未从 `applicationHost.config` 中移除 `WindowsAuthentication`。** 即使 SharePoint 区域配置仅启用 Forms，SharePoint Central Admin 有时仍保留此项启用。

---

## 绕过技术

本技能描述的是信息泄露，而非认证绕过。“绕过”问题在于：_防御者如何在仍允许合法 NTLM 认证的同时阻止此 AV-pair 泄露？_

| 防御措施                                           | 有效性                                               |
| -------------------------------------------------- | ---------------------------------------------------- |
| **在公共 IIS 绑定上完全禁用 NTLM**（仅 Forms）     | 最佳——消除攻击面                                     |
| **IIS 扩展保护 = Required**                        | 将 NTLM 挑战限制为已认证调用者；AV-pair 泄露得到缓解 |
| **反向代理从匿名响应中剥离 `WWW-Authenticate`**    | 有时有效但会破坏合法客户端                           |
| **对 Type-1 → Type-2 端点限速**                    | 不能阻止泄露，只能减慢枚举                           |
| **将 Windows 主机从 `WIN-XXXXXXXXXXX` 重命名**     | 消除“配置仓促”线索；不能阻止泄露                     |
| **将 SP/Exchange 场迁移到与企业无交叉信任的子 AD** | 缓解*林泄露*；不能阻止泄露                           |

对于攻击者：无需任何“绕过”——泄露本身就是发现项。

---

## Gate 0 验证

在撰写报告之前，确认：

1. **攻击者现在能凭此泄露做什么？**
   - 暴露于互联网 + 默认主机名 + 企业林泄露 → **Medium**：攻击者拥有用于 `hunt-auth-bypass` 矩阵探测的 UPN 格式，并知道服务器可能存在默认服务账户。
   - 仅内网或仅 NetBIOS 名称 → **Informational**。

2. **该项目是否接受没有链式影响的信息泄露发现项？**
   - 许多项目（Microsoft、大型企业 VDP）在泄露信息包含内部 AD 拓扑时确实接受。
   - 许多项目（Shopify、GitHub）拒绝没有链式影响的信息泄露。
   - 提交前阅读项目范围；若处于边缘，与 `hunt-auth-bypass` 的 Tier-A 发现组成链。

3. **你能从全新 shell 在 <5 分钟内复现吗？**
   - 上面的 Python 代码片段是标准复现。请逐字包含在报告中。

---

## 真实影响示例

### 场景 A — 位于企业父级 AD 内的企业 SharePoint

目标：`https://target-portal.example/`——由系统集成商运营的企业经销商门户（测试镜像）。

向 `/_api/web/CurrentUser` 发送匿名 Type-1 消息返回了 Type-2 挑战，其 AV_PAIRS 解码为：

```
NetBIOS Domain Name:    <CustomerName>
NetBIOS Computer Name:  WIN-XXXXXXXXXXX
DNS Domain Name:        customer.parent-corp.example
DNS Computer Name:      WIN-XXXXXXXXXXX.customer.parent-corp.example
DNS Tree Name:          customer.parent-corp.example
Timestamp:              2026-05-13T15:55:37.922Z
```

三条升级路径：

1. **默认 Windows 安装程序主机名（`WIN-XXXXXXXXXXX`）**：服务器在操作系统安装后从未重命名；配置仓促的强信号。SQL 后端可能存在默认服务账户密码、默认 WSUS 配置等。
2. **位于企业父级 AD 内的子域（`customer.parent-corp.example`）**：客户是 <ParentCorp> 全局 Active Directory 内的子域。此测试场的失陷可能具备到企业父级的交叉信任。
3. **已知 UPN 格式**：结合 `hunt-auth-bypass` 在 `/_vti_bin/Authentication.asmx` 上发现的匿名暴力破解端点，攻击者同时拥有凭据格式（`firstname.lastname@customer.parent-corp.example` 或 `<CustomerName>\firstname.lastname`）和无限提交端点。

报告严重性：**Medium**，并注明与 Authentication.asmx 匿名暴力破解组成链后，组合攻击为 Critical。

### 场景 B — 带 NTLM 保护 EWS 的 Exchange 边缘

目标：`https://mail.example.com/EWS/Exchange.asmx`。Type-1 探测返回 Type-2，其中 DNS Tree Name 为 `corp.example.com`，DNS Computer Name 为 `MAIL01.corp.example.com`。确认 Exchange 边缘已加入企业 AD（而非运行在 DMZ 隔离的 AD 中）。对于具备匹配的 `hunt-mfa-bypass` / `hunt-auth-bypass` 链的攻击者，泄露的 UPN 格式和服务器名格式可省去侦察步骤，加速凭据喷洒。报告严重性：Low-Medium，取决于项目。

### 场景 C — 仅内网的有意泄露（不是发现项）

目标：`https://intranet.corp.example`（明显内部，位于 VPN 之后）。Type-1 返回完整 AV-pair 集合。不可报告——这是内网上有意设计的 NTLM 行为，且泄露对象是已认证的 VPN 用户，他们已能通过 `nltest /dsgetdc:corp.example.com` 看到相同数据。识别并放弃。

---

## 相关技能与链

- **`hunt-sharepoint`**：SharePoint 场默认在 `/_vti_bin/` 上发出匿名 Type-2 挑战；这是获取内部 AD 拓扑最可靠的方式之一。链原语：发现 SharePoint → 在 `/_vti_bin/Lists.asmx` 捕获 NTLM Type-2 → `hunt-ntlm-info` AV_PAIR 解码 → 内部林名 → 对与该林绑定的 Entra 租户执行 `m365-entra-attack` ROPC 喷洒。
- **`m365-entra-attack`**：泄露的 NetBIOS 域 + UPN 后缀是可信密码喷洒所缺的那块拼图。链原语：NTLM Type-2 产出 `corp.example.com` DNS 树 → 通过 `https://login.microsoftonline.com/corp.example.com/.well-known/openid-configuration` 交叉引用 Entra 租户 → 在解析出的租户上执行 `m365-entra-attack` AADSTS 错误差异用户名枚举。
- **`hunt-aspnet`**：运行 ASP.NET 的 IIS 站点经常在管理路径上暴露 NTLM。链原语：`/owa/`、`/ecp/`、`/rpc/`、`/aspnet_client/` 上的 NTLM Type-2 → 确认 IIS + ASP.NET 版本 → 在同一主机上执行 `hunt-aspnet` ViewState / `.axd` 枚举。
- **`offensive-osint`**：主机名模式 `WIN-XXXXXXXXXXX` 表明配置仓促，并预示其他薄弱的安全卫生。链原语：NTLM Type-2 返回默认安装程序主机名 → 标记为低成熟度环境 → `offensive-osint` 深度侦察（证书透明度、GitHub 泄露、泄露语料库关联）在此类组织上产出很高。
- **`triage-validation`**：大多数 NTLM 信息泄露发现项都死在 7-Question Gate 的“这是否可利用”上——纯拓扑泄露为 Low/Informational。链原语：在撰写之前将每个 NTLM 信息发现项拉过 `triage-validation`；仅当 (a) 泄露可加速喷洒的 UPN 格式，或 (b) 泄露生产主机名映射（链叙事使用 `redteam-report-template`）时才报告。
