---
name: mid-engagement-ir-detection
description: Methodology for detecting client SOC patches, attacker activity, and security-state changes that occur DURING a red-team engagement — and converting those observations into deliverable findings. Built from authorized red-team work where the client patched a confirmed SQLi within 30 minutes of detection AND an external attacker locked multiple new accounts during a single test session. Use when (a) running ANY active engagement against a monitored target, (b) a previously-confirmed finding stops reproducing, (c) baseline timing shifts unexpectedly, or (d) you notice response patterns changing during testing.
sources: authorized-engagement
report_count: 1
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/mid-engagement-ir-detection/SKILL.md](../../../../skills/mid-engagement-ir-detection/SKILL.md)

## 何时使用本技能

触发条件：

- 对具有活跃 SOC 监控的目标进行主动测试
- 已确认存在漏洞的发现项在复查时不再复现
- 基线时序意外偏移（慢 3×、突发错误、新响应头）
- 测试窗口之间响应大小变化
- 会话开始时不存在的新 WAF cookie 或响应头出现
- 测试窗口之间锁定/错误率变化（尤其是凭证攻击的 LOCKED 计数）
- 评估项目为 "assume breach" 或 "white box" — 客户知道你在测试

不要用于：

- 漏洞赏金（客户不知道你在场；没有实时 IR）
- 纯侦察（无状态变化发生）
- 一次性漏洞扫描（无时间维度）

---

## 核心洞见

在针对有能力的 SOC 的真实红队评估中，目标的安全状态**不是静态的**。它在你的测试过程中因你的流量而改变。这些状态变化是：

1. **本身就有价值的发现**（关于 IR 响应能力的正面运营观察）
2. **确认证据**（评估中途的补丁 = 原始漏洞是真实的）
3. **分类信号**（WAF 规则部署 vs 代码修复 — 不同的修复深度）

反模式：将复现失败视为原始信号为误报的证据。**在变化前捕获的原始 PoC 工件仍然是该漏洞发现。**

---

## 纪律 — 事前捕获，事后差分

### 任何主动测试之前：

```python
# Capture pre-test fingerprint of the target
fingerprint = {
    "ts_pre": time.time(),
    "ip_seen": "<operator-src-ip>",
    "baseline_response_time_ms": <measure>,
    "baseline_response_size_bytes": <measure>,
    "response_headers": <capture set>,
    "waf_cookies": <list>,
    "lockout_count_in_state": <count from o365_attempts.json>,
}
```

持久化到 `engagement_log/fingerprint_pre.json`。

### 测试期间：

将每个测试结果连同完整上下文（时间戳、IP、payload、响应码、响应大小、响应时间、相关响应头）追加到只追加（append-only）JSONL 日志。

### 测试会话之后或首次复查失败时：

```python
fingerprint_post = same structure
delta = {
    "baseline_time_change_ms": post.time - pre.time,
    "baseline_size_change_bytes": post.size - pre.size,
    "new_headers_appeared": post.headers - pre.headers,
    "new_waf_cookies": post.cookies - pre.cookies,
    "new_lockouts": post.locked_count - pre.locked_count,
}
```

如果任何 delta 显著 — **调查，不要撤回**。

---

## 三个主要 IR 观察

### 观察 1 — 评估中途 WAF 规则部署

**症状：**

- 原始 payload 返回相同响应 → 复查时完全无信号
- 响应体大小与基线相同（登录页反射）
- 时序无论 payload 如何都回归基线
- 响应中出现新 cookie 或响应头（例如 `cf-bm`、`__cf_bm`、`awselb`）
- URL/体中特定关键词现在触发不同响应码（403、406、429）

**确认：** 用 WAF 规避变体重试：

- 对 payload 进行不同 URL 编码（`%27` vs `%5cu0027`）
- 更改请求方法（POST → PUT、GET → POST）
- 不同 content-type（form-urlencoded → multipart）
- 放慢节奏（请求间隔 5s → 60s）
- 混合大小写关键词（`SLEEP` → `SlEeP`）

如果 WAF 规避变体恢复了信号，缓解在 WAF 层（可绕过）。

如果即使 WAF 规避变体仍被阻断，缓解很可能在代码层。

**发现模板：**

```
Subject: Mid-engagement mitigation deployed for <vulnerability X>
Observation: At engagement timestamp T0, vulnerability <X> on <endpoint> was
confirmed via <PoC>. At T0+<minutes>, recheck via the original payload no longer
reproduces the timing/error/size differential. <WAF-evasion variant> [does/does
not] restore the signal.

Description: This pattern is consistent with the client SOC observing engagement
traffic and deploying a mitigation in real time. Mitigation depth assessment:
[at-WAF, bypassable] vs [in-code, durable].

Impact (positive): Client SOC has both detection-grade visibility into application
traffic AND the authority to deploy mitigations within ~<minutes> of detection.

Impact (caveat): The original vulnerability did exist and was exploitable for at
least the engagement window before mitigation. If the mitigation is at the WAF
layer only, the underlying code-level flaw remains exploitable via alternative
payloads.

Recommendation:
1. Verify the mitigation is in code (parameterized queries, input sanitization),
   not just at the WAF layer.
2. Audit the codebase for the same root cause across sister applications.
3. (Positive) Document the IR responsiveness as a capability metric.
```

### 观察 2 — 活跃的并发攻击者

**症状：**

- 尽管你保持每用户 1 次尝试的纪律，仍出现大量 `AADSTS50053`（LOCKED）响应
- 锁定按字母或其他排序键聚集
- 你的评估期间出现新锁定（差分前后）
- LOCKED 率超过预期基线（在我们的评估中：占所有尝试的 11% → 红旗）

**数学检查：**

- 你的纪律：每用户生命周期 1 次尝试
- Smart Lockout 默认：10 次失败尝试后锁定；锁定时长从 60 秒开始，并随每次后续锁定增长（不是平坦的 10 分钟窗口）
- 因此：如果工具日志确认恰好每用户 1 次尝试（无突发重试、无并行 goroutine 重复发送、无工具配置错误），你就不可能从数学上导致 Smart Lockout — 在断言之前验证 `journal.jsonl` 显示每用户 1 次尝试
- 因此：窗口期间累积的每个新 AADSTS50053（按前后差分）都是由其他人造成的；已有的锁定可能源于合法用户自身失败或先前测试运行，所以只将新累积的锁定归因于外部方

**确认：**

- 按字母排序锁定账户；如果它们聚集，攻击者正在使用排序的用户名列表
- 比较会话前锁定计数与会话后 — 你的会话期间出现新锁定 = 攻击者*此刻*活跃
- 探测已知活跃的"系统"账户（`noreply@`、`info@`、`oc@`）— 如果被锁定，攻击者也在攻击服务邮箱（通常免 MFA → 对攻击者高价值）

**发现模板：**

```
Subject: Active external password-spray campaign detected during engagement

Observation: During M365 ROPC validation against the <tenant> Entra tenant, <N>
unique principals returned AADSTS50053 (Smart Lockout) when probed with a single
password attempt at safe pace. Our tool journal (journal.jsonl) confirms exactly
1 attempt per user with no duplicate sends, so under the Smart Lockout default
(lockout after 10 failed attempts) we cannot have caused these lockouts. The
attribution below applies to the <K> NEW locks that accumulated during our
engagement window between <timestamp_start> and <timestamp_end> (per before/after
diff); pre-existing locks are not attributed to this campaign.

Description: The pattern (alphabetical clustering, real-time accumulation,
including system mailboxes) is consistent with an external attacker performing
a username-list-driven password spray attack against the tenant.

Impact: An external adversary is actively attempting to compromise corporate
M365 accounts. The attacker has knowledge of the user-email schema and a
password-guess wordlist. <List of locked accounts is now in attacker's hands>
(Smart Lockout differentiates valid from invalid usernames).

Recommendation (CRITICAL — within 24h):
1. Open a P1 incident with the SOC. Pull Entra sign-in logs for the <N> locked
   accounts over the last 30-60 days. Identify source IPs and time windows.
2. Apply Conditional Access rule blocking sign-ins from outside <expected geo>
   for non-admin accounts.
3. Enable Identity Protection's User Risk policy with auto-reset on high risk.
4. Force tenant-wide password reset for all <N> previously-locked accounts.
5. Audit service accounts for MFA exemptions; ensure all human-interactive
   accounts have phishing-resistant MFA.

Evidence: engagement_log/poc/m365/locked_accounts.txt (<N> entries with timestamps)
```

### 观察 3 — 检测诱发的速率限制 / IP 封禁

**症状：**

- 特定 IP 在一段正常响应窗口后开始返回 403 / 429 / 451
- 特定 IP 开始看到显著更慢的响应（基线 3 倍以上）
- TLS 握手失败或连接中 RST
- DNS 突然对此前解析的主机返回 NXDOMAIN
- 某些主机从一个 IP 可用但从另一个不可用

**确认：**

- 切换到不同 IP 重试 — 如果可用，你被限速/封禁了
- 比较 DNS 响应的 TTL — 突然短 TTL = 主动缓解已部署
- 检查 `Server:`、`Via:`、`CF-Cache-Status:` 响应头以了解 CDN 引入的限制

**发现模板（运营备注，通常 low/info 严重性）：**

```
Subject: Engagement traffic detected — IP <X> rate-limited at <timestamp>

Observation: After ~<N> requests in <window> from IP <X>, target <hostname>
began returning <code> for all subsequent requests. Rotation to IP <Y>
restored normal responses.

Description: Active anti-automation control at the perimeter (CDN/WAF/origin).

Impact (positive): Volumetric anti-automation is functional.

Impact (caveat): Rotation defeats this control trivially (cloud VMs cost <$5).
A patient adversary or spray-from-residential-proxies attacker is not affected.
```

---

## 状态差分 — 关键技术

维护三份状态：

### 1. `engagement_log/baseline.json` — 会话开始时捕获

```json
{
  "ts": "2026-05-08T13:00:00",
  "source_ip": "<operator-src-ip>",
  "targets": {
    "https://target.example.com/login": {
      "baseline_response_time_ms": 584,
      "baseline_response_size_bytes": 11966,
      "headers_seen": ["Server: Apache", "X-Powered-By: PHP/8.0.26"],
      "set_cookie_names": ["PHPSESSID"]
    }
  },
  "m365": {
    "lockout_count": 247,
    "valid_creds_count": 0
  }
}
```

### 2. `engagement_log/journal.jsonl` — 只追加测试日志

每个测试记录：

```jsonl
{"ts":"...","ip":"...","tool":"...","target":"...","payload":"...","resp_code":...,"resp_size":...,"resp_ms":...,"verdict":"...","notes":"..."}
```

### 3. `engagement_log/state_changes.jsonl` — 观察到的增量

检测到状态变化时，追加：

```jsonl
{"ts_observed":"2026-05-08T14:30:00","change_type":"baseline_time_shift","target":"https://<employee-app-host>/<app>/login.php","baseline_pre_ms":24412,"baseline_post_ms":90403,"interpretation":"likely WAF rule deployed","actions_taken":["tested WAF-evasion variants — no signal restoration","documented as IR-mitigation finding"]}
```

第三个文件是你的发现证据。每个条目都是候选发现。

---

## 工具 — 自动化状态变化检测

```bash
# Bash watcher — runs every 5 min during engagement, alerts on shifts

cd "$ENGAGEMENT_DIR"

# Re-measure baseline timing on key targets
for target in "$@"; do
  ms=$(curl -sk -o /dev/null -w "%{time_total}" "$target" --max-time 30)
  ms_int=$(echo "$ms * 1000" | bc | cut -d. -f1)
  echo "$(date -u +%FT%TZ) $target $ms_int" >> baseline_history.log
done

# Diff against pre-session baseline
python3 - << 'PY'
import json, time
baseline = json.load(open("engagement_log/baseline.json"))
for line in open("baseline_history.log"):
    parts = line.strip().split()
    ts, target, ms = parts[0], parts[1], int(parts[2])
    if target in baseline["targets"]:
        pre = baseline["targets"][target]["baseline_response_time_ms"]
        if abs(ms - pre) > pre * 0.5:  # >50% shift
            print(f"ALERT {ts} {target} time {pre} -> {ms}")
PY
```

对 M365 的锁定计数跟踪：

```bash
# Run every 30 min during M365 spray
LOCK_COUNT=$(grep -c '"AADSTS50053"' engagement_log/o365_results.jsonl)
echo "$(date -u +%FT%TZ) lockout_count $LOCK_COUNT" >> lockout_history.log
# Diff first vs last to surface delta
```

---

## "单一信号撤回"规则

如果已确认存在漏洞的发现项停止复现：

1. **不要删除原始 PoC。** 原始时间戳 + payload + 响应捕获永久保留。
2. **详细捕获新状态。** 复查响应是什么？差异是什么？
3. **在宣布"不确定"之前尝试至少 3 个替代向量**。
4. **如果都未恢复信号**，记录为"漏洞在 T0 确认，在 T0+<delta> 观察到缓解，缓解深度：[WAF | code]"。
5. **两种状态都进报告。** 原始发现 + IR 观察。

这是区分专业红队与"业余扫描"的纪律。你的客户想要漏洞 + 缓解的时间线，而非仅静态状态。

---

## 为什么这是发现（向客户推销）

当你告诉客户"我在 14:24 确认了 SQLi，你在 14:55 前部署了缓解，这是原始 PoC，这是为什么你仍应验证修复在代码层"：

- **确认了漏洞曾存在**（审计级证据）
- **确认了缓解已部署**（面向 SOC 的正面运营发现）
- **识别了深度问题**（WAF vs 代码 — 不同的修复成本）
- **展示了红队价值**（你证明了漏洞 AND IR 响应能力）

这是比仅"我确认了 SQLi"更有价值的交付物，因为它捕获了评估的完整运营图景。

---

## 应避免的反模式

- **"复查失败 → 误报。"** 不。复查失败是因为目标改变了。调查这个变化。
- **"它不再有漏洞了，去掉这个发现。"** 不。它*曾经*有漏洞。发现保留。添加"当前状态：已缓解"注释。
- **"他们修补了，任务完成。"** 不。WAF 规则 != 代码修复。验证深度。
- **"不要告诉客户我们观察到了他们的补丁。"** 要告诉。这是关于他们 IR 的正面发现。
- **"不要包含锁定账户列表 — 他们会以为是我们造成的。"** 不。数学 + 日志纪律证明不是你。包含列表并附数学。

---

## 通往相邻技能的桥梁

- `redteam-mindset` — 更广泛的纪律框架；本技能是具体应用
- `m365-entra-attack` — M365 / Smart Lockout 差异的具体案例
- `evidence-hygiene` — 如何正确捕获和脱敏 PoC 证据
- `report-writing` — IR 观察的发现模板
- `bb-methodology` — 注意本技能不适用于漏洞赏金（那里没有实时 IR）

---

## 一句话总结

**你的评估会留下足迹。足迹改变目标。捕获两种状态。两者都是发现。**

---

## 相关技能与链

- **`redteam-mindset`** — 本技能是更广泛红队纪律的具体应用。评估流程：评估开始时加载 `redteam-mindset` → 建立基线捕获习惯 → 当测试中途响应模式偏移时，`mid-engagement-ir-detection` 激活以将 SOC 修补状态捕获为新的发现（观察到的防御动作 = 客户能力指标，而非"漏洞修好了所以我们失去了发现"）。
- **`evidence-hygiene`** — 评估中途 IR 检测产生两种状态（修补前与修补后）；两者都需要有纪律的证据捕获，否则第二个发现无法辩护。评估流程：会话开始时基线截图 + 时间戳请求/响应转储 → 检测到响应偏移 → 带显式时间戳差的第二组捕获 → 一起打包。
- **`m365-entra-attack`** — 现代评估中评估中途 IR 信号最丰富的来源。评估流程：M365 spray 触发 AADSTS50053 锁定 → 捕获基线锁定策略 → 如果锁定窗口在测试中途改变（例如从 60min 到 24hr）→ `mid-engagement-ir-detection` 将策略变化捕获为发现（"CA 策略在评估中途加固；已测量防御响应"）。
- **`enterprise-vpn-attack`** + **`vmware-vcenter-attack`** — 关键基础设施 CVE 利用是噪音最高的活动；预期 SOC 在数小时内修补。评估流程：确认 VPN/vCenter CVE → 在利用尝试之前捕获基线 → 如果设备在测试中途更新，捕获为防御动作发现 → 同时报告原始 CVE 与 IR 响应。
- **`redteam-report-template`** — IR 观察发现项在交付物中有自己的 Subject，与技术的漏洞发现的表述不同。评估流程：`mid-engagement-ir-detection` 捕获行为变化事件 → `triage-validation` 的 7-Question Gate（具体是："该行为变化是否可归因于我的活动？"）→ `redteam-report-template` 将其打包为"客户能力观察"，附显式时间线和检测延迟指标。
