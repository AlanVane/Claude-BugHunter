---
name: meme-coin-audit
description: Meme coin and token security audit — rug pull detection (honeypot, hidden mint, fee manipulation, LP lock bypass), Solana SPL token analysis (freeze authority, mint authority, metadata mutability), Token-2022 extension risks (transfer hooks, permanent delegate), DEX liquidity pool attacks (sandwich amplification, LP drain, bonding curve exploits), pump.fun/Raydium/Jupiter integration risks, and real exploit examples from 2024-2025. Use for any token audit, rug pull assessment, meme coin security review, or pre-investment due diligence.
sources: public_research
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/meme-coin-audit/SKILL.md](../../../../skills/meme-coin-audit/SKILL.md)

# MEME 币与代币安全审计

面向 EVM 和 Solana meme 币的快速排除式 rug pull 检测与深入代币安全分析。

---

## 深入审计前的致命信号

在阅读哪怕一行代码之前先检查这些。若任一为真，跳过审计——该代币很可能是 rug，或不值得花费时间。

### 硬性排除（立即跳过）

- **合约未验证**（Etherscan/Solscan）→ 无法审计源码 = 无法信任
- **部署者钱包**有 rug pull 历史（检查 Etherscan 部署者页面）
- **代币年龄 < 1 小时** 且无已知团队 → 太早，等待更多数据
- **保留 Mint 权限**（Solana）且无上限 → 无限增发 = 必然是 rug
- **保留 Freeze 权限**（Solana）的 meme 币 → 确认蜜罐
- **存在 Transfer hook**（Token-2022）且 hook 程序可变 → 蜜罐向量
- **Permanent delegate** 扩展（Token-2022）→ 可窃取所有持有者代币

### 软性排除（极度谨慎地继续）

- 最大持有者 > 20% 供应量（不含 DEX 池）
- LP 未销毁，也未锁在已验证合约中
- 合约可升级 / 代理且保留管理员
- 池中流动性低于 $5K
- 无社交存在 / 匿名部署者且无历史

---

## 唯一规则

> **“检查所有权限和 owner 函数。被保留的权限就是 rug 向量。”**
>
> 每一次 rug pull 都需要一个特权操作：mint、blacklist、手续费更改、移除 LP 或权限滥用。找到了特权，就找到了漏洞。

---

## 缺陷类别（8 种代币专用）

### 1. 隐藏增发 / 无限供应

> 常见 rug 模式。部署者在发布后增发代币，在 LP 上抛售。

**快速 grep（EVM）：**

```bash
grep -rn "function mint\|_mint(\|_balances\[.*\] +=" src/ --include="*.sol" | grep -v "test\|lib\|node_modules"
```

**快速 grep（Solana）：**

```bash
grep -rn "MintTo\|mint_to\|mint_authority" src/ --include="*.rs" | grep -v "test\|target"
```

**排除条件：** 每条 mint 路径都强制 MAX_SUPPLY，或 mint 函数已完全移除。

### 2. 蜜罐 / 转账限制

> 常见骗局模式。买入可用，卖出被阻止。

**快速 grep：**

```bash
grep -rn "blacklist\|isBlacklisted\|_bots\|maxTxAmount\|approve.*override\|tradingEnabled" src/ --include="*.sol"
```

**Solana 对应项：**

```bash
grep -rn "freeze_authority\|transfer_hook\|TransferHook\|permanent_delegate" src/ --include="*.rs"
```

**排除条件：** 无黑名单映射、无 transfer hook、无 freeze 权限。

### 3. 手续费操纵

> 常见 rug 模式。初始买入后将卖出税设为 99%。

**快速 grep：**

```bash
grep -rn "setFee\|setSellFee\|_taxFee\|_sellFee" src/ --include="*.sol"
grep -rn "function set.*Fee" -A5 src/ --include="*.sol" | grep -v "require\|MAX\|<="
```

**排除条件：** 手续费设置函数包含 `require(fee <= MAX_FEE)` 且 MAX_FEE <= 10%。

### 4. 流动性池抽干

> 移除、迁移或操纵 LP 以砸崩价格。

**快速 grep：**

```bash
grep -rn "migrateLP\|emergencyWithdraw\|\.sync()\|setPair\|setRouter" src/ --include="*.sol"
```

**排除条件：** LP 代币已销毁至死地址、无迁移函数、无 pair 设置函数。

### 5. 联合曲线（bonding curve）操纵

> pump.fun 风格联合曲线中的漏洞利用。

**快速 grep：**

```bash
grep -rn "virtualReserve\|setCurve\|graduate\|bonding_curve" src/ --include="*.sol" --include="*.rs"
```

**排除条件：** 曲线参数不可变、毕业（graduation）无需许可。

### 6. 权限保留（SOLANA）

> Solana 代币上保留的 mint/freeze/update 权限。

**快速 grep：**

```bash
grep -rn "mint_authority\|freeze_authority\|update_authority\|close_authority" src/ --include="*.rs"
grep -rn "set_authority.*None" src/ --include="*.rs"  # Good sign: revocation
```

**排除条件：** 所有权限 = None，并已在链上验证。

### 7. 虚假放弃所有权 / 隐藏所有权

> 所有权看似已放弃，但保留了后门控制。

**快速 grep：**

```bash
grep -rn "renounceOwnership.*override\|_shadowAdmin\|_backupOwner\|selfdestruct" src/ --include="*.sol"
```

**排除条件：** renounceOwnership 未被重写、无第二管理员角色、无 selfdestruct。

### 8. 设计上放大三明治攻击

> 合约让持有者最大程度地可被三明治攻击。

**快速 grep：**

```bash
grep -rn "swapExactTokensForETH" -A5 src/ --include="*.sol" | grep "0,"
grep -rn "swapThreshold\|_rebase\|mandatoryPool" src/ --include="*.sol"
```

**排除条件：** 自动 swap 有合理的滑点保护、无 rebase 机制。

---

## 快速红旗扫描

在源码树中运行上述 8 类缺陷的 grep，以快速检测红旗。它们合起来能发现：

- 直接 mint/余额操纵
- 黑名单与转账限制模式
- 无上限的手续费设置函数
- LP 迁移与紧急提取函数
- 虚假 renounce 重写
- 零滑点自动 swap
- 所有 Solana 权限模式
- Token-2022 危险扩展

**源码 grep 不会检查**（需另行验证）：

- 链上状态（使用 Etherscan/Solscan 验证权限）
- 持有者分布（使用 DEXTools/Birdeye）
- LP 锁定状态（使用 Unicrypt/PinkLock/Solscan）
- 部署者钱包历史（人工检查）

---

## FOUNDRY POC 模板（代币漏洞利用）

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";
import "../src/Token.sol";

contract TokenExploitTest is Test {
    Token token;
    address owner = makeAddr("owner");
    address victim = makeAddr("victim");
    address attacker = makeAddr("attacker");

    // Uniswap V2 router (mainnet fork)
    address constant ROUTER = 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D;
    address constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    function setUp() public {
        vm.createSelectFork("mainnet");
        // Deploy token as owner
        vm.startPrank(owner);
        token = new Token();
        // Add liquidity...
        vm.stopPrank();
    }

    function test_hiddenMint_rug() public {
        // Step 1: Victim buys tokens
        vm.startPrank(victim);
        // ... buy tokens on Uniswap
        vm.stopPrank();

        // Step 2: Owner mints and dumps
        vm.startPrank(owner);
        uint256 supplyBefore = token.totalSupply();
        token.mint(owner, 1_000_000_000e18);
        assertGt(token.totalSupply(), supplyBefore, "Supply should increase");
        // ... sell minted tokens
        vm.stopPrank();

        // Step 3: Victim's tokens are now worthless
        // Assert token price crashed
    }

    function test_honeypot_blacklist() public {
        // Step 1: Victim buys
        vm.startPrank(victim);
        // ... buy tokens
        vm.stopPrank();

        // Step 2: Owner blacklists victim
        vm.startPrank(owner);
        token.blacklist(victim);
        vm.stopPrank();

        // Step 3: Victim cannot sell
        vm.startPrank(victim);
        vm.expectRevert("Blacklisted");
        token.transfer(address(1), 100e18);
        vm.stopPrank();
    }

    function test_fee_manipulation_rug() public {
        // Step 1: Verify initial fee is low
        assertEq(token.sellFee(), 3); // 3%

        // Step 2: Owner sets fee to 99%
        vm.prank(owner);
        token.setFees(3, 99); // Buy 3%, Sell 99%

        // Step 3: Victim sells — loses 99% to fees
        vm.startPrank(victim);
        uint256 balanceBefore = address(victim).balance;
        // ... sell tokens
        // Assert: received almost nothing
        vm.stopPrank();
    }
}
```

---

## SOLANA 快速检查（无需源码）

没有源码时，检查链上：

```
1. MINT AUTHORITY → solana account <MINT> --output json | check mint_authority
   - Should be null
   - If Some(pubkey) → CRITICAL: can mint infinite tokens

2. FREEZE AUTHORITY → same as above, check freeze_authority
   - Should be null
   - If Some(pubkey) → CRITICAL: honeypot

3. LP STATUS → Check Raydium/Orca pool
   - LP burned? (tokens sent to 1111...1111)
   - LP locked? (in verified locker with no backdoor)
   - LP held by deployer? → CRITICAL: instant rug

4. TOP HOLDERS → Birdeye/Solscan holders tab
   - Top 10 < 30% of supply (excluding pools)
   - Creator wallets (check first transactions)

5. PROGRAM UPGRADEABILITY
   - Is the program upgradeable? → can change any logic
   - Upgrade authority should be None for immutable programs

6. TOKEN-2022 EXTENSIONS
   - Any transfer hook? → potential honeypot
   - Permanent delegate? → CRITICAL
```

---

## 相关技能与利用链

- **`web3-audit`**——当目标是 DeFi 协议（而不只是代币）时。工作流原语：本技能的 8 个代币专用缺陷类别是 `web3-audit` 范围的子集；如果目标在代币合约之外还有借贷 / 金库 / 预言机逻辑，还应加载 `web3-audit` 了解更广泛的 10 个 DeFi 缺陷类别。
- **`triage-validation`**——当判断某个 rug-pull 发现项是否符合漏洞赏金提交条件时。工作流原语：许多“rug 向量”观察结果只是 rug 前的警告，而非已部署协议中可利用的缺陷；运行 7Q 闸门，区分“部署者*可能* rug”（信息性）与“合约现在*确实*可利用”（可报告）。
- **`report-writing`**——当为 Immunefi / 私有赏金撰写已确认的代币安全发现项时。工作流原语：这里的 Foundry PoC 模板可衔接 `report-writing` 的 Immunefi 正文模板。
- **`offensive-osint`**——当代币存在链下基础设施（项目网站、Telegram、部署者身份信息）时。工作流原语：链上审计是本技能的领域；部署者钱包历史、社交存在与项目合法性检查路由到 `offensive-osint`。
- **`bb-methodology`**——当确认评估项目（engagement）模式时。工作流原语：PART 0 区分“投资前尽职调查”（本技能的主要用途）与“Immunefi 漏洞赏金提交”（不同的报告与严重性标准）；其结果决定审计后应走哪条交接路径。

---

## 操作者笔记（Claude-BugHunter）

> 来自真实评估项目、针对引入基础内容的 2026 年特定补充。
> 来自真实授权评估项目的经验，以及本仓库 31+ 技能领域实际测试中
> 的 Phase 2 验证。上游内容覆盖的是 WHAT；
> 本层覆盖的是 WHEN-IT-WORKS-vs-WHEN-IT-DOESN'T。

### Solana 特定信号——2025-2026 现实情况

Token-2022 的 transfer hook 是新的 rug-pull 向量。Hook 权限可设置为单个密钥；该密钥可在发布后对任意地址暂停 / 拉黑 / 收取转账手续费。对于 Token-2022 mint，始终检查 hook 权限 + permanent-delegate 权限：

```bash
# get mint extensions for a Token-2022 mint
spl-token display <MINT_ADDRESS> --program-id TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
# look for: TransferHook { authority: ... }, PermanentDelegate { delegate: ... }
```

如果 TransferHook 权限非空 → 持有该密钥的人可在交易中途撤销转账权限。如果 PermanentDelegate 非空 → 该委托方可随时转移任意持有者的代币（实质上是内置没收能力）。任一单独存在即属 rug 级别。

pump.fun 联合曲线可通过曲线的 K 参数被操纵；在联合曲线完成后仍保留 mint 权限是典型的退出骗局形态。在曲线完成后检查 `mintAuthority`——合法项目会将其置空，骗局则会保留它以进行毕业后的抛售。

### 蜜罐检测——超越显而易见之处

`transfer()` 在 dry-run 中成功，但在某些地址上失败（发送方允许列表 / 阻止列表）。测试方法：模拟买入 → 模拟转账到另一个地址 → 模拟卖出。如果买入 + 转账成功但卖出失败，就是蜜罐。

快速研判矩阵：

| 测试                 | 蜜罐信号                         |
| -------------------- | -------------------------------- |
| 从随机钱包买入       | 成功（必须如此——否则没人会碰它） |
| 转账到第二个随机钱包 | 在蜜罐上通常失败                 |
| 从原始钱包卖出       | 失败或收取 > 50% 税              |
| 从团队控制的钱包卖出 | 成功（这是破绽）                 |

跨来源验证：solana-rugcheck、rugcheck.xyz、dexscreener 风险信号、honeypot.is（EVM）。绝不要只信任单一来源——rug 检查器可能被延迟恶意模式欺骗（前 7 天干净，之后 hook 才激活）。

### LP 锁定声明——要验证，不要轻信

DexScreener 上的 LP 锁定徽章在没有链上验证时毫无意义。检查实际的锁仓合约（Unicrypt、TeamFinance、Bonkbot、PinkLock）的：

- **解锁日期**——链上时间戳，而非徽章文本
- **锁定所有者**——是否为部署者钱包？是否存在多个锁仓合约将 LP 碎片化？
- **延长 / 缩短权限**——某些锁仓合约允许所有者缩短锁定时间；这是伪装成锁的逃生舱
- **锁仓合约字节码**——验证它是规范的锁仓合约，而非带后门的 fork

有些“已锁定”的 LP 是每周续期的 1 天锁定——对买家来说外观与一年锁定无异，但部署者可以在任意一个周二让它到期。始终在区块链浏览器上阅读锁仓合约源码。

### 5 分钟内完成投资前尽职调查

6 个问题的快速筛选：

1. Mint 权限为 null？
2. Freeze 权限为 null？
3. Update 权限为 null（用于元数据不可变性）？
4. LP 已在已验证合约中锁定 > 6 个月？
5. 前 10 大持有者集中度 < 30%（不含池子/销毁地址）？
6. 联合曲线已完成（针对 pump.fun）且完成后 mint 权限为 null？

五个“否”= 走开。三个“否”= 高风险，只投入你能承受全损的仓位。两个“否”加强大叙事 + 薄弱流动性 = 经典的散户陷阱。

### 低流动性 mint 上的 MEV / 三明治放大

买入流动性 < $50K 的 mint 几乎注定会被三明治。Solana 和 Ethereum 上的 bot 基础设施在 2026 年已经机构化——Jito MEV-share 和私有订单流拍卖。如果你的交易规模 > 可用流动性的 1%，预计三明治损失 > 5%； > 流动性的 5%，仅三明治就会造成 > 20% 的滑点。

缓解措施（按 2026 年有效性排序）：

1. **Jito bundles**（Solana）——附带优先小费提交，原子执行且没有 MEV 窗口
2. **Flashbots Protect RPC**（Ethereum）——私有内存池提交
3. **受 MEV 保护的 DEX 聚合器**——Jupiter 的滑点保护、1inch Fusion、CoWSwap
4. **拆分订单**——N 笔较小交易而非 1 笔大交易；降低每笔交易的三明治盈利能力

如果 mint 的流动性差到即使拆单也会被三明治——这是跳过这笔交易的信号，而不是使用更好工具的信号。
