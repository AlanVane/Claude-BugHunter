---
name: web3-audit
description: "Smart contract security audit — runs through 10 bug class checklist (accounting desync, access control, incomplete path, off-by-one, oracle errors, ERC4626, reentrancy, flash loan, signature replay, proxy/upgrade). Applies pre-dive kill signals first. Generates Foundry PoC template for confirmed findings. Usage: /web3-audit <contract.sol>"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/web3-audit.md](../../../commands/web3-audit.md)

# /web3-audit

使用 10 类漏洞方法论进行智能合约安全审计。

## 用法

```
/web3-audit VulnerableContract.sol
/web3-audit https://github.com/protocol/contracts
/web3-audit [paste contract code]
```

## 步骤 0：深入前的致命信号

在阅读任何代码之前**始终**先检查：

```
1. TVL < $500K → max payout too low for effort → SKIP
2. 2+ top-tier audits (Halborn, ToB, Cyfrin, OZ) on simple protocol → SKIP
3. Protocol < 500 lines, single A→B→C flow → minimal attack surface → SKIP
4. max_payout = min(10% × TVL, program_cap) → if < $10K → SKIP

Formula: Is [TVL * 10%] > [hours I'll spend * hourly rate]? If not, skip.
```

只有当评分 >= 6/10 时才继续：

- TVL > $10M：+2
- Immunefi Critical >= $50K：+2
- 当前版本没有顶级审计：+2
- 部署后不足 30 天：+1
- 你以前挖掘过的协议：+1
- 存在可升级代理：+1

## 步骤 1：记账状态不同步（占 Critical 的 28%）

```bash
# Find accounting variables
grep -rn "totalSupply\|totalShares\|totalAssets\|totalDebt\|cumulativeReward" contracts/

# Find ALL early returns in critical functions
grep -rn "\breturn\b" contracts/ -B3 | grep -B3 "if\b"
```

检查：对于 claim/redeem/withdraw 函数中的每个提前返回：

- 正常路径中更新了哪些状态变量？
- 它们是否也在提前返回路径中被全部更新？
- 如果 A 被更新而 B 没有 → 可能存在不同步漏洞

## 步骤 2：访问控制（占 Critical 的 19%）

```bash
# Sibling function families — do ALL have same modifier set?
grep -rn "function vote\|function poke\|function reset\|function update\|function claim\|function harvest" contracts/ -A2

# Ownership check: existence vs ownership
grep -rn "_requireOwned\|ownerOf\|_isApprovedOrOwner" contracts/ -B5

# Silent modifiers (if without revert)
grep -rn "modifier\b" contracts/ -A8 | grep -B3 "if (" | grep -v "require\|revert"

# Uninitialized proxy
grep -rn "function initialize\b" contracts/ -A3
grep -rn "_disableInitializers()" contracts/
```

检查：同一函数族中的每个同级函数是否都有相同的修饰器？

## 步骤 3：代码路径不完整（占 Critical 的 17%）

函数族对比测试：

```
1. List all state changes in function A (deposit/place/create)
2. List all state changes in function B (withdraw/update/cancel)
3. For each state change in A: does B have the corresponding reverse?
4. For each token transfer in A: does B have the corresponding refund?
```

```bash
grep -rn "safeApprove\b" contracts/    # safeApprove without zero-reset?
grep -rn "delete\b" contracts/ -B5     # delete before operation completes?
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

## 步骤 4：差一错误（占 High 的 22%）

心算测试：对于每一个 `if (A > B)`：“当 A == B 时会发生什么？”这是否正确？

```bash
# Boundary comparisons
grep -rn "Period\|Epoch\|Deadline\|period\|epoch\|deadline" contracts/ -A3 | grep "[<>][^=]"

# Loop breaks
grep -rn "\bbreak\b" contracts/ -B10

# Array bounds
grep -rn "\.length\s*-\s*1\|i\s*<=\s*.*\.length\b" contracts/
```

## 步骤 5：预言机 / 价格操纵

```bash
# Missing staleness check
grep -rn "latestRoundData" contracts/ -A5 | grep -v "updatedAt\|timestamp"

# Pyth confidence interval
grep -rn "getPriceUnsafe\|getPrice\b" contracts/ -A8 | grep -v "conf\|confidence"

# TWAP windows
grep -rn "secondsAgo\|TWAP\|cardinality" contracts/ -A5
```

检查：

- 是否检查了价格陈旧？（`require(block.timestamp - updatedAt <= MAX_AGE)`）
- 是否检查了 Pyth 置信区间？（`require(conf * 10 <= price)`）
- TWAP 窗口是否 > 1800 秒（30 分钟）？

## 步骤 6：ERC4626 金库

```bash
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
grep -rn "function transfer\|function transferFrom" contracts/ -A15
```

检查：

- `mint()` 是否调用与 `deposit()` 相同的校验？
- `transfer()` 是否随份额一起移动锁定记录？
- 是否有 `_decimalsOffset()` 虚拟份额防御首次存款者攻击？

## 步骤 7：重入

```bash
# Effects after interactions
grep -rn "\.call{value\|safeTransfer\|transfer(" contracts/ -B10 | grep -v "require\|revert"

# Missing nonReentrant
grep -rn "function withdraw\|function redeem\|function claim" contracts/ -A2 | grep -v "nonReentrant"
```

检查：每个转移 ETH 或 ERC20 的函数是否遵循 CEI 顺序？
（检查 → 效果 → 交互）

## 步骤 8：闪电贷预言机操纵

```bash
grep -rn "getReserves\|getAmountsOut\|slot0\b" contracts/ -A5
```

检查：是否有从 Uniswap reserves/slot0 读取现货价格？→ 可被闪电贷操纵。

## 步骤 9：签名重放

```bash
grep -rn "ecrecover\|ECDSA\.recover" contracts/ -B20
grep -rn "nonce\|_nonces\|nonces\[" contracts/
```

检查：签名哈希是否包含：nonce + chainId + 合约地址？

## 步骤 10：代理 / 升级

```bash
grep -rn "function initialize\b\|_disableInitializers\|initializer" contracts/
grep -rn "delegatecall\b" contracts/ -B3
grep -rn "0x360894\|_IMPLEMENTATION_SLOT\|EIP1967" contracts/
```

检查：

- 实现合约的构造函数中是否有 `_disableInitializers()`？
- 实现合约是否无法被攻击者直接初始化？
- 各版本之间的存储布局是否兼容？

## 确认发现项

应用 7-Question Gate：

```
1. Can I demonstrate this with a Foundry test?
2. What is the financial impact (quantify in $)?
3. Is this in the Immunefi scope?
4. Is it a known issue or acknowledged behavior?
5. Does my Foundry PoC actually run? (forge test -vvvv)
```

## Foundry PoC 模板

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import "forge-std/Test.sol";
import "../src/VulnerableContract.sol";

contract ExploitTest is Test {
    VulnerableContract target;
    address attacker = makeAddr("attacker");

    function setUp() public {
        vm.createSelectFork("mainnet", BLOCK_NUMBER);
        target = VulnerableContract(TARGET_ADDRESS);
        deal(address(token), attacker, INITIAL_BALANCE);
    }

    function test_exploit() public {
        uint256 before = token.balanceOf(attacker);
        vm.startPrank(attacker);
        // Execute exploit
        vm.stopPrank();
        assertGt(token.balanceOf(attacker), before, "Exploit failed");
    }
}
```

运行：`forge test --match-test test_exploit -vvvv`
