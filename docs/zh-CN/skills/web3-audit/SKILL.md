---
name: web3-audit
description: Smart contract security audit — 10 DeFi bug classes (accounting desync, access control, incomplete path, off-by-one, oracle, ERC4626, reentrancy, flash loan, signature replay, proxy), pre-dive kill signals (TVL < $500K etc), Foundry PoC template, grep patterns for each class, and real Immunefi paid examples. Use for any Solidity/Rust contract audit or when deciding whether a DeFi target is worth hunting.
sources: public_research, community
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/web3-audit/SKILL.md](../../../../skills/web3-audit/SKILL.md)

# WEB3 智能合约审计

10 类漏洞。深入前的终止信号。Foundry PoC 模板。真实获赏案例。

---

## 深入前的终止信号（在任何代码审查之前检查）

> ZKsync 的教训：$322M TVL + OZ 审计 + 750K LOC + 5 轮会话 = 0 个发现项。大型且经过充分审计的桥极其困难。

1. **TVL < $500K** → 最高赔付上限太低，不值得投入
2. **2+ 家顶级审计**（Halborn、ToB、Cyfrin、OpenZeppelin）审查过简单协议 → 漏洞已被发现
3. **协议 < 500 行，单一 A→B→C 流程** → 攻击面极小
4. **公式**：`max_realistic_payout = min(10% × TVL, program_cap)` —— 若 < $10K，跳过

**软性终止：** 当前版本有 OZ/ToB/Cyfrin 审计 + 代码库 > 500K LOC → 预计需要 40+ 小时才可能得到 1 个发现项。仅当赏金下限 > $50K 且你具备协议专属专长时才继续。

**目标评分（>= 6/10 才上）：**
- TVL > $10M: +2
- Critical >= $50K 的 Immunefi 项目: +2
- 当前版本无顶级审计: +2
- 部署后 < 30 天: +1
- 你之前挖掘过的协议: +1
- 有源码 + natspec 注释: +1
- 可升级代理: +1

---

## 唯一法则

> “阅读所有同级函数。如果 `vote()` 有某个修饰器，就检查 `poke()`、`reset()`、`harvest()`。同级函数缺失的修饰器就是漏洞。”

这一条法则解释了 19% 的所有 Critical 发现项。

---

## 1. 会计状态不同步
> 第 1 大 Critical 漏洞类别 —— 占 Immunefi 上所有 Critical 的 28%。

### 定义
两个本应保持同步的状态变量。某条代码路径更新了 A 但忘记更新 B。后续代码读取两者，并基于过期的 B 做出决策。

```
Real Value = A - B
If A updated but B isn't → Real Value appears larger → phantom value
```

### 根本原因模式

**变体 1：幻影收益（Phantom Yield）**（Yeet 协议 —— 35 份重复报告）
```solidity
function startUnstake(uint256 amount) external {
    totalSupply -= amount;  // decremented BEFORE transfer
    // aToken.balanceOf(this) still reflects old value
    // yieldAmount = aToken.balanceOf - totalSupply = phantom yield
}
```

**变体 2：快路径跳过状态更新**（Alchemix V3）
```solidity
function claimRedemption(uint256 tokenId) external {
    if (transmuter.balance >= amount) {
        transmuter.transfer(user, amount);
        _burn(tokenId);
        return;  // EARLY RETURN — cumulativeEarmarked, _redemptionWeight, totalDebt never updated
    }
    // Slow path: updates all state vars correctly
    alchemist.redeem(...);
}
```

**变体 3：更新顺序错误**（Alchemix）
```solidity
function deposit(uint256 amount) external {
    _shares = (amount * totalShares) / totalAssets;  // calculated BEFORE deposit
    totalAssets += amount;   // assets added AFTER shares calculated → wrong rate
}
```

### Grep 模式
```bash
# Find all accounting variables
grep -rn "totalSupply\|totalShares\|totalAssets\|totalDebt\|cumulativeReward\|rewardPerShare" contracts/

# Find all early returns in claim/redeem functions
grep -rn "\breturn\b" contracts/ -B3 | grep -B3 "if\b"

# For each early return: which state updates in normal path are skipped?
```

---

## 2. 访问控制
> 第 2 大 Critical —— 占 Critical 的 19%。仅 2024 年就损失 $953M。

### 变体 1：同级函数缺失修饰器
```solidity
function vote(uint256 tokenId) external onlyNewEpoch(tokenId) {  // guarded
function reset(uint256 tokenId) external onlyNewEpoch(tokenId) { // guarded
function poke(uint256 tokenId) external {                         // NO GUARD → infinite FLUX inflation
}
```

### 变体 2：检查错误（存在性 vs 所有权）
```solidity
function split(uint256 tokenId, uint256 amount) external {
    _requireOwned(tokenId);  // checks if token EXISTS, not if caller OWNS it
    _burn(tokenId);
    _mint(msg.sender, amount);  // attacker steals tokens they don't own
}
```

### 变体 3：静默修饰器（if vs require）
```solidity
// VULNERABLE — non-admin silently gets through:
modifier onlyAdmin() {
    if (msg.sender == admin) {
        _;  // body only executes for admin, but non-admin doesn't revert
    }
}
// CORRECT: require(msg.sender == admin, "Not admin"); _;
```

### 变体 4：未初始化的代理
```solidity
function initialize(address _owner) public {  // MISSING: initializer modifier
    owner = _owner;  // anyone can call → become owner
}
// Fix: constructor() { _disableInitializers(); }
```

### Grep 模式
```bash
# Find sibling function families — do ALL have the same modifier set?
grep -rn "function vote\|function poke\|function reset\|function update\|function claim\|function harvest" contracts/ -A2

# Ownership check: existence vs ownership?
grep -rn "_requireOwned\|ownerOf\|_isApprovedOrOwner\|_checkAuthorized" contracts/ -B5

# Silent modifiers
grep -rn "modifier\b" contracts/ -A8 | grep -B3 "if (" | grep -v "require\|revert"

# Uninitialized initializer
grep -rn "function initialize\b" contracts/ -A3
grep -rn "_disableInitializers()" contracts/
```

### 真实获赏案例

| 协议     | 赔付         | 漏洞                                               |
| -------- | ------------ | -------------------------------------------------- |
| Wormhole | $10M         | 未初始化的 UUPS 代理 → 任何人都能调用 initialize() |
| ZeroLend | n/a          | split() 使用存在性检查，而非所有权检查             |
| Alchemix | n/a          | poke() 缺失 onlyNewEpoch → 无限 FLUX 增发          |
| Parity   | $150M 被冻结 | 库中的 initWallet() 没有访问控制                   |

---

## 3. 代码路径不完整
> 第 3 大 Critical —— 占 Critical 的 17%。

### 函数家族对比测试
```
1. List all state changes in function A (deposit/place/create)
2. List all state changes in function B (withdraw/update/cancel)
3. For each state change in A: does B have the corresponding reverse?
4. For each token transfer in A: does B have the corresponding refund?
If A does X but B doesn't do the reverse of X → BUG.
```

### 变体 1：更新函数缺少退款（ThunderNFT）
```solidity
function place_order(OrderInput calldata order) external {
    token.safeTransferFrom(msg.sender, address(this), order.price);  // takes tokens
    orders[orderId] = order;
}
function update_order(OrderInput calldata updatedOrder) external {
    // BUG: NO REFUND for sell orders when price decreases → tokens permanently stuck
    orders[orderId] = updatedOrder;
}
```

### 变体 2：部分成交代币卡死（Plume）
```solidity
function swapForETH(uint256 amountIn) external {
    token.safeTransferFrom(msg.sender, address(this), amountIn);
    uint256 filled = dex.swap(amountIn);  // partial fill possible
    _refundExcessEth(amountIn - filled);  // BUG: refunds ETH only, not ERC20
}
```

### 变体 3：mint() 绕过 deposit() 具有的检查（MetaPool）
```solidity
function deposit(uint256 assets, address receiver) public override {
    shares = _deposit(assets, receiver);  // includes receipt validation
}
function mint(uint256 shares, address receiver) public override {
    assets = convertToAssets(shares);
    _mint(receiver, shares);  // MISSING: _deposit() validation → mints without receiving assets
}
```

### Grep 模式
```bash
grep -rn "function place_\|function create_\|function add_\|function open_" contracts/ -A5
grep -rn "function update_\|function modify_\|function cancel_" contracts/ -A5
grep -rn "safeApprove\b" contracts/    # safeApprove without zero-reset before
grep -rn "delete\b" contracts/ -B5 -A5  # delete before operation completes
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

---

## 4. 差一错误与边界条件
> 第 4 大 High —— 占 High 的 22%。单个字符改动。巨大影响。

### 根本原因
```solidity
// VeChain Stargate — post-exit reward drain:
function _claimableDelegationPeriods(address delegator) internal view returns (uint256) {
    if (endPeriod > nextClaimablePeriod) {  // BUG: should be >=
        return 0;  // exited users get nothing
    }
    return nextClaimablePeriod - lastClaimedPeriod;  // rewards for period AFTER exit
}
```

### 每次比较的心智测试
> 对每个 `if (A > B)`：“当 A == B 时会发生什么？” 这正确吗？

### 需要检查的 6 个边界位置
1. 周期/纪元边界：周期结束时 `>` vs `>=`
2. 基于时间的锁：`block.timestamp == deadline` 是锁定还是解锁？
3. 循环中断条件：`break` 使用 `>` 还是 `>=`
4. 数组索引边界：`i <= array.length`（应为 `i < array.length`）
5. 金额/余额边界：`>= amount` 是否允许恰好全额提取？
6. 取整/精度：是否有输入能产生本应非零的 0 输出？

### Grep 模式
```bash
# Boundaries in comparisons
grep -rn "Period\|Epoch\|Round\|Deadline\|period\|epoch\|deadline" contracts/ -A3 | grep "[<>][^=]"

# Loop breaks
grep -rn "\bbreak\b" contracts/ -B10

# Off-by-one in array access
grep -rn "\.length\s*-\s*1\|i\s*<=\s*.*\.length\b" contracts/
```

---

## 5. 预言机 / 价格操纵
> 占所有报告的 12%。最高的单笔赔付。Mango $117M，Curve $70M。

### 漏洞 A：缺少陈旧性检查（最常见）
```solidity
// VULNERABLE:
(, int256 price,,,) = priceFeed.latestRoundData();
return uint256(price);  // If Chainlink node goes down, stale price returned indefinitely

// CORRECT:
(, int256 price,, uint256 updatedAt,) = priceFeed.latestRoundData();
require(block.timestamp - updatedAt <= MAX_PRICE_AGE, "Stale price");
require(price > 0, "Invalid price");
```

### 漏洞 B：缺少置信区间（Pyth）
```solidity
// VULNERABLE:
PythStructs.Price memory p = pyth.getPriceUnsafe(priceFeed);
return p.price;  // ignores p.conf (confidence interval)

// CORRECT:
require(p.conf * 10 <= uint64(p.price), "Price too uncertain");
// conf > 10% of price = untrustworthy
```

### 漏洞 C：TWAP 过短（可被闪电贷操纵）
```solidity
// VULNERABLE: 60-second TWAP
uint32[] memory secondsAgos = new uint32[](2);
secondsAgos[0] = 60; secondsAgos[1] = 0;
// Flash loan can shift price for entire 60s window

// CORRECT: 1800s minimum TWAP (30 min)
```

### 漏洞 D：单一来源预言机
```solidity
// VULNERABLE: only Uniswap spot price
uint price = getUniswapSpotPrice(token);  // flash loan manipulatable

// CORRECT: Chainlink primary, Uniswap TWAP as fallback, require close agreement
```

### Grep 模式
```bash
# Missing staleness check
grep -rn "latestRoundData" contracts/ -A5 | grep -v "updatedAt\|timestamp"

# Pyth price usage — confidence interval checked?
grep -rn "getPriceUnsafe\|getPrice\b" contracts/ -A8 | grep -v "conf\|confidence"

# TWAP windows — short TWAP flag
grep -rn "secondsAgo\|TWAP\|cardinality" contracts/ -A5
```

---

## 6. ERC4626 金库攻击

### 汇率操纵（近乎空的金库）
```solidity
// VULNERABLE — first depositor attack:
// 1. Attacker deposits 1 wei → gets 1 share
// 2. Attacker donates large amount directly (transfer, not deposit)
// 3. Exchange rate: 1 share = (1 + donation) assets
// 4. Victim deposits → rounds down to 0 shares → free donation to attacker

// CORRECT: virtual shares (OpenZeppelin v4.9+)
function _decimalsOffset() internal view virtual override returns (uint8) {
    return 9;  // add 1e9 virtual shares + assets to prevent manipulation
}
```

### ERC4626 转账（转移份额但不转移质押/锁定记录）
```solidity
// VULNERABLE: shares transferred, but lock records stay with original owner
// → shares stuck, can't redeem → permanent freeze (Belong pattern)
function transfer(address to, uint256 amount) external override {
    _transfer(msg.sender, to, amount);  // moves shares
    // MISSING: transfer lock record from msg.sender to `to`
}
```

### Grep 模式
```bash
grep -rn "function transfer\|function transferFrom" contracts/ -A15
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

---

## 7. 重入
> 2016 年至今。CEI 模式可防止它。在 DeFi 中仍被发现。

### 变体
- **单函数**：攻击者在状态更新前重入同一函数
- **跨函数**：以过期状态重入同级函数
- **跨合约**：通过回调重入另一个协议
- **只读**：重入一个 view 函数，返回被攻击者使用的过期数据

### 根本原因模式
```solidity
// VULNERABLE (effects after interaction):
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    (bool success,) = msg.sender.call{value: amount}("");  // INTERACTION first
    require(success);
    balances[msg.sender] -= amount;  // EFFECT after → reentrancy window
}

// CORRECT (CEI — Checks, Effects, Interactions):
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);  // CHECK
    balances[msg.sender] -= amount;            // EFFECT
    (bool success,) = msg.sender.call{value: amount}("");  // INTERACTION last
    require(success);
}
```

### Grep 模式
```bash
# External calls before state updates
grep -rn "\.call{value\|safeTransfer\|transfer(" contracts/ -B10 | grep -v "require\|revert"

# Missing nonReentrant modifier on critical functions
grep -rn "function withdraw\|function redeem\|function claim" contracts/ -A2 | grep -v "nonReentrant"

# Storage slot for reentrancy guard
grep -rn "nonReentrant\|ReentrancyGuard\|_notEntered" contracts/
```

---

## 8. 闪电贷攻击

### 通过闪电贷操纵预言机
```solidity
// Attack flow:
// 1. Borrow $100M from Aave flash loan
// 2. Dump token in Uniswap pool → crash spot price
// 3. Protocol reads Uniswap spot → undercollateralized loans accepted
// 4. Borrow max against cheap collateral
// 5. Repay flash loan, keep profits
```

### 价格预言机合理性检查（要寻找什么）
```bash
grep -rn "getReserves\|getAmountsOut\|slot0\b" contracts/ -A5
# spot price from reserves = manipulatable with flash loan
# slot0 = Uniswap V3 spot price = manipulatable
```

---

## 9. 签名重放

### 缺少 Nonce
```solidity
// VULNERABLE:
function permit(address owner, address spender, uint256 value,
                uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    bytes32 hash = keccak256(abi.encodePacked(owner, spender, value, deadline));
    // MISSING: nonce not included → same signature usable multiple times
    require(ecrecover(hash, v, r, s) == owner);
}
```

### 缺少 Chain ID
```solidity
// VULNERABLE: signature valid on mainnet AND testnet AND all forks
bytes32 hash = keccak256(abi.encodePacked(params));
// MISSING: block.chainid not in hash → works on any chain
```

### Grep 模式
```bash
grep -rn "ecrecover\|ECDSA\.recover" contracts/ -B20
# Check: does the signed hash include nonce + chainId + contract address?

grep -rn "nonce\|_nonces\|nonces\[" contracts/
```

---

## 10. 代理 / 升级问题

### 存储冲突
```solidity
// Implementation and proxy share storage layout
// Proxy slot 0: _owner
// Implementation slot 0: _initialized
// → writing to _initialized overwrites _owner
```

### 未初始化的实现合约
```solidity
// If implementation can be initialized directly → anyone becomes owner of implementation
// Attack: call initialize() on implementation contract → call upgradeTo() → replace logic
```

### delegatecall 到用户可控地址
```solidity
function execute(address target, bytes calldata data) external onlyOwner {
    target.delegatecall(data);  // target is validated, but what if owner is compromised?
}
```

### Grep 模式
```bash
# UUPS initialization protection
grep -rn "function initialize\b\|_disableInitializers\|initializer" contracts/

# Delegate call
grep -rn "delegatecall\b" contracts/ -B3 -A5

# Storage layout — proxy uses EIP-1967 slots?
grep -rn "0x360894\|EIP1967\|_IMPLEMENTATION_SLOT" contracts/
```

---

## FOUNDRY POC 模板

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";
import "../src/VulnerableContract.sol";

contract ExploitTest is Test {
    VulnerableContract target;
    address attacker = makeAddr("attacker");
    address victim = makeAddr("victim");

    function setUp() public {
        // Fork mainnet at specific block
        vm.createSelectFork("mainnet", BLOCK_NUMBER);

        // Deploy or load target
        target = VulnerableContract(TARGET_ADDRESS);

        // Fund accounts
        deal(address(token), attacker, INITIAL_BALANCE);
        deal(address(token), victim, VICTIM_BALANCE);
    }

    function test_exploit() public {
        console.log("Attacker balance before:", token.balanceOf(attacker));

        vm.startPrank(attacker);

        // Step 1: Setup conditions
        // Step 2: Execute exploit
        // Step 3: Verify impact

        vm.stopPrank();

        console.log("Attacker balance after:", token.balanceOf(attacker));
        assertGt(token.balanceOf(attacker), INITIAL_BALANCE, "Exploit failed");
    }
}
```

### 关键 Foundry Cheatcodes
```solidity
vm.prank(address)           // next call from address
vm.startPrank(address)      // all calls from address until stopPrank()
vm.deal(address, amount)    // set ETH balance
deal(token, address, amount) // set ERC20 balance
vm.warp(timestamp)          // set block.timestamp
vm.roll(blockNumber)        // set block.number
vm.createSelectFork("mainnet", blockNumber)  // fork mainnet
vm.expectRevert(bytes)      // next call should revert
vm.label(address, "name")   // label for trace output
vm.assume(condition)        // fuzz: discard inputs where false
```

### 运行测试
```bash
# Run specific test
forge test --match-test test_exploit -vvvv

# Run with fork
forge test --match-test test_exploit -vvvv --fork-url $MAINNET_RPC

# Gas report
forge test --gas-report

# Coverage
forge coverage --report summary
```

---

## 相关技能与利用链

- **`meme-coin-audit`** —— 当目标是 meme 币 / SPL 代币而非 DeFi 协议时。工作流原语：深入前的终止信号不同 —— 本技能的“TVL < $500K 跳过”不适用于 meme 币，在那种场景下地毯检查（铸造权限、冻结权限、LP 锁定）就是审计的全部；改为路由到 `meme-coin-audit`。
- **`triage-validation`** —— 当合约发现项准备提交到 Immunefi 时。工作流原语：Immunefi 有其自己的报告格式，但 `triage-validation` 的影响验证、端到端链条纪律仍然适用；在提交前对照 Foundry PoC 运行 7Q 闸门。
- **`report-writing`** —— 在撰写 Immunefi 报告正文时。工作流原语：`report-writing` 的 Immunefi 模板（包含 Foundry PoC、根本原因代码片段、量化的经济影响）是本技能发现项所填入的正文骨架。
- **`offensive-osint`** —— 在审计协议的链下攻击面（前端、管理 API、RPC 网关）时。工作流原语：链上审计是本技能的职责；协议的任何 web2 组件（web 前端、管理面板、索引器 API）路由到 `offensive-osint` 进行侦察。
- **`bb-methodology`** —— 在决定是否深入时。工作流原语：`bb-methodology` 的 PART 0 确认评估项目类型（web3 漏洞赏金 / 私有审计 / 智能合约审查）；本技能的深入前终止信号替代该评估类型的标准评分标准。

---

## 操作者笔记（Claude-BugHunter）

> 在随附基础内容之上，基于评估项目经验与 2026 年特定情况新增的内容。
> 来自真实授权评估项目的经验 + 本仓库 31+ 技能领域实时测试的
> 第 2 阶段验证。上游内容覆盖 WHAT；
> 本层覆盖 WHEN-IT-WORKS-vs-WHEN-IT-DOESN'T。

### 2026 年仍在获赏的漏洞类别

闪电贷攻击在 Immunefi 上仍位居赔付最高之列（2024-2026 年按赏金计前 5）。这一经济原语 —— 借入 $50M、操纵价格预言机、抽干资金池、还款 —— 反复出现，因为新协议持续带着在闪电贷失衡下不成立的可组合性假设上线。

重入仍然在获赏，因为新协议持续带着 ERC-777 / 钩子 / 回调上线。不要以为这个类别已经消亡 —— 2023-2025 年获赏语料库中包含 40+ 个针对 Checks-Effects-Interactions 之后代码库的重入漏洞（跨函数重入、通过状态处理中途被调用的 view 函数实现的只读重入）。

预言机操纵：仍赔付丰厚但难度更高。现在大多数项目使用 Chainlink 价格源；攻击目标是大多数项目同时使用的次级预言机（来自低流动性 Uniswap V2 交易对的 TWAP、协议自身的内部预言机、过期的回退路径）。审计故障转移链，而不只是主价格源。

### 自内置内容编写以来的新变化

- **EIP-1153（瞬态存储）** —— 2024 年引入。新的重入类别：在同一交易内缓存的瞬态存储读取可能与持久化存储不同步。审计任何 `tload`/`tstore` 用法，查找外部调用后的读取。
- **EIP-7702（2025 年 Pectra 硬分叉）** —— 增加了 EOA 到智能账户的升级。通过重新委托产生类 ATO 原语：签名一次的 EOA 可以委托给攻击者控制的合约，然后跨委托重放签名。
- **账户抽象（ERC-4337 bundler）** —— paymaster 赞助滥用和 bundler 滋扰。未强制严格发送者白名单的 paymaster 合约会在首次调用时被抽干。
- **ZK-rollup 桥漏洞** —— 跨 rollup 的证明重放、链下证明者被攻陷、排序器审查导致强制纳入边界情况。
- **LST/LRT 脱锚动态** —— 假定在损失条件下仍保持 1:1 锚定的流动性质押和流动性再质押代币；预言机假定锚定，市场反映脱锚，清算逻辑崩溃。

### 2026 年的工具栈

Foundry 仍是测试框架。`forge test --gas-report --debug` 用于不变量测试；`forge fuzz` 用于基于属性的测试；`forge inspect` 用于存储布局审计。Slither + Echidna 用于静态 + 模糊测试。Mythril 用于较小合约的符号执行。tenderly.co 用于分叉 + 模拟（针对主网状态复现攻击的最佳用户体验）。

对于 Solana：anchor 框架、sealevel-attacks 语料库（anchor 维护者精心挑选的 PoC）、soteria-sec / sec3 扫描器。对于 Move（Aptos、Sui）：move-prover、aptos-cli `aptos move test`。

对于跨链：hyperlane 和 LayerZero 各自有审计工具仓库；桥漏洞需要模拟两端，而不只是一端。

### 深入前终止信号的重要性

除非赏金下限很高，否则 TVL 低于 $500K 不值得投入审计时间。审计公司已经覆盖过 = 低投入产出比，除非你能找到他们遗漏的东西 —— 查看审计报告的范围排除章节，看看他们明确没有审计什么（预言机、治理、链下组件、前端、管理路径）。

多签签名者 > 5 + 时间锁 > 48h = 低卷款跑路风险；如果你的发现项需要团队作恶假设，那它就是低影响且按 Immunefi 的“中心化风险”排除条款很可能属于范围外。阅读项目简介 —— 大多数 Immunefi 项目会明确降级或拒绝假定管理员恶意的发现项。

### 报告纪律

Immunefi 要求 Foundry PoC。没有 PoC 的提交会被自动拒绝。带有需要手动设置（“先部署这个，再调用那个”）的 PoC 的提交通常会被降级 —— PoC 应当是单次 `forge test` 调用即可证明影响，并对被抽干的余额 / 铸造的代币 / 损坏的状态显式使用 `assertEq`。

严重性声明必须完全使用 Immunefi 的严重性矩阵；不要自创严重性。该矩阵以占 TVL 的直接经济损失百分比为门槛 —— 对 $500K 协议的 critical 与对 $500M 协议的 critical 赔付不同。在声称 Critical 之前阅读项目特定的严重性分配。
