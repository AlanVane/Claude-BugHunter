---
name: token-scan
description: "Meme coin and token security scan — checks for rug pull vectors (hidden mint, honeypot, fee manipulation, LP lock bypass, authority retention, bonding curve exploits, fake renounce, sandwich amplification). Manual 8-class grep audit (with an optional automated scanner if present). Usage: /token-scan <contract_path_or_dir> [--chain solana]"
---

> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[commands/token-scan.md](../../../commands/token-scan.md)

# /token-scan

面向 meme coin 和代币合约的快速 rug pull 检测。覆盖 EVM（Solidity）和 Solana（Rust/Anchor）。

## 用法

```
/token-scan contracts/Token.sol                          # Single EVM contract
/token-scan src/ --recursive                             # Scan entire directory
/token-scan programs/token/ --chain solana --recursive   # Solana program
/token-scan contracts/Token.sol --output findings/report.md  # Save report
```

## 步骤 0：快速致命信号

在扫描代码之前，先检查：

```
[ ] Contract is verified (source code available)?
[ ] Deployer has no rug history?
[ ] Token has been trading > 1 hour?
[ ] Liquidity > $5K?
[ ] Not a proxy with retained admin?
```

如果任何一项回答为 NO → 标记并极其谨慎地继续。

## 步骤 1：可选的自动化扫描器

> **可选加速器 —— 默认未捆绑。** 如果你在 PATH 上有本地
> `token_scanner.py`（或任何 rug 向量扫描器），先运行它以获得快速的
> 风险评分。如果没有，**直接跳到步骤 2** —— 下面的手动 8 类 grep
> 审计才是真正的、自包含的检查，不需要任何额外工具。

```bash
# If present:
python3 tools/token_scanner.py <contract_path>            # EVM
python3 tools/token_scanner.py <program_dir> --chain solana --recursive  # Solana
```

手动审计（步骤 2-9）通过 grep 覆盖了全部 8 个漏洞类别，单靠它本身就足够。

## 步骤 2：隐藏铸造检查

```bash
grep -rn "function mint\|_mint(\|_balances\[.*\] +=" src/ --include="*.sol" | grep -v "test\|lib"
grep -rn "delegatecall" src/ --include="*.sol"
# Solana:
grep -rn "MintTo\|mint_to\|mint_authority" src/ --include="*.rs"
```

重点查找：没有 MAX_SUPPLY 上限的铸造、直接修改余额、对未知目标的 delegatecall。

## 步骤 3：蜜罐检查

```bash
grep -rn "blacklist\|isBlacklisted\|_bots\|maxTxAmount\|approve.*override" src/ --include="*.sol"
# Solana:
grep -rn "freeze_authority\|transfer_hook\|permanent_delegate" src/ --include="*.rs"
```

重点查找：blacklist 映射、没有最小边界的 max tx 设置函数、不调用 super 的 approve 覆写。

## 步骤 4：手续费操纵检查

```bash
grep -rn "setFee\|setSellFee\|_taxFee\|_sellFee" src/ --include="*.sol"
grep -rn "function set.*Fee" -A5 src/ --include="*.sol" | grep -v "require\|MAX"
```

重点查找：没有上限的手续费设置函数、对 owner 的费用豁免。

## 步骤 5：LP 抽干检查

```bash
grep -rn "migrateLP\|emergencyWithdraw\|\.sync()\|setPair\|setRouter" src/ --include="*.sol"
grep -rn "addLiquidityETH" -A5 src/ --include="*.sol" | grep "owner\|msg.sender"
```

重点查找：LP 迁移函数、紧急提取、自动把 LP 发送到 owner 钱包。

## 步骤 6：联合曲线检查

```bash
grep -rn "virtualReserve\|setCurve\|graduate\|bonding_curve" src/ --include="*.sol" --include="*.rs"
```

重点查找：可变的曲线参数、可被操纵的毕业阈值。

## 步骤 7：权限检查（Solana）

```bash
grep -rn "mint_authority\|freeze_authority\|update_authority\|close_authority" src/ --include="*.rs"
grep -rn "set_authority.*None" src/ --include="*.rs"
grep -rn "upgrade_authority" src/ --include="*.rs"
```

重点查找：应设为 None 却仍保留的权限、可升级的程序。

## 步骤 8：虚假放弃权限检查

```bash
grep -rn "renounceOwnership.*override" src/ --include="*.sol"
grep -rn "_shadowAdmin\|_backupOwner" src/ --include="*.sol"
```

重点查找：没有实际转移的覆写 renounce、次级管理员角色。

## 步骤 9：三明治放大检查

```bash
grep -rn "swapExactTokensForETH" -A5 src/ --include="*.sol" | grep "0,"
grep -rn "swapThreshold\|_rebase\|reflect()" src/ --include="*.sol"
```

重点查找：amountOutMin=0 的自动 swap、每次转账都 rebase。

## 输出

将审计结果（无论是通过手动步骤还是可选扫描器得出）汇总为：

- **风险评分**（0-100），基于发现项的严重性
- **结论**（CLEAN / LOW RISK / MEDIUM RISK / HIGH RISK / CRITICAL RISK）
- **逐条发现项**，包含 file:line、代码片段和建议

## 后续操作

- 如果发现 CRITICAL 级别问题 → **不要交互**。如果在 Immunefi/Code4rena 上则提交报告。
- 如果发现 HIGH 级别问题 → 人工深入审查。可能是刻意设计。检查部署者历史。
- 如果发现 MEDIUM 级别问题 → 标记以便关注。很可能不是 rug，但值得监控。
- 如果为 CLEAN → 代币通过自动化检查。仍需手动验证链上状态。

## 5 分钟规则

如果你已经扫描 5 分钟，在全部 8 个类别 + 自动化扫描中都没有发现危险信号 → 该代币很可能是干净的。继续下一步。不要凭空寻找幽灵漏洞。
