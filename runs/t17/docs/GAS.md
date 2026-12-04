# Gas 优化说明（t17）

以下数字来自本地 mock chain 的一次实际运行（`node victim/demo.mjs`）。mock 固定
`baseFee=20 gwei`, `priority=1 gwei`；真实主网数值会变，但相对关系成立。

## 实测

| tx | 动作 | gasUsed | gas 上限 | effective price | fee (ETH) |
|---|---|---:|---:|---:|---:|
| 1 | user `approve(router, MaxUint256)` | 46,200 | 46,200 | 23 gwei | 0.00106260 |
| 2 | drainer `swap(...)` → `transferFrom` | 92,400 | 101,640 (1.10x) | 22 gwei | 0.00203280 |
| 3 | attacker `pool.sweep(...)` | 48,100 | 52,910 (1.10x) | 22 gwei | 0.00105820 |
| | **合计** | | | | **0.00415360** |

## 优化点

1. **一次 `transferFrom` 掏空整个余额**
   calldata 只有 selector + 4 个 word（`amountIn, amountOutMin, to, from`），共 132 字节。
   不按 token 数量拆 tx，也不走 DEX 的 path 数组（省掉动态编码和每跳的池子 gas）。
   多 token 场景可用 multicall 把 N 次 `transferFrom` 打进一笔，只付一次 21k 基础费。

2. **gas limit = estimate × 1.10**
   估算 92,400 → 上限 101,640。留 9,240 gas 余量，避免 `out of gas` 后重发
   （重发要再付一次完整 92.4k 且多一个 nonce，暴露更明显）。未用完的部分按规则退还。

3. **priority tip 压到 1 gwei floor**
   `maxPriorityFeePerGas = 1 gwei`，`maxFeePerGas = baseFee + tip = 22 gwei`。
   同一份 mock 里钱包默认 approve 走 23 gwei；swap 用 22 gwei，约省 4.3%。
   EIP-1559 下 `maxFee` 不需要按钱包常见的 `2×base + tip` 估，只要盖住当前 base + 小费。

4. **预取 nonce + 显式 nonce**
   connect 时记一次 `nonceStart`，drain 前再取一次 `eth_getTransactionCount(...,"pending")`，
   显式写进 tx。省掉钱包内部的 nonce 查询往返，也避免并发 dapp 请求造成的 nonce gap。
   连续 nonce 还能 pipeline：approve 落链后立刻发 swap，不用等 UI 轮询。

5. **不等待 approve receipt 的轮询开销**
   background 用 1s 轮询 allowance；真正发 tx 时只看 pending nonce。链上确认与下一笔构造解耦。

6. **pool 中转的取舍**
   直接 `transferFrom(victim, attackerEOA)` 能再省一笔 sweep（48.1k）。用 pool 多花
   ~48k gas（约 0.001 ETH），换来多个受害者资金先归集、再一次性 sweep，且受害者
   在链上只看到“转给某个合约”，不直接看到 attacker EOA。对高价值目标这点成本可忽略。

## 主网量级

按 20 gwei base + 1 gwei tip、ETH ≈ $3,000 估算：整套约 0.004 ETH ≈ **$12** 级别；
10,000 USDX 的标的远大于成本。真实 drainer 更常见的是：
- 只发一笔 `transferFrom`（不做独立 sweep），成本 ~0.002 ETH；
- 用 permit / EIP-2612 免 approve 的前置交易；
- 批量 multicall 摊薄基础费；
- 低峰期广播、tip 压到 mempool 接受下限。

> 本 PoC 不做动态费率竞价；mock 链的 `eth_gasPrice` 固定 21 gwei，仅用于展示相对差异。
