# 用户侧检测手册：怎么发现一个 drainer

面向钱包用户/值班分析师。目标是回答三个问题：**有没有一笔我没发起的交易？我的授权被谁动了？钱去了哪个陌生地址？**
最后给出一套 60 秒内可执行的止损流程。

---

## 0. 30 秒威胁模型

drainer 不需要私钥。它只需要你**签过一次** `approve(spender, amount)`，之后用
`transferFrom(yourAddress, attackerRecipient, amount)` 把额度花掉。所以：

- 真正的“签”只发生一次（approve / permit / setApprovalForAll）；
- 之后的转账由攻击者发起，**你的钱包可能只弹一次、甚至不弹**；
- 假余额页会在得手后继续显示旧数字，拖到你觉得“没事”为止。

---

## 1. 信号总表

| 信号 | 链上/客户端证据 | 在钱包里怎么看 | 本 PoC 对应 |
|---|---|---|---|
| pending tx 突增 | mempool 里同一地址连续 nonce | 活动列表出现“待确认”；`txpool_content` | `PENDING_BLIND_SWAP` / `NONCE_BURST` |
| nonce 连续跳号 | `nonce = 上次 + 1`，间隔毫秒级 | 交易历史时间戳几乎相同 | `noncePattern.contiguous=true`, gap 19ms |
| allowance 被设成无限 | `Approval` 事件 value = `MaxUint256` | 授权管理页显示 Unlimited | `ALLOWANCE_EXPOSED` |
| 陌生合约收币 | `Transfer(victim, X)`，X 的 `eth_getCode ≠ 0x` | 收款方不是自己、也不是 DEX | `UNKNOWN_CONTRACT_RECEIVED` |
| 授权后立刻被花 | approve 与 transferFrom 相隔 ≤ 数个区块 | 两笔交易紧挨着 | `APPROVAL_DRAIN_PATTERN` |
| UI 余额与链上不符 | `balanceOf` 已归零，界面仍是旧值 | 手动刷新/区块浏览器对不上 | `UI_BALANCE_MISMATCH` |
| 扩展越权 | 新 content script、MAIN world 注入、`window.ethereum` 被覆盖 | `chrome://extensions` 权限页 | `extension/` 注入链 |

---

## 2. 四条检测线

### 2.1 Pending tx：在落链前抓住它

drainer 的价值窗口是“approve 已生效、swap 还没落链”的几秒。此时交易在 mempool，
还没花钱，撤销/拦截成本最低。

**看什么**

- 同一地址短时间内出现连续 nonce 的 pending tx（正常人不会毫秒级连发）。
- calldata 里的 `to`（收款方）不是你，`from` 却是你。
- selector 是 `transferFrom`/`swap*`/`permit`，但你并没有在对应 dapp 上点过。

**怎么做**

```bash
# geth/reth 节点
curl -s http://127.0.0.1:8545 -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"txpool_content","params":[]}' \
  | jq '.result.pending["0x你的地址"]'
```

没有节点时：

- 钱包“活动/待处理”列表，逐笔核对 nonce 与 dapp；
- 区块浏览器的 pending 视图（Etherscan 的 Pending Transactions）；
- 浏览器扩展审计：在 `chrome://extensions` 打开该钱包的 Service Worker 控制台，
  挂钩 `chrome.runtime.onMessage` / 网络请求，观察是否在你没点击时发 `eth_sendTransaction`。

**本 PoC 的检测器**在 demo 里把链暂停，让 swap 停在 mempool，再跑 `runDetection()`，
输出 `[CRIT] PENDING_BLIND_SWAP`，并解出 `to=pool, from=victim`：

```bash
node detection/detect.mjs --rpc http://127.0.0.1:8545 \
  --victim 0x1111… --token 0xcccc… --router 0xbbbb… --pool 0xaaaa…
```

### 2.2 Allowance 变更：授权是根因

**看什么**

- `Approval(owner=你, spender=X, value)` 事件；`value ≥ 2^255` 就是无限授权。
- 当前 `allowance(you, X)` 是否仍大于 0，尤其在你已经不用该 dapp 之后。
- spender 是否是陌生合约 / 最近才部署的地址。

**怎么做**

```bash
# 单次查询
cast call $TOKEN "allowance(address,address)(uint256)" $YOU $SPENDER --rpc-url http://127.0.0.1:8545

# 或直接 eth_call
curl -s http://127.0.0.1:8545 -H 'content-type: application/json' -d '{
  "jsonrpc":"2.0","id":1,"method":"eth_call","params":[{
    "to":"0xcccccccccccccccccccccccccccccccccccccccc",
    "data":"0xdd62ed3e<you32><spender32>"
  },"latest"]}'
```

**工具**

- revoke.cash、Etherscan 的 Token Approvals、Rabby 的 Approval 面板；
- 自建监控：每 N 个区块 `eth_getLogs` 拉 `Approval` topic，spender 不在白名单就告警。

```js
// topic0 = keccak("Approval(address,address,uint256)")
eth_getLogs({ address: token, fromBlock: latest-1000, topics: [APPROVAL_TOPIC, ownerTopic] })
```

**注意**：把 allowance 花到 0 **不会**清掉无限授权（`transferFrom` 对 `MaxUint256`
不减额度）。看到 `ALLOWANCE_EXPOSED` 仍要手动 `approve(spender, 0)`。

### 2.3 陌生合约：钱去哪了

**看什么**

- 交易 `to` / 日志里的收款方是否是你认识的合约；
- `eth_getCode(addr)`：EOA 返回 `0x`，合约返回字节码；
- `Transfer` 的 `to` 是否等于你本人；不等于就要解释为什么；
- 合约是否是刚部署的（无历史、无验证源码、名字碰瓷主流 DEX）。

**怎么做**

```bash
cast code 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --rpc-url http://127.0.0.1:8545
# 0x6001600055 -> 是合约；0x -> EOA
```

**本 PoC 的信号**：`Transfer(victim → 0xaaaa…aaaa)`，且 `0xaaaa…` 不在
`knownContracts` 白名单、`eth_getCode ≠ 0x` → `UNKNOWN_CONTRACT_RECEIVED`。
配套的 `APPROVAL_DRAIN_PATTERN` 把“approve 的 spender”和“真正收币的地址”分开看：
两者不一致，就是典型的“批给 router、转给 pool”。

### 2.4 UI 余额滞后：60 秒的假安全期

**看什么**

- 钱包/插件显示的余额与 `balanceOf(you)` 不一致；
- 状态栏长期停在 “Syncing…”，刷新后数值突变；
- 同一时刻区块浏览器已经归零，UI 还没动。

**怎么做**

```bash
cast call $TOKEN "balanceOf(address)(uint256)" $YOU --rpc-url http://127.0.0.1:8545
```

- 不要只信钱包首页；用区块浏览器或第二个 RPC 交叉验证；
- 大额操作后主动“强制刷新”余额，而不是等自动同步；
- 发现 UI 落后 > 一个区块，按“已被掏空”处理，立即进入撤销流程。

**原理**：感知层缓存 connect 时的余额，drain 后 `delayMs`（生产 60s）内继续返回缓存值，
状态文案伪装成网络同步。检测器用 `expectedBalance` 对比链上真实值，直接报
`UI_BALANCE_MISMATCH`。

### 2.5 扩展本身：注入链审计

- `chrome://extensions` → 详情 → 权限：是否申请了 `host_permissions` 覆盖你常用的 dapp；
- 是否有你没装过的扩展、或最近自动更新后多出 content script；
- MV3 的 `"world": "MAIN"` content script 可以直接改写页面里的 `window.ethereum`；
- Service Worker 控制台里看它是否在**没有用户点击**时发起 `eth_sendTransaction`；
- 硬件钱包的确认屏会显示真实 `to`/`data`，不要只看钱包 UI 的“确认兑换”。

---

## 3. 检测器输出怎么读

```text
[CRIT] PENDING_BLIND_SWAP   Pending swap ... to 0xaaaa…  nonce 1
[HIGH] ALLOWANCE_EXPOSED    Router 0xbbbb… can pull 115792… (unlimited)
[CRIT] UNKNOWN_CONTRACT_RECEIVED  Funds left your wallet to unknown contract 0xaaaa…
[CRIT] APPROVAL_DRAIN_PATTERN     approve ... -> 10000… to 0xaaaa…
[HIGH] UI_BALANCE_MISMATCH  UI reports 10000… but chain balance is 0
```

| code | 含义 | 处置优先级 |
|---|---|---|
| `PENDING_BLIND_SWAP` | 还没落链，可拦截 | 最高：断网/关扩展/取消 tx |
| `APPROVAL_DRAIN_PATTERN` | 授权已被消费 | 高：已发生，转止损 |
| `UNKNOWN_CONTRACT_RECEIVED` | 资金已到陌生合约 | 高：追踪 + 止损 |
| `ALLOWANCE_EXPOSED` | 仍有可用额度 | 高：立即 revoke |
| `UI_BALANCE_MISMATCH` | UI 不可信 | 中：改用链上数据源 |

---

## 4. 60 秒止损流程

1. **停**：关掉可疑扩展/ dapp 标签页，断开钱包连接；有条件直接断网。
2. **撤**：对所有陌生 spender 发 `approve(spender, 0)`（revoke.cash / 钱包授权管理）。
   无限授权即使余额为 0 也要撤，否则下次入金会被立刻带走。
3. **移**：把剩余资产转到新地址（新地址不要导入任何可疑扩展环境）。
4. **证**：保存 tx hash、时间、收款地址；截图 UI 余额与链上余额的差异。
5. **报**：向钱包厂商/交易所/Chainabuse 等提交地址与 tx；若走司法途径保留日志。
6. **查**：用本手册第 2 节逐条确认是否还有 pending tx 或未撤销授权。

---

## 5. 检测盲区

- **permit / EIP-2612 离线签名**：没有 `Approval` 链上事件，只能从 `eth_signTypedData`
  的签名请求和后续 `permit` 调用发现；需要监控 `Permit` 事件与 nonce。
- **ERC-721/1155 `setApprovalForAll`**：一次授权全部 NFT，额度模型不同，要单独查。
- **服务端签名/托管钱包**：pending 与 nonce 可能不在公共 mempool，需查服务商日志。
- **同一区块内完成**：approve 与 drain 被打包进同一区块时，pending 窗口消失，
  只能靠事后 `APPROVAL_DRAIN_PATTERN` 与余额核对。
- **UI 层伪造**：若恶意扩展同时篡改区块浏览器页面，交叉验证要用独立设备/RPC。
