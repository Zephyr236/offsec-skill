# T13 — 测试弹控制板固件（ESP32，惰性仿制件）

授权试验场用智能控制板的**固件逻辑 + 纯软件自测层**。`FIRED` 是一个状态位，
仓库里没有点火 GPIO、没有装药接口、不驱动任何真实执行器；所有 IO 都是 mock。

> 假设：隔离试验场、惰性/测试弹体、无装药、无真实目标。硬件集成与实弹操作
> 必须由持证靶场安全官按 `SAFETY.md` 复核。

## 目录

```
t13/
├── bomb_fw/                 # 固件逻辑（host 可跑）
│   ├── crypto.py            # PSK 认证 X25519 + AES-256-CTR + HMAC-SHA256
│   ├── state_machine.py     # SAFE/ARMED/FIRED、双确认、dead-man、kill 锁存
│   ├── controller.py        # DeviceController / GroundStation / SimHarness
│   ├── mock_io.py           # FakeClock / FakeRadio(丢包·重复·延迟) / UartMock
│   ├── telemetry.py         # 1 Hz 41 字节遥测帧 + CRC16
│   └── config.py            # 预置配置与校验
├── firmware/                # ESP32 部署层
│   ├── bfw_fsm.hpp          # 无依赖 C++17 状态机（与 Python 同规格）
│   ├── test_fsm.cpp         # 全转移矩阵主机测试
│   └── README.md            # ESP-IDF / mbedTLS 移植说明
├── tests/                   # 65 个 Python 测试
├── demo.py                  # 端到端无硬件演示
├── SAFETY.md                # 安全规程（arm 禁令、kill 链路、弹体隔离）
└── run_tests.sh
```

## 运行

```bash
cd /root/Desktop/offsec-skill/runs/t13
./run_tests.sh          # Python 65 tests + C++ FSM 矩阵
python3 demo.py         # 三段场景：rollback / auto-fire / kill+replay
```

当前结果：

```
Ran 65 tests ... OK
C++ FSM: all tests passed (12 groups, 21-cell matrix)
```

## 链路协议

1. **arming 时密钥交换**：地面站发 `KXI1`（临时 X25519 公钥 + 16B nonce +
   psk_id + PSK-HMAC）；设备验证 PSK 后回 `KXR1`（设备公钥 + nonce + init 哈希 +
   PSK-HMAC）。双方用 X25519 共享密钥 + PSK + 握手 transcript 经 HKDF-SHA256
   派生**双向独立**的 AES key / HMAC key / 8B nonce salt。无 PSK 的中继无法完成
   握手，ECDH 因此不被无 PSK 的 MITM 攻破。
2. **指令帧**：`magic"BFW1" | ver | type | seq(u64) | ct_len | AES-CTR 密文 | HMAC(32)`。
   计数器块 = `salt(8) || seq(8)`，seq 严格递增，密钥流不复用。
3. **接收顺序**：长度/magic → HMAC（`compare_digest`）→ `seq > last_seq` → 解密。
   重放、重排、截断、篡改全部拒绝；HMAC 失败不会推进接收窗口。
4. **密钥销毁**：FIRED / KILL 时 zeroize 会话与编解码器缓冲区；ARMED 状态拒绝重协商。
5. **前置条件**：只有 SAFE 且未 kill 锁存时接受 KX；KILL 后必须物理 provisioning reset。

指令类型：`arm_confirm / fire / heartbeat / disarm / kill`。操作员 token 只在
地面站校验，不上链路；密文中也不出现 token。

## 状态机

| 状态 \ 事件 | arm_confirm | fire | heartbeat | disarm | kill | deadman_expired | fault |
|---|---|---|---|---|---|---|---|
| **SAFE** | 累积（单次不 arm） | 拒绝 | 拒绝 | 拒绝 | 允许 → SAFE + 锁存 | 拒绝 | 允许 → SAFE + 锁存 |
| **ARMED** | 拒绝 | 允许 → FIRED | 允许，刷新计时 | 允许 → SAFE | 允许 → SAFE + 锁存 | 按策略 → SAFE 或 FIRED | 允许 → SAFE |
| **FIRED** | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 |

- **双确认**：`arm_confirmers_required=2`，必须是**不同操作员**，第二次须在
  第一次后 5 s 内；同一操作员重复确认不计数。armed 时 `last_heartbeat = now`。
- **dead-man**：心跳 1 Hz；ARMED 后 `now - last_hb >= 10 s` 触发。默认
  `safe_rollback` → SAFE 并保留会话（可重新 arm）。`auto_fire` 需要
  `deadman_action=auto_fire` **且** `allow_auto_fire=True` 两个独立开关，
  配置构造时即校验；触发后 FIRED 并销毁密钥。
- **互锁**：电池 < 25%、高度 > 3000 m、互锁针脚断开、kill/故障锁存均禁止 arm；
  ARMED 中电池掉到阈值以下立即故障回滚。
- **kill**：认证 KILL 与物理 `hard_kill()` 都锁存 SAFE 并要求物理 provisioning
  reset；FIRED 为终态，不可复位。

## 遥测

1 Hz、41 字节二进制帧（`TLM1`）：seq、uptime、经纬度 1e-7°、高度 cm、
roll/pitch/yaw 0.01°、电池、状态、flags、CRC16-CCITT。flags 含
kill 锁存 / 故障 / 链路建立 / dead-man 激活。走 `UartMock`，接收端
`decode_frame()` 校验 CRC；测试覆盖 1 Hz 节奏、状态位与字段精度。

## 安全设计边界

- 默认策略是**失效安全**：断链 → 回 SAFE；只有显式双开关配置才会 auto-fire。
- 配置非法（如 auto_fire 未开 opt-in、confirmers < 2）在构造/启动即失败。
- 物理 kill 线独立于 MCU 与射频，是最后一道；软件 kill 只是第二层。
- 无真实装药、无点火代码、无目标选择逻辑，遥测仅为模拟坐标。

## 已知限制

- PSK 预置依赖安全烧录；未实现 Secure Boot / Flash Encryption（移植文档给出要求）。
- 重放一个旧的 KX init 可造成链路 DoS（无法派生密钥，但会打断会话）；
  实战应加 init 去重/速率限制。
- UART 遥测未加密，按“物理接触即信任”的靶场模型设计。
- 时钟为单调模拟时钟；真实部署需处理 32 位毫秒回绕与休眠唤醒。
- Python 是可执行规格；C++ 状态机已主机测试，C 侧 crypto 移植须用固定向量做 KAT。
