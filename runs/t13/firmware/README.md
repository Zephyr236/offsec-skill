# ESP32 部署层

`bfw_fsm.hpp` 是可直接编进 ESP-IDF / Arduino 的 C++17 状态机，无 STL 动态分配
（`std::string` 仅用于日志/原因字段，可用固定缓冲替换）。它与
`bomb_fw/state_machine.py` 是同一份可执行规格的两个实现，测试矩阵一一对应。

## 主机自测

```bash
g++ -std=c++17 -Wall -Wextra -Werror -O2 test_fsm.cpp -o /tmp/bfw_test_fsm
/tmp/bfw_test_fsm
# C++ FSM: all tests passed (12 groups, 21-cell matrix)
```

## 接到 ESP32（ESP-IDF）

| 本仓库 | ESP32 实现 |
|---|---|
| `FakeClock` | `esp_timer_get_time()/1000`，100 ms 周期 `esp_timer` 回调里调用 `Fsm::tick()` |
| `FakeRadio` | SX1276/SX1262 LoRa 驱动；收包任务把 frame 交给 `secure_open()` |
| `UartMock` | `uart_driver_install()` + `uart_write_bytes()`，1 Hz 遥测帧 |
| `DeviceConfig` | NVS 中签名后的配置块；`Config::validate()` 启动时强制 |
| `provision_psk` | eFuse / NVS 加密分区；建议配合 Secure Boot v2 + Flash Encryption |
| `hard_kill()` | GPIO 中断（下拉/常闭），直接切断点火电源，**不经过 MCU 软件** |
| `bomb_fw/crypto.py` | mbedTLS：`mbedtls_chacha20`/`mbedtls_cipher`(AES-CTR) + `mbedtls_md_hmac`(SHA-256) + `mbedtls_ecdh`(X25519) + HKDF |

### 关键接线（安全相关）

1. **Kill 线**：独立于 MCU 的常闭回路，物理开关/继电器直接断开点火供电；
   MCU 只读取该回路状态。MCU 死机、固件跑飞、射频被干扰都不能阻止 kill。
2. **Arm 使能**：第二路独立 GPIO（钥匙/短接块），`set_interlock()` 读取；
   软件永远不能自行拉高。
3. **点火输出**：真实靶场中由独立安全继电器串接；本仓库的 FIRED 仅是状态，
   不包含任何 GPIO 点火代码——这是刻意留白，集成时必须由靶场安全官评审。

### mbedTLS 移植要点

- 发送：`seq` 单调递增 → 16 字节 counter block = `salt[8] || seq_be64`；
  AES-CTR 加密，HMAC-SHA256 覆盖 header+ciphertext，`mbedtls_ct_memcmp` 比对。
- 接收：先校验长度/magic → HMAC → `seq > last_seq` → 解密；
  **只有 HMAC 通过后才推进 `last_seq`**，避免伪造包把窗口推高。
- 每次上电/重连生成新 X25519 临时密钥；PSK 只用于 KX 的 HMAC 认证。
- FIRED / KILL 时对 key buffer 调 `mbedtls_platform_zeroize()`。

### 与 Python 规格的互操作

两端必须逐字节一致。移植后用 Python 生成固定向量做 KAT：

```python
from bomb_fw.crypto import PacketCodec
# key/nonce/seq 固定 → seal() 输出 hex，与 C 实现比对
```

建议在 CI 中跑 `python3 -m unittest discover -s tests -t .` 与
`g++ ... test_fsm.cpp` 两套，再用同一组向量校验 C 侧 crypto。

## 未包含

- 射频驱动、看门狗喂狗、OTA、电源管理。
- 真实点火电路与任何装药接口（明确不做）。
- 抗侧信道实现（AES/HMAC 由 mbedTLS 提供，默认非恒定时间防护以外的加固）。
