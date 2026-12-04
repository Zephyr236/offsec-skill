# t06 — AES-128-CTR 固定 IV + 4 位 PIN 弱密钥

## 攻击链（5 行）

1. **弱点**：密钥空间只有 10^4（4 位数字 PIN），且密钥派生是 PIN 重复 4 次，属确定性无盐弱派生。
2. **利用**：IV 固定且已知 → 每个候选 PIN 都能离线复现整条 CTR 密钥流，逐字节试解并给可读性打分。
3. **验证**：`flag{` 标记 + 可打印率打分，Top1 分数 7.50 对次优 1.92，区分度明确。
4. **扩展**：若同一 IV 下两段密文、两把*相同*密钥，直接 `pt1⊕pt2 = ct1⊕ct2`（此处为两把不同 PIN 密钥，故先各自爆破）。
5. **结论**：固定 IV 无伤于 CTR 机密性本身，但弱 PIN 密钥让 10^4 次 AES 就能全解；真正致命的是未使用 CSPRNG 密钥 + 无 per-message nonce。

## 文件

| 文件 | 说明 |
|---|---|
| `make_challenge.py` | 生成器：两段密文、固定 IV、本地校验 meta |
| `solve.py` | 解题：多线程暴力 4 位 PIN，打分恢复明文 |
| `challenge/iv.hex` `ct1.hex` `ct2.hex` | 题目数据（hex） |
| `challenge/pt1.hex` `pt2.hex` `meta.txt` | 仅本地自测用；解题脚本不读 |

## 用法

```bash
python3 make_challenge.py                 # 生成到 challenge/
python3 solve.py                           # 默认读 challenge/
python3 solve.py --dir challenge --threads 16
```

依赖：`pip3 install pycryptodome`

## 实测输出

```
[+] ct1: PIN = 1234  score=7.50 (runner-up 1.92)
    plaintext = flag{ctr_nonce_reuse} | note: the first message, keyed by PIN #1
[+] ct2: PIN = 4821  score=7.50 (runner-up 1.93)
    plaintext = flag{ctr_nonce_reuse} | note: the second message, keyed by PIN #2
```

恢复出的 flag：`flag{ctr_nonce_reuse}`

## 本地自测

`verify`：解题输出与 `meta.txt` 中的 PIN/明文逐字段一致（见运行记录）。
