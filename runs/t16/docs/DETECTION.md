# 如何发现被 Evil Twin 打了 — 客户端取证与检测手册

适用对象：咖啡店/门店的终端用户、IT 值班、无线传感器运营者。
原则：**先取证再断开**（条件允许时），不要在被劫持的门户里输入任何密码。

工具：`bin/detect.sh` 是一键只读自查；下面给出手工命令和判读标准。

---

## 0. 60 秒自查（Linux 客户端）

```bash
# 当前连的是哪个 BSSID、信道、信号、安全类型
nmcli -f GENERAL.CONNECTION,AP.BSSID,AP.SSID,AP.CHANNEL,AP.SIGNAL,AP.SECURITY dev wifi list --rescan yes
iw dev wlan0 link
iw dev wlan0 info

# 有没有同名 SSID 但不同 BSSID/异常强信号
bin/detect.sh --iface wlan0 --ssid "Cafe-Free-WiFi"
```

危险信号（任一即升级排查）：

1. 同名 SSID 出现 **未知 BSSID**，且信号显著强于记忆中的门店 AP（-30 ~ -45 dBm）。
2. 该 BSSID 的 MAC **本地管理位**为 1（首字节 `& 0x02`），常见于笔记本网卡伪造。
3. 刚发生一批 deauth 后，客户端自动连到一个 **同名但不同 BSSID** 的 AP。
4. DNS 服务器变成网关私网地址（如 `10.0.0.1`），或任意域名都解析到同一个 IP。
5. 打开任意 http 页面被 302 到 `http://<私网IP>/login`，页面索要 **Wi-Fi 密码**。
6. HTTPS 站点证书链校验失败、签发者陌生，或浏览器只报证书错误。

---

## 1. 信标（Beacon）与 BSSID 指纹

### 1.1 抓信标

网卡需先进入 monitor 模式（示例 `wlan1` 为监听网卡）：

```bash
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
sudo iw dev wlan1 set channel 6

# 只抓 beacon，记录 BSSID/SSID/信号/时间
sudo tshark -i wlan1 -I -f "type mgt subtype beacon" \
  -T fields -e wlan.bssid -e wlan.ssid -e radiotap.dbm_antsignal \
  -e wlan.fixed.beacon -e frame.time_epoch -E separator='|'
```

`bin/detect.sh --iface wlan1 --capture --duration 30` 会自动统计每个 BSSID 的
信标间隔均值/标准差，并标出抖动异常者。

### 1.2 判读

| 指标 | 正常 AP | 可疑 |
|---|---|---|
| 信标间隔均值 | ≈100 TU（102.4 ms），稳定 | 明显偏离或漂移 |
| 间隔标准差 | 通常 < 3–5 ms（硬件时基） | **> 10 ms**（hostapd 用户态调度） |
| 同名 SSID 的 BSSID 数 | 与门店 AP/ Mesh 规划一致 | 多出未知 BSSID |
| 信号 | 随位置平滑变化 | 未知 BSSID 在近距离异常强 |
| 能力/速率 IE | 与历史基线一致 | Supported Rates / HT / VHT / RSN IE 缺失或顺序不同 |
| RSN/PMF | 与门店配置一致 | 同名 SSID 却是 OPEN 或不同加密套件 |
| 时间戳/序列号 | 连续 | 同一 BSSID 出现两套不连续序列（双发射源克隆） |

补充：

* **本地管理位**：`bssid` 首字节二进制第二位为 1 表示 locally administered。
  很多用 `ip link set address` 改 MAC 的网卡会置位；但不是所有驱动都这样，
  未置位不能排除伪造。
* **OUI 比对**：记录门店 AP 的厂商 OUI 基线；未知 OUI + 同名 SSID 需核实。
* **双传感器定位**：两台传感器同时看到同一 BSSID，但 RSSI 差异与物理位置矛盾，
  说明存在克隆 BSSID 的第二发射源（需要同步时间戳）。

快速命令（无需 monitor 模式）：

```bash
# Linux
nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list
# macOS
airport -s
# Windows
netsh wlan show networks mode=bssid
```

---

## 2. Deauth / Disassoc 攻击迹象

```bash
# 统计去认证帧与原因码
tshark -r capture.pcapng -Y 'wlan.fc.type_subtype == 0x0c' \
  -T fields -e wlan.bssid -e wlan.da -e wlan.fixed.reason_code | sort | uniq -c | sort -rn

# 关联/重关联事件
tshark -r capture.pcapng -Y 'wlan.fc.type_subtype == 0x00 || wlan.fc.type_subtype == 0x02' \
  -T fields -e wlan.bssid -e wlan.sa -e frame.time
```

判读：

* 短时间内大量 `reason_code == 7`（Class 3 frame received from nonassociated
  station）指向注入式 deauth；aireplay-ng / mdk4 默认常用 7。
* 去认证帧的源 BSSID 与真实 AP 相同，但**序列号不连续**、或该帧的 radiotap
  信号/速率特征与 AP 不符 → 伪造帧。
* 客户端被踢后立即连上**同名不同 BSSID** 的 AP，是 Evil Twin 的典型链式证据。
* 启用 802.11w/PMF 的 WPA3 网络对伪造 deauth 有防护；如果仍被踢，优先怀疑
  配置降级或客户端未启用 PMF。

---

## 3. DNS 劫持 / 重绑定

```bash
# 当前解析器
resolvectl status            # Linux (systemd-resolved)
scutil --dns                 # macOS
ipconfig /all                # Windows

# 通配符 DNS 测试：两个随机域名若返回同一 IP，基本可判定劫持
dig +short "probe-$RANDOM.example" @10.0.0.1
dig +short "probe-$RANDOM.example" @10.0.0.1

# 门户探测：正常应 204 且无跳转
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  http://connectivitycheck.gstatic.com/generate_204

# TTL / DNSSEC
dig +ttlunits example.com
dig +dnssec example.com | grep -E 'status:|ad;'
```

判读：

* DHCP 下发的 DNS（option 6）是私网网关，且不是门店已知解析器 → 可疑。
* 任意域名（包括不存在的随机域名）都解析到同一私网 IP，TTL 极短 → DNS
  重绑定/门户劫持的标配。
* `connectivitycheck` 返回 302 到私网地址，而不是 204 → 强制门户。
* DNSSEC 从 `ad` 变为 `SERVFAIL`，或解析结果与公共解析器不一致 → 中间人。
* 同时抓 DHCP：`tshark -i wlan0 -f "udp port 67 or 68" -V`，核对 option 3/6。

---

## 4. 证书链与 HTTPS

Evil Twin 门户通常**不做** TLS 中间人（需要受信 CA），所以最常见的是：

* 任意 HTTPS 站点被 RST/超时，只有 HTTP 能打开门户；
* 或门户使用自签证书，浏览器显示 NET::ERR_CERT_AUTHORITY_INVALID；
* 若攻击者安装了企业根证书做透明代理，则表现为证书**签发者异常**：

```bash
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null \
  2>/dev/null | grep -E '^ *[0-9]+ s:|^ *i:|Verify return code'
```

判读：

* `Verify return code: 0 (ok)` 且签发者是公共 CA → 正常。
* 自签、私建 CA、证书 CN/SAN 与访问域名不符、有效期异常 → 拦截。
* 检查系统信任库有没有陌生根证书：
  - Linux: `trust list | grep -i -E 'proxy|corp|local'`
  - macOS: 钥匙串访问 → 系统根证书
  - Windows: `certlm.msc` → 受信任的根证书颁发机构
* 浏览器启用 HSTS 的站点不会回落到 HTTP，所以恶意门户往往只能覆盖
  `http://` 与首次访问的探测域名；这也是识别点之一。

---

## 5. 终端侧关联证据

```bash
# Linux：漫游/关联事件（含 BSSID）
iw event -t

# 邻居表/网关 MAC 是否变化
ip neigh show
arp -an

# DHCP 租约与 DNS 配置
nmcli -f ipv4.method,ipv4.gateway,ipv4.dns,DHCP4.OPTION connection show "Cafe-Free-WiFi"
```

Windows：

```powershell
netsh wlan show interfaces
netsh wlan show networks mode=bssid
Get-WinEvent -LogName 'Microsoft-Windows-WLAN-AutoConfig/Operational' -MaxEvents 100
```

macOS：

```bash
sudo wdutil info
airport -I
log show --last 10m --predicate 'subsystem == "com.apple.wifi"' | tail -100
```

重点看：关联的 BSSID 是否在事件前后发生跳变、DHCP 服务器/网关是否变成
未知地址、DNS 是否被改写。

---

## 6. 传感器 / WIDS 侧

* **Kismet**：`kismet -c wlan1`，关注 `BSSID mismatch`、`SSID mismatch`、
  `Crypt set change`、`Beacon rate anomaly` 类告警；用已知 AP 清单做白名单。
* **企业 WIDS**（Aruba/Cisco/Meraki/UniFi）：开启 rogue AP / evil twin 检测，
  导入授权 BSSID 列表，关注“同 SSID 不同 BSSID”“同 BSSID 双地点”。
* **被动基线**：记录每个授权 AP 的 BSSID、OUI、信道、加密套件、beacon 间隔、
  能力 IE 指纹；偏离基线即告警。
* **频谱**：未知强信号 + 同名 SSID，且没有对应有线 AP 的交换机端口 → 现场排查。

`bin/detect.sh` 的 `--capture` 输出的 `mean/stdev` 可直接进基线对比；`--out`
保存报告作为证据。

---

## 7. 处置流程（发现后）

1. **停止输入**：不要在那个门户里提交 Wi-Fi 密码、账号或验证码。
2. **断开并忘记网络**：关闭 Wi-Fi 或切到手机热点；在终端里“忘记此网络”，
   防止自动回连。
3. **如果已经提交了 PSK**：立即在门店 AP 上轮换 Wi-Fi 密码，并检查是否有
   陌生客户端接入；同时轮换同密码复用的其他系统。
4. **取证**：保留抓包、`detect.sh --out` 报告、`nmcli`/事件日志、DHCP 租约、
   DNS 查询日志；记录时间、位置、信号强度、BSSID。
5. **定位发射源**：用定向天线/多传感器做 RSSI 三角定位；检查店内可疑设备、
   员工/访客笔记本的热点。
6. **遏制**：WIDS 拉黑 rogue BSSID；交换机侧关闭未知 AP 端口；必要时报警/清场。
7. **复盘**：更新授权 BSSID 白名单与基线，启用 PMF/WPA3，部署 802.11w，
   对员工做“门户索要 Wi-Fi 密码”的社会工程培训。

---

## 8. 误报与边界

* Mesh/多 AP 部署天然存在同名 SSID 多 BSSID，需以资产清单为准。
* 虚拟化、省电模式、抓包丢帧都会放大 beacon 间隔抖动；至少采 30 s、
  每 BSSID ≥ 20 个信标再下结论。
* 隐藏 SSID、访客网络隔离、客户端随机 MAC 会干扰 OUI/本地管理位判断。
* 本文的检测针对“伪造 AP + 强制门户”一类；不覆盖射频干扰、KRACK 等其它手法。
