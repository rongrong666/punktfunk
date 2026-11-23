# 中继链路 A/B 段丢包埋点

用于定位中继会话的丢包发生在哪一段，不修改串流协议、WG 加密或数据包内容。

```text
A 段：IDC host ↔ 阿里云中继
B 段：阿里云中继 ↔ 家庭宽带客户端
```

埋点位于 WG 最外层 UDP socket。统计的是外层 WG/UDP 包，不是视频帧，也不是 QUIC 应用层包；无需额外配置，流量有变化时约每 2 秒输出一行。所有计数都是累计值。

## 三端日志

### host

文件：`C:\ProgramData\yunhuan\logs\host.log`

```text
link_telemetry role=host peer=101.132.74.90:21999 unix_ms=1794000000000 rx_packets=800 rx_bytes=120000 tx_packets=1000 tx_bytes=1400000 rx_errors=0 tx_errors=0
```

- `tx`：host 已交给本机 UDP socket 发送的 WG 包。
- `rx`：host 用户态 UDP socket 实际收到的 WG 包。
- `peer`：当前对端；走中继时应为中继地址，直连时为客户端地址。

### client

GUI 文件：`%LOCALAPPDATA%\yunhuan\logs\client.log`

```text
link_telemetry role=client peer=101.132.74.90:21999 unix_ms=1794000000200 rx_packets=990 rx_bytes=1386000 tx_packets=810 tx_bytes=121500 rx_errors=0 tx_errors=0
```

进程级集成还必须保存 `yunhuan-client-session` 的 stderr；如果宿主程序没有接管 stderr，就不会自动得到这份埋点日志。

### relay（Hub 模式）

在 relay 的 stderr/journal 中，例如：

```bash
journalctl -u yunhuan-relay --since "10 min ago" | grep link_telemetry
```

```text
[wgtunnel-relay] link_telemetry role=relay hub_port=21999 flow=客户端公网地址<->host公网地址 unix_ms=1794000000100 a_rx_packets=998 a_rx_bytes=1397200 a_tx_packets=808 a_tx_bytes=121200 a_tx_errors=0 b_rx_packets=808 b_rx_bytes=121200 b_tx_packets=998 b_tx_bytes=1397200 b_tx_errors=0
```

一条中继日志对应一条 `client <-> host` 流：

- `a_rx`：relay 从 host 收到的包。
- `a_tx`：relay 成功交给 socket 发往 host 的包。
- `b_rx`：relay 从 client 收到的包。
- `b_tx`：relay 成功交给 socket 发往 client 的包。
- `a_tx_errors` / `b_tx_errors`：relay 本机 `send_to` 失败的次数；失败包不计入对应 `tx_packets/tx_bytes`。

目前分段流日志覆盖 Hub 模式；旧的每端口静态映射模式没有这套 per-flow 日志。

## 计算方法

先选同一稳定会话内相邻的两组日志，三端时间尽量落在同一个 2～4 秒窗口。对每一端分别计算：

```text
Δ = 后一条累计值 - 前一条累计值
单段估算丢包率 = (发送端Δpackets - 接收端Δpackets) / 发送端Δpackets
```

四个方向都要看，因为跨运营商丢包可能只发生在一个方向：

| 链路方向 | 发送端增量 | 接收端增量 | 定位 |
|---|---|---|---|
| host → relay | host `Δtx_packets` | relay `Δa_rx_packets` | A 段下行 |
| relay → host | relay `Δa_tx_packets` | host `Δrx_packets` | A 段上行 |
| relay → client | relay `Δb_tx_packets` | client `Δrx_packets` | B 段下行 |
| client → relay | client `Δtx_packets` | relay `Δb_rx_packets` | B 段上行 |

示例：同一窗口内 host 发出 10,000 包，relay 的 `a_rx` 增加 9,700 包，则 A 段 host→relay 估算丢包率为 3%。若 relay 的 `b_tx` 增加 9,700，而 client 只收到 9,500，则 B 段 relay→client 还约有 2.06% 的后续丢包。

判断顺序：

1. **A 段差值大、B 段差值小**：优先排查 IDC/运营商到 relay 的路由。
2. **A 段差值小、B 段差值大**：优先排查 relay 到家庭宽带的方向、最后一跳或客户端本机。
3. **A/B 都大**：两段独立丢包，或 relay 到两端的路由都不合适；换 relay 地域/线路做对照。
4. **`tx_errors` 持续增长**：这是 relay/host/client 本机 socket 发送错误，不应记到对端网络丢包里；结合相邻错误日志排查 ICMP、socket 或系统网络状态。
5. **relay 的 `a_rx ≈ b_tx` 且 `b_rx ≈ a_tx`**：relay 已把收到的绑定流包继续发出；差值应主要由对应 `tx_errors` 解释。

## 对齐边界与误判防护

- **不要用三端绝对累计值直接相减。** host/client 计数从进程或 peer 创建开始，relay 计数从 flow 绑定开始，起点不同。只能用同一稳定会话的增量。
- **切换直连/中继、NAT 端口变化、relay 出现新的 `flow bound`、任一进程重启后重新取基线。** 切换前后至少相隔一个日志周期的样本不要混算。
- `unix_ms` 是三端各自系统时钟，不要求时钟完全同步，但不要用过大的窗口掩盖突发。建议以 relay 时间为中心，取前后最接近的 host/client 样本。
- UDP socket 的“发送成功”只表示本机内核接受了包，不表示对端收到。发送后到对端用户态接收前的丢失，正是本埋点要定位的链路/系统丢失。
- 三端采样时刻不完全一致，短时间窗口会有少量在途包，因此结果可能有轻微偏差；可提高窗口到 10 秒复核持续丢包。接收增量大于发送增量不是“负丢包”，通常表示窗口、会话或 flow 对错了，也可能包含重复/重传包。
- WG/QUIC 重传会成为新的外层发送包，不能把它们当成 relay 内部复制；本埋点不解密，也不做 QUIC 序列号级精确测量。乱序不影响累计包数，但会影响过短窗口的端点对齐。
- relay 建流前的握手广播、host 注册/PoP 包不属于已绑定 flow，不计入 relay 的 A/B 流计数；它们也不属于 host/client 的 peer WG 计数。
- 原子计数采用低开销的 relaxed 读写，同一行的包数和字节数不是严格原子快照。丢包分析只使用 `packets`，不要用字节数推导包数。

## 一次标准采集流程

1. 三端升级到同一批带埋点的二进制，确认使用 Hub 中继。
2. 开始串流并保持 60 秒，期间不要手动切换直连/中继。
3. 保存三端同一段时间的 `link_telemetry` 日志及 relay 的 `flow bound` 行。
4. 先按四个方向计算 2～4 秒窗口；发现异常后再用相邻的 10 秒窗口复核。
5. 将异常方向、时间窗口、host/client 公网地址和 relay 地址一起交给网络排查侧。日志不含 WG 私钥、会话明文或视频内容。
