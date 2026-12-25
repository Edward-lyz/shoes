# Linux TCP 下行控制

这个分支在服务端接收的 TCP 连接上增加了可选的下行速率控制。客户端沿用原有 AnyTLS、Trojan 或 VLESS 节点配置。它不改变握手、认证、加密或数据帧格式。HY2 和 TUIC 的外层是 QUIC，不经过这段代码。

## 使用

在 Linux 上构建服务端。部署前确认内核允许目标拥塞控制算法。固定速率和自适应模式需要 [TCP Brutal v2](https://github.com/apernet/tcp-brutal) 的连接组接口。

```sh
cargo build --release --locked --bin shoes
cat /proc/sys/net/ipv4/tcp_available_congestion_control
cat /proc/sys/net/ipv4/tcp_allowed_congestion_control
modinfo -F version brutal
```

在已有 TCP 监听项中，将以下配置与 `address`、`protocol` 放在同一级。若已有 `tcp_settings`，只添加 `downlink`。示例假设愿意从 10 Mbit/s 起步，最高探测到 50 Mbit/s。根据实际线路和可用带宽调整这两个值。

```yaml
tcp_settings:
  downlink:
    mode: adaptive
    min_kbps: 500
    start_kbps: 10000
    max_kbps: 50000
    # max_rto_ms: 2000
```

| `downlink` 的值 | 行为 |
| --- | --- |
| 省略 | 继承系统策略，无采样开销 |
| `{mode: bbr}` | 为新连接选用 BBR |
| `{mode: brutal, kbps: 10000}` | 同一来源 IP 的连接共享固定的 10 Mbit/s 目标 |
| `{mode: adaptive, min_kbps: 500, start_kbps: 10000, max_kbps: 50000}` | 根据交付速率、重传和 RTT 改变组目标 |

速率使用十进制 kbit/s，范围为 500 至 1,000,000,000，且最小值 ≤ 初始值 ≤ 最大值。目标是内核的发送速率参数，重传和丢包补偿会消耗额外流量，不能用它做严格的出口计费限额。

同一个监听套接字按来源 IP 分组。NAT 后的设备共用一组，每个监听地址、端口和重载代次独立。代理中继的来源地址也会影响分组。该设置只接受 Linux 上的 IP TCP 监听项，不作用于客户端出站、Unix 套接字或上传方向。

若 `ss -ti` 显示持续重传时 `rto` 退避到数十秒，可以在自适应模式中显式设置 `max_rto_ms`。取值为 1,000 到 120,000 毫秒，控制单次重传等待上限。较小的值也会缩短 Linux 根据 `tcp_retries2` 推算的容错时间。省略时保留系统值。旧内核不支持 `TCP_RTO_MAX_MS` 时记录错误，其他速率控制照常运行。

## 验证与回退

```sh
./target/release/shoes check server.yaml
RUST_LOG=error,shoes::tcp::downlink=info ./target/release/shoes server.yaml
```

配置检查只验证语法、范围和使用位置。建立连接后，在另一终端用 `ss -tin` 看实际使用的拥塞控制算法。高负载时，日志中的 `target_kbps` 是组目标，`delivered_kbps` 是从 Linux 选择性确认计数与平均数据段大小估算的交付速率，`queue_us` 是平滑 RTT 超出最小 RTT 的部分，`retrans_pct` 是重传字节占已发字节的比例。实际应用吞吐以客户端下载的有效字节和耗时为准。

控制器每 500 ms 采样一次，长 RTT 链路至少等待两个往返时间。有数据积压时才探测。每条活跃连接按自己的 RTT 判断排队。最后一条连接结束后，新连接从初始速率重新开始。TCP Brutal 在内核里负责连接组发包和丢包补偿。自适应模式为每条活动连接多持有一个文件描述符，进程文件数上限需要预留余量。

若内核不支持所选算法，服务端保留原拥塞控制并记录错误。若切换后无法恢复原算法，则关闭这条异常连接。对于已经使用 Brutal 的套接字，服务端尊重现有管理策略。移除 `downlink` 并重载配置即可恢复新连接的系统默认值。旧连接按原有配置排空。全程不修改系统默认拥塞控制、路由或防火墙。

## 调参依据

当前参数针对高 RTT 的公网下载。初期以 40% 的步幅探索带宽，检测到排队后改为 5%。当平滑 RTT 超出最小 RTT 的部分同时超过 20 ms 和基线的八分之一，控制器留出约 5% 的余量并等待两个窗口再探测。若提速时重传率增加至少 5 个百分点、有效交付增长却低于 3%，则回到先前的目标。固定和自适应 Brutal 都将内核未发送数据的低水位设为 32 KiB，减少前一笔下载对后续请求的排队影响。

对照时保持客户端、协议、线路和文件一致，轮换三种模式。分别记录建连失败、超时、首字节时间和完整下载吞吐。服务端日志中的交付估计包含协议开销，测速用校验通过的文件大小除以实际耗时。测试并发时以整组吞吐为准，同组每条连接的 `ss` 输出都可能显示完整的组速率。
