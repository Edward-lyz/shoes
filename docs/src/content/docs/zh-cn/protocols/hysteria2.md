---
title: "Hysteria2"
description: "shoes hysteria2 配置。"
---

**完整示例：** [hysteria2.yaml](/zh-cn/examples/hysteria2/)。在部署之前调整地址和机密。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

```yaml
transport: quic
quic_settings:
  cert: cert.pem
  key: key.pem
  alpn_protocols: [h3]
  bbr: true # Optional. The default is CUBIC.
  obfs: {type: salamander, password: your-obfs-password} # Optional
protocol:
  type: hysteria2
  password: string
  udp_enabled: true            # Default: true
```

默认使用标准 QUIC。需要 Salamander 时，服务端的 `quic_settings.obfs` 和客户端的 `protocol.obfs` 应使用相同的混淆密码。混淆密码和登录密码分开设置。每个监听端口只接受一种封装。启用 Salamander 后，发送端为盐值预留 8 字节并关闭发送分段卸载。

`quic_settings.bbr` 为当前监听器选择 Quinn 的 BBR。服务端告知客户端自动确定速率，未实现固定速率 Brutal，也不沿用 Linux 的 TCP 下行控制。上述两个选项仅用于 HY2 服务端。

<a id="client"></a>
## 客户端

**完整的客户端示例：** [quic_clients.yaml](/zh-cn/examples/quic_clients/)。

```yaml
address: proxy.example.com:443
quic_settings:
  sni_hostname: proxy.example.com
  verify: true
protocol:
  type: hysteria2 # alias: hy2
  password: your-password
  udp_enabled: true
```

传输默认为 QUIC，ALPN 默认为 `h3`。 TLS 验证、证书指纹、客户端证书和密钥交换组使用 `quic_settings`。该协议必须位于链跳 0 的最外层。它可以承载后续基于流的代理，但不能遵循另一个代理或在 TLS、WebSocket 或另一个流包装器内部运行。

TCP 流和 UDP 关联共享经过身份验证的连接。连接替换永远不会迁移现有流或重播应用程序字节。 UDP 队列和分段数据包重组是有界的；过载丢包。 UDP需要服务器的许可。读取响应时出现 TCP 目标错误，允许应用程序在服务器成功响应之前写入。

客户端将解码后的 HTTP/3 身份验证响应首部限制为 16 KiB。H3 在缓冲前检查声明的长度，编码后的 HEADERS 和 PUSH_PROMISE 帧上限为 1 MiB，SETTINGS 帧上限为 64 KiB。H3 逐步丢弃未知帧。每个连接在每个一秒窗口内最多可忽略 4096 个帧，声明的载荷总量不得超过 16 MiB。超过任一上限时，H3 会以 `H3_EXCESSIVE_LOAD` 关闭连接。这些限制不适用于代理 TCP 或 UDP 流量。

客户端默认使用 Quinn 的 CUBIC，接收带宽未知时声明为零。不支持 Brutal 和固定带宽协商，配置中的 `up_mbps`、`down_mbps` 和 0-RTT 选项会被拒绝。

可选的 `obfs: {type: salamander, password: your-obfs-password}` 使用 Salamander 封装 QUIC 数据报。密码至少 4 字节，每个数据报增加 8 字节，路径至少需要支持 1208 字节的 UDP 载荷。

可选端口跳跃使用专用的连接拥有的端点：

```yaml
protocol:
  type: hysteria2
  password: your-password
  hopping:
    ports: '443,20000-30000' # Inclusive ranges, nonzero ports
    interval_secs: 30       # Minimum 5; default 30
    # Alternatively: min_interval_secs: 5, max_interval_secs: 30
```

所有列出的端口必须达到相同的服务器连接状态（通常通过服务器端 UDP 端口重定向）。每个连接都会解析一次主机名； hops 保留 IP 并随机选择一个目标端口。每个跃点都会创建一个新的受保护的、接口绑定的套接字，并保留前面的套接字以供后期回复，直到下一跃点为止。跳跃可以与Salamander结合使用。
