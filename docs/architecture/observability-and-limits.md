# 可观测性与运行限制

服务端通过 `ServerMetrics` 暴露有界、单调递增的进程内计数器，并按可配置周期输出指标。默认格式为 JSON Lines；使用 `--metrics-format prometheus` 可输出带版本的 Prometheus 文本格式。两种日志格式写到标准输出，供 journald/日志收集器采集。另有只读 `GET /metrics` HTTP 端点，默认监听 `127.0.0.1:9100`；它运行在独立 Asio `io_context`，不与数据面 I/O 线程共用执行循环。设置 `--metrics-http-port 0` 可关闭端点。监听固定为 IPv4 loopback，不支持远程绑定；需要远程抓取时，应由主机侧认证反向代理或本地 Prometheus agent 转发，不得直接暴露 VPN 服务端口。

```json
{"event":"server_metrics","schema_version":1,"accepted":12,"capacity_rejections":1,"handshake_failures":2,"handshake_timeouts":1,"idle_timeouts":3,"established":8,"closed":4,"active":4,"queue_overflows":0,"uplink_packets":942,"uplink_bytes":120576,"downlink_packets":881,"downlink_bytes":112768}
```

Prometheus 输出以 `personal_vpn_metrics_schema_info{version="1"} 1` 开始；计数器名称以 `_total` 结尾，`personal_vpn_active_sessions` 是 gauge。兼容仪表盘别名 `vpn_active_sessions`、`vpn_bytes_tx_total` 和 `vpn_bytes_rx_total` 按服务端视角计数：TX 为发往客户端，RX 为来自客户端。`vpn_handshake_duration_ms` 是 TLS 握手耗时直方图。指标不含客户端专属标签，因此基数有界，客户端身份也不会泄露。JSON `schema_version` 和 Prometheus schema-info gauge 定义 schema v1。`--metrics-interval 0` 会关闭周期输出。

计数器包括已接入及因容量拒绝的套接字、TLS 失败/超时和耗时、已建立和已关闭会话、空闲超时、帧解析错误、出站队列溢出、背压暂停次数，以及双向数据包/字节总量。会话出站队列达到 75% 高水位时暂停 TLS 读；降至 50% 低水位后恢复。周期记录不会输出证书主题、指纹、客户端地址、凭据路径或数据包内容。

## 拒绝服务防护边界

- `--max-sessions` 限制已接入的 TCP/TLS 会话数。
- `--handshake-timeout` 会关闭未能在 1 到 300 秒内完成双向 TLS 的 TCP 客户端，默认 10 秒。
- `--idle-timeout` 会关闭没有产生完整协议帧的已认证连接，默认 300 秒。持续发送不完整帧不会重置超时。
- 每个会话只允许一个串行写操作，队列默认最多 256 帧或 1 MiB。
- 协议载荷、TUN 数据包、工作线程、租约、客户端路由、配置文件大小和 Wintun 环形缓冲区均有明确上限。

超时处理器与读、写和关闭操作运行在同一会话 strand 上，因此截止时间和成功操作不会并发释放同一租约或套接字。测试用 100 ms 截止时间证明：握手过慢的客户端和握手后空闲的客户端都会被关闭，且只计数一次。
