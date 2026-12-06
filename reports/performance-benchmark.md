# Personal-VPN 性能基准记录

## 结果摘要

本次可复现的本机微基准比较 `OutboundFrameQueue` 每帧重新编码/分配与共享 `PacketBufferPool` 两条路径。每个样本运行 200,000 个 1,420 字节帧，共重复 5 次。

| 路径 | 中位吞吐 | 样本范围 |
|---|---:|---:|
| 每帧分配 | 19,697.0 MiB/s | 15,222.3–23,582.2 MiB/s |
| 共享缓冲池 | 22,312.4 MiB/s | 15,893.1–24,822.4 MiB/s |

在这台开发机的微基准中，共享缓冲池中位吞吐高 13.3%。样本范围重叠，受主机负载影响明显；此结果只支持继续保留缓冲池路径，不证明稳定的性能提升。测试不含 TLS、网络、TUN/Wintun、路由或内核态切换，不能外推为 VPN 吞吐提升。它也没有测 RSS、CPU 使用率或高并发争用。

## 环境与复现

- 运行环境：WSL2，Linux 6.18.58.1，x86_64。
- CPU：Intel Core i9-13980HX，WSL 报告 32 个逻辑 CPU。
- 编译器：GCC 13.3.0；Release，Ninja。
- 负载：IPv4 数据帧，1,400 字节载荷，1,420 字节编码帧。
- 命令：`out/benchmark/protocol-benchmark 200000`；连续运行 5 次。逐次 JSON 见[原始微基准记录](performance-buffer-pool-microbenchmark.jsonl)。
- 校验和 5 次均为 `139159572`。

基准输出含编码、解码、临时分配队列和缓冲池队列吞吐。CI 只校验指标存在和为正，不将微基准设为性能门槛。

## 端到端测试状态

当前环境没有 `iperf3`，也未建立真实双端 VPN/TUN 测试。故 TCP/UDP 吞吐、RTT P50/P99、VPN 进程 CPU/RSS 和丢包均为**未测**。不得把上述微基准数字写作隧道表现。

安装 `iperf3` 后，可按[基准脚本说明](../performance/benchmarking.md)分别准备直连与真实 VPN 路径；脚本会保存原始 JSON、ping 输出和脱敏摘要。测试前需确认 `--vpn` 确实经过隧道。无 TUN/root 权限时，只能执行真实可达路径或另行设计 mock/loopback 实验，并明确标注其边界。
