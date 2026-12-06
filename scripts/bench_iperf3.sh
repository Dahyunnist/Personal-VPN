#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: bench_iperf3.sh (--direct HOST --vpn HOST | --loopback HOST) [options]

Requires iperf3, ping, python3, and a reachable iperf3 server on each path.
The direct and VPN paths must target equivalent server capacity.
Use --loopback 127.0.0.1 for a local mock path; it does not measure VPN/TUN.

Options:
  --direct HOST       Direct-path iperf3/ping target
  --vpn HOST          VPN-path iperf3/ping target
  --loopback HOST     Run a local mock/loopback path only
  --duration SEC      Duration for each iperf3 run (default: 30)
  --repetitions N     Runs per path and parallelism (default: 3)
  --udp-bitrate RATE  UDP target rate (default: 50M; choose below link capacity)
  --tunnel-pid PID    Local VPN process; sampled during VPN iperf3 runs
  --output DIR        Result directory (default: reports/performance-<UTC timestamp>)
  --help              Show this help

Each path runs TCP tests with 1 and 4 streams, UDP tests, plus 100 pings. Raw
JSON and ping output are retained. iperf3 CPU and tunnel RSS/CPU are sampled.
This script does not claim to measure a real TUN unless --vpn points through
the configured VPN and both paths use comparable endpoints.
EOF
}

direct_host=
vpn_host=
loopback_host=
duration=30
repetitions=3
udp_bitrate=50M
tunnel_pid=
output_dir=

while (($# > 0)); do
    case "$1" in
        --direct|--vpn|--loopback|--duration|--repetitions|--udp-bitrate|--tunnel-pid|--output)
            if (($# < 2)); then
                echo "missing value for $1" >&2
                exit 2
            fi
            option=$1
            value=$2
            shift 2
            case "$option" in
                --direct) direct_host=$value ;;
                --vpn) vpn_host=$value ;;
                --loopback) loopback_host=$value ;;
                --duration) duration=$value ;;
                --repetitions) repetitions=$value ;;
                --udp-bitrate) udp_bitrate=$value ;;
                --tunnel-pid) tunnel_pid=$value ;;
                --output) output_dir=$value ;;
            esac
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -n "$loopback_host" ]]; then
    if [[ -n "$direct_host" || -n "$vpn_host" ]]; then
        echo "--loopback cannot be combined with --direct or --vpn" >&2
        exit 2
    fi
elif [[ -z "$direct_host" || -z "$vpn_host" ]]; then
    echo "provide both --direct and --vpn, or --loopback" >&2
    usage >&2
    exit 2
fi
if [[ ! "$duration" =~ ^[1-9][0-9]*$ || ! "$repetitions" =~ ^[1-9][0-9]*$ ]]; then
    echo "duration and repetitions must be positive integers" >&2
    exit 2
fi
if [[ -n "$tunnel_pid" && ( ! "$tunnel_pid" =~ ^[1-9][0-9]*$ || ! -d "/proc/$tunnel_pid" ) ]]; then
    echo "--tunnel-pid must identify a live local Linux process" >&2
    exit 2
fi
for tool in iperf3 ping python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "required tool not found: $tool" >&2
        exit 2
    fi
done

if [[ -z "$output_dir" ]]; then
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    output_dir="reports/performance-$stamp"
fi
mkdir -p "$output_dir/raw"
summary="$output_dir/summary.csv"
printf 'path,protocol,streams,run,receive_mbps,send_mbps,client_cpu_pct,server_cpu_pct,udp_jitter_ms,udp_loss_pct\n' >"$summary"
if [[ -n "$tunnel_pid" ]]; then
    printf 'timestamp,pid,cpu_pct,rss_kb\n' >"$output_dir/raw/tunnel-process-samples.csv"
fi

run_ping() {
    local label=$1 host=$2 file="$output_dir/raw/ping-$1.txt"
    ping -n -c 100 -i 0.2 "$host" >"$file" 2>&1 || true
    python3 - "$label" "$host" "$file" "$output_dir/ping-summary.csv" <<'PY'
import csv
import re
import sys
from pathlib import Path

label, host, filename, output = sys.argv[1:]
text = Path(filename).read_text(errors="replace")
times = [float(v) for v in re.findall(r"time[=<]([0-9.]+)\s*ms", text)]
sent = re.search(r"(\d+) packets transmitted", text)
received = re.search(r"(\d+) (?:packets )?received", text)
loss = re.search(r"([0-9.]+)% packet loss", text)
times.sort()
def percentile(p):
    if not times:
        return ""
    return f"{times[min(len(times)-1, int((len(times)-1)*p))]:.3f}"
exists = Path(output).exists()
with open(output, "a", newline="") as stream:
    writer = csv.writer(stream)
    if not exists:
        writer.writerow(["path", "target", "sent", "received", "loss_pct", "rtt_p50_ms", "rtt_p99_ms"])
    writer.writerow([label, "[configured]", sent.group(1) if sent else "", received.group(1) if received else "",
                     loss.group(1) if loss else "", percentile(.50), percentile(.99)])
PY
}

run_iperf() {
    local label=$1 host=$2 protocol=$3 streams=$4 run=$5 raw="$output_dir/raw/$1-$3-p$4-r$5.json"
    echo "Running $label ${protocol^^} test: streams=$streams run=$run" >&2
    local sampler_pid=
    if [[ "$label" == vpn && -n "$tunnel_pid" ]]; then
        (
            while kill -0 "$tunnel_pid" 2>/dev/null; do
                ps -p "$tunnel_pid" -o %cpu=,rss= --no-headers |
                    awk -v pid="$tunnel_pid" 'NF == 2 { print systime() "," pid "," $1 "," $2 }' \
                    >>"$output_dir/raw/tunnel-process-samples.csv"
                sleep 1
            done
        ) &
        sampler_pid=$!
    fi
    local args=(--client "$host" --time "$duration" --json --get-server-output)
    if [[ "$protocol" == udp ]]; then
        args+=(--udp --bitrate "$udp_bitrate")
    fi
    args+=(--parallel "$streams")
    if ! iperf3 "${args[@]}" >"$raw"; then
        if [[ -n "$sampler_pid" ]]; then
            kill "$sampler_pid" 2>/dev/null || true
            wait "$sampler_pid" 2>/dev/null || true
        fi
        echo "iperf3 $label/$protocol run failed; see $raw" >&2
        return 1
    fi
    if [[ -n "$sampler_pid" ]]; then
        kill "$sampler_pid" 2>/dev/null || true
        wait "$sampler_pid" 2>/dev/null || true
    fi
    python3 - "$label" "$protocol" "$streams" "$run" "$raw" "$summary" <<'PY'
import csv
import json
import sys

label, protocol, streams, run, filename, output = sys.argv[1:]
with open(filename, encoding="utf-8") as source:
    result = json.load(source)
end = result.get("end", {})
received = end.get("sum_received", {}).get("bits_per_second")
sent = end.get("sum_sent", {}).get("bits_per_second")
cpu = end.get("cpu_utilization_percent", {})
udp = end.get("sum", {})
if not isinstance(received, (int, float)) or not isinstance(sent, (int, float)):
    raise SystemExit(f"iperf3 JSON lacks valid send/receive bit rates: {filename}")
with open(output, "a", newline="") as target:
    csv.writer(target).writerow([label, protocol, streams, run, received/1_000_000, sent/1_000_000,
                                 cpu.get("host_total", ""), cpu.get("remote_total", ""),
                                 udp.get("jitter_ms", ""), udp.get("lost_percent", "")])
PY
}

run_path() {
    local label=$1 host=$2 streams run
    run_ping "$label" "$host"
    for streams in 1 4; do
        for ((run=1; run<=repetitions; run++)); do
            run_iperf "$label" "$host" tcp "$streams" "$run"
        done
    done
    for ((run=1; run<=repetitions; run++)); do
        run_iperf "$label" "$host" udp 1 "$run"
    done
}

if [[ -n "$loopback_host" ]]; then
    run_path loopback-mock "$loopback_host"
else
    run_path direct "$direct_host"
    run_path vpn "$vpn_host"
fi

python3 - "$summary" "$output_dir/ping-summary.csv" "$output_dir/performance-benchmark.md" "$duration" "$repetitions" "$output_dir/raw/tunnel-process-samples.csv" <<'PY'
import csv
import statistics
import sys
from pathlib import Path

iperf_path, ping_path, report_path, duration, repetitions, process_path = sys.argv[1:]
with open(iperf_path, newline="") as stream:
    iperf = list(csv.DictReader(stream))
with open(ping_path, newline="") as stream:
    pings = list(csv.DictReader(stream))
lines = ["# iperf3 性能采样", "", 
         f"- 每次 TCP 测试：{duration} 秒；每种并行度重复 {repetitions} 次。",
         "- TCP 吞吐单位：十进制 Mbps；RTT 由 100 次 ping 计算。",
         "- iperf3 JSON 提供本机/远端 CPU；VPN 进程 CPU/RSS 仅在传入 `--tunnel-pid` 时采样。",
         "- 保留 `raw/` 下逐次 JSON 和 ping 原文。", "",
         "## TCP/UDP 结果", "", "| 路径 | 协议/并行流 | 中位接收 Mbps | 中位发送 Mbps | 客户端 CPU% | 服务端 CPU% | UDP 抖动 ms | UDP 丢包% |",
         "|---|---:|---:|---:|---:|---:|"]
for label in ("direct", "vpn", "loopback-mock"):
    for protocol, streams in (("tcp", "1"), ("tcp", "4"), ("udp", "1")):
        rows = [row for row in iperf if row["path"] == label and row["protocol"] == protocol and row["streams"] == streams]
        def median(field):
            values = [float(row[field]) for row in rows if row[field] != ""]
            return f"{statistics.median(values):.3f}" if values else "N/A"
        lines.append(f"| {label} | {protocol.upper()} {streams} | {median('receive_mbps')} | {median('send_mbps')} | {median('client_cpu_pct')} | {median('server_cpu_pct')} | {median('udp_jitter_ms')} | {median('udp_loss_pct')} |")
lines += ["", "## RTT 与丢包", "", "| 路径 | 目标 | 接收 | 丢包% | P50 ms | P99 ms |", "|---|---|---:|---:|---:|---:|"]
for row in pings:
    lines.append(f"| {row['path']} | `{row['target']}` | {row['received'] or 'N/A'}/{row['sent'] or 'N/A'} | {row['loss_pct'] or 'N/A'} | {row['rtt_p50_ms'] or 'N/A'} | {row['rtt_p99_ms'] or 'N/A'} |")
try:
    samples = list(csv.DictReader(open(process_path, newline="")))
except FileNotFoundError:
    samples = []
lines += ["", "## VPN 进程资源（可选）", "", f"| CPU 样本均值% | 峰值 RSS KiB | 样本数 |", "|---:|---:|---:|"]
if samples:
    cpus = [float(row["cpu_pct"]) for row in samples]
    rss = [int(row["rss_kb"]) for row in samples]
    lines.append(f"| {statistics.mean(cpus):.3f} | {max(rss)} | {len(samples)} |")
else:
    lines.append("| N/A | N/A | 0 | 未提供本机 `--tunnel-pid`；不得据此声称已测 VPN 进程资源。")
lines += ["", "## 测试边界", "", "结果只适用于本次主机、链路、MTU、iperf3 版本和配置。`loopback-mock` 仅测本机网络栈，不测 VPN/TUN，不可与直连/VPN 路径混作性能结论。对比报告只有在确认 `vpn` 路径实际经过隧道，并核对两侧服务端负载后才有效。", ""]
Path(report_path).write_text("\n".join(lines), encoding="utf-8")
PY

echo "Benchmark artifacts: $output_dir" >&2
