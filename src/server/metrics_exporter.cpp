#include "personal_vpn/metrics_exporter.hpp"

#include <array>
#include <cstddef>
#include <sstream>

namespace personal_vpn::server
{

std::string render_server_metrics_json(const ServerMetricsSnapshot& metrics,
                                       const std::uint64_t active_sessions)
{
    std::ostringstream output;
    output << "{\"event\":\"server_metrics\",\"schema_version\":1"
           << ",\"accepted\":" << metrics.accepted_connections
           << ",\"capacity_rejections\":" << metrics.capacity_rejections
           << ",\"handshake_failures\":" << metrics.handshake_failures
           << ",\"handshake_timeouts\":" << metrics.handshake_timeouts
           << ",\"idle_timeouts\":" << metrics.idle_timeouts
           << ",\"established\":" << metrics.established_sessions
           << ",\"closed\":" << metrics.closed_sessions
           << ",\"active\":" << active_sessions
           << ",\"queue_overflows\":" << metrics.queue_overflows
           << ",\"uplink_packets\":" << metrics.uplink_packets
           << ",\"uplink_bytes\":" << metrics.uplink_bytes
           << ",\"downlink_packets\":" << metrics.downlink_packets
           << ",\"downlink_bytes\":" << metrics.downlink_bytes
           << ",\"frame_decode_errors\":" << metrics.frame_decode_errors
           << ",\"backpressure_pause_triggers\":" << metrics.backpressure_pause_triggers
           << ",\"handshake_duration_count\":" << metrics.handshake_duration_count
           << ",\"handshake_duration_sum_ms\":" << metrics.handshake_duration_sum_ms << "}\n";
    return output.str();
}

std::string render_server_metrics_prometheus(const ServerMetricsSnapshot& metrics,
                                             const std::uint64_t active_sessions)
{
    std::ostringstream output;
    output << "# HELP personal_vpn_metrics_schema_info Metrics schema version.\n"
           << "# TYPE personal_vpn_metrics_schema_info gauge\n"
           << "personal_vpn_metrics_schema_info{version=\"1\"} 1\n";
    const auto counter = [&output](const char* name, const std::uint64_t value)
    {
        output << "# TYPE personal_vpn_" << name << " counter\n"
               << "personal_vpn_" << name << "_total " << value << '\n';
    };
    counter("accepted_connections", metrics.accepted_connections);
    counter("capacity_rejections", metrics.capacity_rejections);
    counter("handshake_failures", metrics.handshake_failures);
    counter("handshake_timeouts", metrics.handshake_timeouts);
    counter("idle_timeouts", metrics.idle_timeouts);
    counter("established_sessions", metrics.established_sessions);
    counter("closed_sessions", metrics.closed_sessions);
    counter("queue_overflows", metrics.queue_overflows);
    counter("uplink_packets", metrics.uplink_packets);
    counter("uplink_bytes", metrics.uplink_bytes);
    counter("downlink_packets", metrics.downlink_packets);
    counter("downlink_bytes", metrics.downlink_bytes);
    output << "# TYPE vpn_bytes_tx_total counter\n"
           << "vpn_bytes_tx_total " << metrics.downlink_bytes << '\n'
           << "# TYPE vpn_bytes_rx_total counter\n"
           << "vpn_bytes_rx_total " << metrics.uplink_bytes << '\n';
    counter("frame_decode_errors", metrics.frame_decode_errors);
    counter("backpressure_pause", metrics.backpressure_pause_triggers);
    output << "# TYPE vpn_frame_decode_errors_total counter\n"
           << "vpn_frame_decode_errors_total " << metrics.frame_decode_errors << '\n'
           << "# TYPE vpn_backpressure_pause_total counter\n"
           << "vpn_backpressure_pause_total " << metrics.backpressure_pause_triggers << '\n';
    constexpr std::array<std::uint64_t, 8U> bounds_ms{1U, 5U, 10U, 25U, 50U, 100U, 500U,
                                                      1'000U};
    output << "# TYPE vpn_handshake_duration_ms histogram\n";
    for (std::size_t index = 0; index < bounds_ms.size(); ++index)
    {
        output << "vpn_handshake_duration_ms_bucket{le=\"" << bounds_ms[index] << "\"} "
               << metrics.handshake_duration_buckets[index] << '\n';
    }
    output << "vpn_handshake_duration_ms_bucket{le=\"+Inf\"} "
           << metrics.handshake_duration_count << '\n'
           << "vpn_handshake_duration_ms_sum " << metrics.handshake_duration_sum_ms << '\n'
           << "vpn_handshake_duration_ms_count " << metrics.handshake_duration_count << '\n';
    output << "# TYPE personal_vpn_active_sessions gauge\n"
           << "personal_vpn_active_sessions " << active_sessions << '\n'
           << "# TYPE vpn_active_sessions gauge\n"
           << "vpn_active_sessions " << active_sessions << '\n';
    return output.str();
}

} // namespace personal_vpn::server
