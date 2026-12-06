#include "personal_vpn/metrics_http_server.hpp"

#include <boost/asio.hpp>

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{

int failures = 0;

void check(const bool condition, const char* message)
{
    if (!condition)
    {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

std::string request(personal_vpn::server::MetricsHttpServer& server,
                    const std::string& method,
                    const std::string& path)
{
    using Tcp = personal_vpn::server::MetricsHttpServer::Tcp;
    boost::asio::io_context io_context;
    Tcp::socket socket(io_context);
    socket.connect(server.local_endpoint());
    const auto bytes = method + " " + path + " HTTP/1.1\r\nHost: localhost\r\n\r\n";
    boost::asio::write(socket, boost::asio::buffer(bytes));
    boost::asio::streambuf response;
    boost::system::error_code error;
    static_cast<void>(boost::asio::read(socket, response, error));
    if (error != boost::asio::error::eof)
    {
        throw boost::system::system_error(error);
    }
    return {boost::asio::buffers_begin(response.data()),
            boost::asio::buffers_end(response.data())};
}

} // namespace

int main()
{
    try
    {
        personal_vpn::server::MetricsHttpServer server(
            0U, [] { return "personal_vpn_active_sessions 2\n"; });
        check(server.local_endpoint().address().is_loopback(),
              "metrics listener binds only to loopback");

        const auto metrics = request(server, "GET", "/metrics");
        check(metrics.find("HTTP/1.1 200 OK") != std::string::npos &&
                  metrics.find("Content-Type: text/plain; version=0.0.4") != std::string::npos &&
                  metrics.find("personal_vpn_active_sessions 2\n") != std::string::npos,
              "GET /metrics returns Prometheus exposition");
        check(metrics.find("Cache-Control: no-store") != std::string::npos &&
                  metrics.find("X-Content-Type-Options: nosniff") != std::string::npos,
              "metrics response disables caching and content sniffing");

        const auto missing = request(server, "GET", "/private");
        check(missing.find("HTTP/1.1 404 Not Found") != std::string::npos,
              "unknown paths return 404");
        const auto method = request(server, "POST", "/metrics");
        check(method.find("HTTP/1.1 405 Method Not Allowed") != std::string::npos &&
                  method.find("Allow: GET") != std::string::npos,
              "write methods are rejected");

        personal_vpn::server::MetricsHttpServer unavailable(
            0U, []() -> std::string { throw std::runtime_error("snapshot failed"); });
        const auto error = request(unavailable, "GET", "/metrics");
        check(error.find("HTTP/1.1 503 Service Unavailable") != std::string::npos &&
                  error.find("snapshot failed") == std::string::npos,
              "snapshot failures return sanitized 503 responses");
    }
    catch (const std::exception& error)
    {
        std::cerr << "metrics HTTP test failed: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
