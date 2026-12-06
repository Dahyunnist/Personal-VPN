#ifndef PERSONAL_VPN_METRICS_HTTP_SERVER_HPP
#define PERSONAL_VPN_METRICS_HTTP_SERVER_HPP

#include <boost/asio.hpp>

#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace personal_vpn::server
{

class MetricsHttpServer final
{
   public:
    using Tcp = boost::asio::ip::tcp;
    using MetricsProvider = std::function<std::string()>;

    MetricsHttpServer(std::uint16_t port, MetricsProvider metrics_provider);
    ~MetricsHttpServer();

    MetricsHttpServer(const MetricsHttpServer&) = delete;
    MetricsHttpServer& operator=(const MetricsHttpServer&) = delete;

    [[nodiscard]] Tcp::endpoint local_endpoint() const;

   private:
    class Session;

    void accept_next();

    boost::asio::io_context io_context_;
    Tcp::acceptor acceptor_;
    MetricsProvider metrics_provider_;
    std::thread worker_;
};

} // namespace personal_vpn::server

#endif
