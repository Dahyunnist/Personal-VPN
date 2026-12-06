#include "personal_vpn/metrics_http_server.hpp"

#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>

#include <chrono>
#include <istream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

namespace personal_vpn::server
{

class MetricsHttpServer::Session final : public std::enable_shared_from_this<Session>
{
   public:
    Session(Tcp::socket socket, MetricsProvider provider)
        : socket_(std::move(socket)),
          timeout_(socket_.get_executor()),
          metrics_provider_(std::move(provider))
    {
    }

    void start()
    {
        timeout_.expires_after(std::chrono::seconds(2));
        timeout_.async_wait([self = shared_from_this()](const boost::system::error_code& error)
        {
            if (!error)
            {
                boost::system::error_code ignored;
                self->socket_.close(ignored);
            }
        });
        boost::asio::async_read_until(
            socket_, request_, "\r\n\r\n",
            [self = shared_from_this()](const boost::system::error_code& error, std::size_t)
            { self->handle_request(error); });
    }

   private:
    void handle_request(const boost::system::error_code& error)
    {
        if (error)
        {
            close();
            return;
        }
        static_cast<void>(timeout_.cancel());
        std::istream input(&request_);
        std::string line;
        std::getline(input, line);
        if (!line.empty() && line.back() == '\r')
        {
            line.pop_back();
        }
        std::istringstream request_line(line);
        std::string method;
        std::string target;
        std::string version;
        std::string extra;
        request_line >> method >> target >> version;
        if (method.empty() || target.empty() || version.empty() || (request_line >> extra) ||
            (version != "HTTP/1.0" && version != "HTTP/1.1"))
        {
            respond(400, "Bad Request", "invalid HTTP request line\n", false);
            return;
        }
        if (method != "GET")
        {
            respond(405, "Method Not Allowed", "method not allowed\n", true);
            return;
        }
        if (target != "/metrics")
        {
            respond(404, "Not Found", "not found\n", false);
            return;
        }
        try
        {
            respond(200, "OK", metrics_provider_(), false);
        }
        catch (...)
        {
            respond(503, "Service Unavailable", "metrics unavailable\n", false);
        }
    }

    void respond(const int status,
                 const char* reason,
                 std::string body,
                 const bool allow_get)
    {
        std::ostringstream response;
        response << "HTTP/1.1 " << status << ' ' << reason << "\r\n"
                 << "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                 << "Content-Length: " << body.size() << "\r\n"
                 << "Cache-Control: no-store\r\n"
                 << "X-Content-Type-Options: nosniff\r\n";
        if (allow_get)
        {
            response << "Allow: GET\r\n";
        }
        response << "Connection: close\r\n\r\n" << body;
        response_ = response.str();
        boost::asio::async_write(
            socket_, boost::asio::buffer(response_),
            [self = shared_from_this()](const boost::system::error_code&, std::size_t)
            { self->close(); });
    }

    void close()
    {
        static_cast<void>(timeout_.cancel());
        boost::system::error_code ignored;
        socket_.shutdown(Tcp::socket::shutdown_both, ignored);
        socket_.close(ignored);
    }

    Tcp::socket socket_;
    boost::asio::steady_timer timeout_;
    boost::asio::streambuf request_{4U * 1024U};
    MetricsProvider metrics_provider_;
    std::string response_;
};

MetricsHttpServer::MetricsHttpServer(const std::uint16_t port,
                                     MetricsProvider metrics_provider)
    : acceptor_(io_context_), metrics_provider_(std::move(metrics_provider))
{
    if (!metrics_provider_)
    {
        throw std::invalid_argument("metrics provider must be configured");
    }
    Tcp::endpoint endpoint(boost::asio::ip::address_v4::loopback(), port);
    acceptor_.open(endpoint.protocol());
    acceptor_.set_option(Tcp::acceptor::reuse_address(true));
    acceptor_.bind(endpoint);
    acceptor_.listen(boost::asio::socket_base::max_listen_connections);
    accept_next();
    worker_ = std::thread([this] { io_context_.run(); });
}

MetricsHttpServer::~MetricsHttpServer()
{
    if (worker_.joinable())
    {
        io_context_.stop();
        worker_.join();
    }
}

MetricsHttpServer::Tcp::endpoint MetricsHttpServer::local_endpoint() const
{
    return acceptor_.local_endpoint();
}

void MetricsHttpServer::accept_next()
{
    acceptor_.async_accept([this](const boost::system::error_code& error, Tcp::socket socket)
    {
        if (!error)
        {
            std::make_shared<Session>(std::move(socket), metrics_provider_)->start();
        }
        if (!io_context_.stopped() && acceptor_.is_open())
        {
            accept_next();
        }
    });
}

} // namespace personal_vpn::server
