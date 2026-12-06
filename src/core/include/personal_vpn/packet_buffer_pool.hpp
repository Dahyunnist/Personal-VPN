#ifndef PERSONAL_VPN_PACKET_BUFFER_POOL_HPP
#define PERSONAL_VPN_PACKET_BUFFER_POOL_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

namespace personal_vpn::core
{

class PacketBufferPool final : public std::enable_shared_from_this<PacketBufferPool>
{
   public:
    using Buffer = std::vector<std::uint8_t>;
    using BufferPtr = std::shared_ptr<Buffer>;

    explicit PacketBufferPool(std::size_t maximum_cached_buffers = 4U,
                              std::size_t maximum_cached_bytes = 16U * 1024U);

    [[nodiscard]] BufferPtr acquire(std::size_t minimum_capacity);
    [[nodiscard]] std::size_t cached_buffers() const noexcept;
    [[nodiscard]] std::size_t cached_bytes() const noexcept;

   private:
    void recycle(Buffer* buffer) noexcept;

    const std::size_t maximum_cached_bytes_;
    mutable std::mutex mutex_;
    std::vector<std::shared_ptr<Buffer>> buffers_;
    std::size_t cached_bytes_{0U};
};

} // namespace personal_vpn::core

#endif
