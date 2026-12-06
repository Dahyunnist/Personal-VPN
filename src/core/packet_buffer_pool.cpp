#include "personal_vpn/packet_buffer_pool.hpp"

#include <algorithm>
#include <stdexcept>

namespace personal_vpn::core
{

PacketBufferPool::PacketBufferPool(const std::size_t maximum_cached_buffers,
                                   const std::size_t maximum_cached_bytes)
    : maximum_cached_bytes_(maximum_cached_bytes)
{
    if (maximum_cached_buffers == 0U || maximum_cached_bytes_ == 0U)
    {
        throw std::invalid_argument("packet buffer pool cache limits must be positive");
    }
    buffers_.reserve(maximum_cached_buffers);
    for (std::size_t index = 0U; index < maximum_cached_buffers; ++index)
    {
        buffers_.push_back(std::make_shared<Buffer>());
    }
}

PacketBufferPool::BufferPtr PacketBufferPool::acquire(const std::size_t minimum_capacity)
{
    std::lock_guard lock(mutex_);
    auto selected = buffers_.end();
    for (auto candidate = buffers_.begin(); candidate != buffers_.end(); ++candidate)
    {
        if (candidate->use_count() != 1)
        {
            continue;
        }
        if ((*candidate)->capacity() >= minimum_capacity &&
            (selected == buffers_.end() ||
             (*candidate)->capacity() < (*selected)->capacity()))
        {
            selected = candidate;
        }
    }
    if (selected != buffers_.end())
    {
        (*selected)->clear();
        return *selected;
    }

    if (minimum_capacity <= maximum_cached_bytes_)
    {
        for (auto candidate = buffers_.begin(); candidate != buffers_.end(); ++candidate)
        {
            if (candidate->use_count() != 1)
            {
                continue;
            }
            const auto old_capacity = (*candidate)->capacity();
            if (old_capacity > cached_bytes_ ||
                cached_bytes_ - old_capacity > maximum_cached_bytes_ - minimum_capacity)
            {
                continue;
            }
            (*candidate)->reserve(minimum_capacity);
            const auto new_capacity = (*candidate)->capacity();
            if (cached_bytes_ - old_capacity + new_capacity <= maximum_cached_bytes_)
            {
                cached_bytes_ = cached_bytes_ - old_capacity + new_capacity;
                (*candidate)->clear();
                return *candidate;
            }
            Buffer empty;
            (*candidate)->swap(empty);
            cached_bytes_ -= old_capacity;
        }
    }

    auto fallback = std::make_shared<Buffer>();
    fallback->reserve(minimum_capacity);
    return fallback;
}

std::size_t PacketBufferPool::cached_buffers() const noexcept
{
    std::lock_guard lock(mutex_);
    return static_cast<std::size_t>(std::count_if(
        buffers_.begin(), buffers_.end(),
        [](const auto& buffer) { return buffer.use_count() == 1 && buffer->capacity() > 0U; }));
}

std::size_t PacketBufferPool::cached_bytes() const noexcept
{
    std::lock_guard lock(mutex_);
    return cached_bytes_;
}

} // namespace personal_vpn::core
