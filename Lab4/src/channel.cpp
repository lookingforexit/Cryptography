#include "channel.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <unistd.h>
#include <sys/socket.h>

namespace crypto {
    Channel::Channel(int descriptor) : descriptor_(descriptor) {
        if (descriptor_ < 0) {
            throw std::invalid_argument("invalid descriptor");
        }
    }

    Channel::~Channel() noexcept {
        Close();
    }

    void Channel::Close() noexcept {
        if (descriptor_ >= 0) {
            close(std::exchange(descriptor_, -1));
        }
    }

    void Channel::SendAll(std::span<const std::byte> data) const {
        std::size_t offset = 0;

        while (offset < data.size()) {
            const auto count = send(descriptor_, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);

            if (count < 0) {
                if (errno == EINTR) {
                    continue;
                }

                throw std::system_error(errno, std::system_category(), "send");
            }

            if (count == 0) {
                throw std::runtime_error("channel closed while sending");
            }

            offset += static_cast<std::size_t>(count);
        }
    }

    void Channel::ReceiveAll(std::span<std::byte> data) const {
        std::size_t offset = 0;

        while (offset < data.size()) {
            const auto count = recv(descriptor_, data.data() + offset, data.size() - offset, 0);

            if (count < 0) {
                if (errno == EINTR) {
                    continue;
                }

                throw std::system_error(errno, std::system_category(), "receive");
            }

            if (count == 0) {
                throw std::runtime_error("channel closed while receiving");
            }

            offset += static_cast<std::size_t>(count);
        }
    }

    void Channel::Send(std::span<const std::byte> data) const {
        if (data.size() > kMaxMsgSize) {
            throw std::length_error("data size is too big");
        }

        const auto size = static_cast<std::uint32_t>(data.size());

        const std::array header{
            static_cast<std::byte>((size >> 24) & 0xFF),
            static_cast<std::byte>((size >> 16) & 0xFF),
            static_cast<std::byte>((size >> 8) & 0xFF),
            static_cast<std::byte>((size >> 0) & 0xFF)
        };

        SendAll(header);
        SendAll(data);
    }

    std::vector<std::byte> Channel::Receive() const {
        std::array<std::byte, 4> header{};
        ReceiveAll(header);

        std::uint32_t size = 0;

        for (const auto byte: header) {
            size = (size << 8) | static_cast<std::uint32_t>(byte);
        }

        if (size > kMaxMsgSize) {
            throw std::length_error("receiving msg is too big");
        }

        std::vector<std::byte> data(size);
        ReceiveAll(data);

        return data;
    }
}
