#ifndef CRYPTOGRAPHY_CHANNEL_HPP
#define CRYPTOGRAPHY_CHANNEL_HPP

#include <vector>
#include <cstddef>
#include <span>

namespace crypto {
    class Channel final {
    public:
        explicit Channel(int descriptor);
        ~Channel() noexcept;

        Channel(const Channel& rhs) = delete;
        Channel& operator=(const Channel& rhs) = delete;

        Channel(Channel&& rhs) noexcept = delete;
        Channel& operator=(Channel&& rhs) noexcept = delete;

        void Close() noexcept;

        void Send(std::span<const std::byte> data) const;
        [[nodiscard]]
        std::vector<std::byte> Receive() const;

    private:
        static constexpr std::size_t kMaxMsgSize = 1024 * 1024;

        void SendAll(std::span<const std::byte> data) const;
        void ReceiveAll(std::span<std::byte> data) const;

    private:
        int descriptor_;
    };
}

#endif //CRYPTOGRAPHY_CHANNEL_HPP
