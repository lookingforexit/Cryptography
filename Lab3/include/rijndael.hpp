#ifndef CRYPTOGRAPHY_RIJNDAEL_HPP
#define CRYPTOGRAPHY_RIJNDAEL_HPP

#include <cstddef>
#include <optional>
#include <array>

#include "cipher.hpp"

namespace crypto::cipher {
    class Rijndael final : public SymmetricCipher {
    public:
        Rijndael(std::size_t block_size, std::byte mod);

        [[nodiscard]]
        std::vector<std::byte> EncryptBlock(std::span<const std::byte> block) const override;
        [[nodiscard]]
        std::vector<std::byte> DecryptBlock(std::span<const std::byte> block) const override;

        void SetKey(std::span<const std::byte> key) override;

        [[nodiscard]]
        std::size_t BlockSize() const override;

    private:
        void InitializeTables();

    private:
        struct Tables {
            std::array<std::byte, 256> direct{};
            std::array<std::byte, 256> inverse{};
        };

    private:
        std::size_t nb_;
        std::byte mod_;

        std::vector<std::vector<std::byte>> round_keys_{};

        std::optional<Tables> tables_;
    };

}

#endif //CRYPTOGRAPHY_RIJNDAEL_HPP
