#ifndef CRYPTOGRAPHY_DES_ADAPTER_HPP
#define CRYPTOGRAPHY_DES_ADAPTER_HPP

#include <cstddef>
#include <memory>
#include <span>
#include <vector>
#include "cipher.hpp"

namespace crypto::cipher {
    class DESAdapter final : public SymmetricCipher {
    public:
        DESAdapter();
        ~DESAdapter() override;

        DESAdapter(const DESAdapter&) = delete;
        DESAdapter& operator=(const DESAdapter&) = delete;
        DESAdapter(DESAdapter&&) noexcept;
        DESAdapter& operator=(DESAdapter&&) noexcept;

        [[nodiscard]]
        std::vector<std::byte> EncryptBlock(std::span<const std::byte> block) const override;
        [[nodiscard]]
        std::vector<std::byte> DecryptBlock(std::span<const std::byte> block) const override;
        void SetKey(std::span<const std::byte> key) override;
        [[nodiscard]]
        std::size_t BlockSize() const override;

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif //CRYPTOGRAPHY_DES_ADAPTER_HPP
