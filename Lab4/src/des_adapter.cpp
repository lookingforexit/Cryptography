#include "des_adapter.hpp"

import crypto.des;

namespace crypto::cipher {
    class DESAdapter::Impl final {
    public:
        DES cipher;
    };

    DESAdapter::DESAdapter() : impl_(std::make_unique<Impl>()) {}
    DESAdapter::~DESAdapter() = default;
    DESAdapter::DESAdapter(DESAdapter&&) noexcept = default;
    DESAdapter& DESAdapter::operator=(DESAdapter&&) noexcept = default;

    std::vector<std::byte> DESAdapter::EncryptBlock(std::span<const std::byte> block) const {
        return impl_->cipher.EncryptBlock(block);
    }

    std::vector<std::byte> DESAdapter::DecryptBlock(std::span<const std::byte> block) const {
        return impl_->cipher.DecryptBlock(block);
    }

    void DESAdapter::SetKey(std::span<const std::byte> key) {
        impl_->cipher.SetKey(key);
    }

    std::size_t DESAdapter::BlockSize() const {
        return impl_->cipher.BlockSize();
    }
}
