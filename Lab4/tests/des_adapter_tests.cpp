#include "des_adapter.hpp"
#include "context.hpp"

#include <array>
#include <cstddef>
#include <memory>
#include <vector>
#include <gtest/gtest.h>

namespace {
constexpr std::array key{
    std::byte{0x13}, std::byte{0x34}, std::byte{0x57}, std::byte{0x79},
    std::byte{0x9B}, std::byte{0xBC}, std::byte{0xDF}, std::byte{0xF1}
};
constexpr std::array plaintext{
    std::byte{0x01}, std::byte{0x23}, std::byte{0x45}, std::byte{0x67},
    std::byte{0x89}, std::byte{0xAB}, std::byte{0xCD}, std::byte{0xEF}
};
constexpr std::array ciphertext{
    std::byte{0x85}, std::byte{0xE8}, std::byte{0x13}, std::byte{0x54},
    std::byte{0x0F}, std::byte{0x0A}, std::byte{0xB4}, std::byte{0x05}
};

TEST(DESAdapter, EncryptsAndDecryptsKnownVectorThroughCommonInterface) {
    std::unique_ptr<crypto::cipher::SymmetricCipher> cipher =
        std::make_unique<crypto::cipher::DESAdapter>();
    cipher->SetKey(key);
    EXPECT_EQ(cipher->BlockSize(), 8U);
    EXPECT_EQ(cipher->EncryptBlock(plaintext),
              (std::vector<std::byte>{ciphertext.begin(), ciphertext.end()}));
    EXPECT_EQ(cipher->DecryptBlock(ciphertext),
              (std::vector<std::byte>{plaintext.begin(), plaintext.end()}));
}

TEST(DESAdapter, WorksWithLab3ContextAndCbcPadding) {
    constexpr std::array iv{
        std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
        std::byte{0x05}, std::byte{0x06}, std::byte{0x07}, std::byte{0x08}
    };
    const std::vector input{
        std::byte{0x41}, std::byte{0x42}, std::byte{0x43}, std::byte{0x00},
        std::byte{0x44}, std::byte{0x45}, std::byte{0x46}, std::byte{0x47},
        std::byte{0x00}
    };
    crypto::context::SymmetricCipherContext sender(
        std::make_unique<crypto::cipher::DESAdapter>(), key,
        crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7, iv
    );
    crypto::context::SymmetricCipherContext receiver(
        std::make_unique<crypto::cipher::DESAdapter>(), key,
        crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7, iv
    );
    std::vector<std::byte> encrypted;
    sender.EncryptAsync(input, encrypted).get();
    EXPECT_EQ(encrypted.size(), 16U);
    std::vector<std::byte> decrypted;
    receiver.DecryptAsync(encrypted, decrypted).get();
    EXPECT_EQ(decrypted, input);
}
}
