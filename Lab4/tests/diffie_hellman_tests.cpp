#include "diffie_hellman.hpp"

#include <bit>
#include <cstddef>
#include <stdexcept>
#include <vector>
#include <gtest/gtest.h>

namespace {
    using DH = crypto::DiffieHellman;
    using BigInt = DH::BigInt;
}

// Для g=2, показателей 2 и 3 общий секрет равен 2^6=64.
TEST(DiffieHellman, MatchesKnownSharedSecret) {
    EXPECT_EQ(DH::CalcSharedSecret(BigInt{2}, BigInt{8}), BigInt{64});
    EXPECT_EQ(DH::CalcSharedSecret(BigInt{3}, BigInt{4}), BigInt{64});
}

// Проверяет независимую генерацию ключей и совпадение результатов двух участников.
TEST(DiffieHellman, ParticipantsAgreeForBothCiphers) {
    const auto sender = DH::GenerateKeyPair();
    const auto receiver = DH::GenerateKeyPair();
    const auto first = DH::CalcSharedSecret(sender.private_key, receiver.public_key);
    const auto second = DH::CalcSharedSecret(receiver.private_key, sender.public_key);
    ASSERT_EQ(first, second);
    for (const auto algorithm : {crypto::Algorithm::DES, crypto::Algorithm::RIJNDAEL}) {
        const auto key = DH::GetKey(first, algorithm);
        EXPECT_EQ(key, DH::GetKey(second, algorithm));
        EXPECT_EQ(key.size(), algorithm == crypto::Algorithm::DES ? 8U : 16U);
    }
}

// Проверяет порядок байтов, ведущие нули и преобразование больших чисел без потерь.
TEST(DiffieHellman, EncodesAndDecodesFixedWidthBigEndian) {
    const BigInt value{"0x0102030405060708090000"};
    const auto bytes = DH::Encode(value);
    ASSERT_EQ(bytes.size(), 256U);
    EXPECT_EQ(bytes.front(), std::byte{0});
    EXPECT_EQ(bytes[bytes.size() - 3], std::byte{9});
    EXPECT_EQ(bytes.back(), std::byte{0});
    EXPECT_EQ(DH::Decode(bytes), value);
    EXPECT_EQ(DH::Decode(DH::Encode(BigInt{0})), BigInt{0});
    const auto keys = DH::GenerateKeyPair();
    EXPECT_EQ(DH::Decode(DH::Encode(keys.public_key)), keys.public_key);
}

// Проверяет отклонение неверных размеров и чисел вне поля.
TEST(DiffieHellman, RejectsInvalidEncoding) {
    EXPECT_THROW((void)DH::Encode(BigInt{-1}), std::invalid_argument);
    EXPECT_THROW((void)DH::Encode(BigInt{1} << 2048), std::invalid_argument);
    EXPECT_THROW((void)DH::Decode(std::vector<std::byte>(255)), std::invalid_argument);
    EXPECT_THROW((void)DH::Decode(std::vector<std::byte>(257)), std::invalid_argument);
    EXPECT_THROW((void)DH::Decode(std::vector<std::byte>(256, std::byte{0xff})), std::invalid_argument);
}

// Проверяет недопустимые закрытые и открытые ключи.
TEST(DiffieHellman, RejectsInvalidKeys) {
    EXPECT_THROW((void)DH::CalcSharedSecret(BigInt{1}, BigInt{4}), std::invalid_argument);
    EXPECT_THROW((void)DH::CalcSharedSecret(BigInt{1} << 2048, BigInt{4}), std::invalid_argument);
    for (const BigInt& value : std::vector<BigInt>{BigInt{-1}, BigInt{0}, BigInt{1}, BigInt{1} << 2048}) {
        EXPECT_THROW((void)DH::CalcSharedSecret(BigInt{2}, value), std::invalid_argument);
    }
    EXPECT_THROW((void)DH::GetKey(BigInt{1}, crypto::Algorithm::DES), std::invalid_argument);
    EXPECT_THROW((void)DH::GetKey(BigInt{64}, static_cast<crypto::Algorithm>(99)), std::invalid_argument);
}

// Проверяет младшие байты ключа и нечётную чётность DES, включая прежнюю ошибку скобок.
TEST(DiffieHellman, ExtractsKeyAndSetsDesParity) {
    const BigInt secret{"0x112233445566778899aabbccddeeff00"};
    const std::vector<std::byte> expected{
        std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44},
        std::byte{0x55}, std::byte{0x66}, std::byte{0x77}, std::byte{0x88},
        std::byte{0x99}, std::byte{0xaa}, std::byte{0xbb}, std::byte{0xcc},
        std::byte{0xdd}, std::byte{0xee}, std::byte{0xff}, std::byte{0x00}
    };
    EXPECT_EQ(DH::GetKey(secret, crypto::Algorithm::RIJNDAEL), expected);
    const auto key = DH::GetKey(secret, crypto::Algorithm::DES);
    ASSERT_EQ(key.size(), 8U);
    for (std::size_t index = 0; index < key.size(); ++index) {
        const auto value = std::to_integer<unsigned int>(key[index]);
        EXPECT_EQ(std::popcount(value) % 2, 1);
        EXPECT_EQ(value & 0xfeU, std::to_integer<unsigned int>(expected[index + 8]) & 0xfeU);
    }
}
