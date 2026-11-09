#include "test_support.hpp"
#include "gf256.hpp"
#include <gtest/gtest.h>
#include <tuple>

using namespace test_support;
using crypto::cipher::Rijndael;
namespace {
constexpr auto mod = std::byte{0x1b};
}
class AESVector : public testing::TestWithParam<std::tuple<std::string, std::string>> {};
TEST_P(AESVector, EncryptAndDecryptKnownAnswerIndependently) {
    const auto& [key, expected] = GetParam();
    Rijndael cipher(16, mod);
    cipher.SetKey(Hex(key));
    const auto plain = Hex("00112233445566778899aabbccddeeff");
    EXPECT_EQ(cipher.EncryptBlock(plain), Hex(expected));
    EXPECT_EQ(cipher.DecryptBlock(Hex(expected)), plain);
}
INSTANTIATE_TEST_SUITE_P(Fips197, AESVector, testing::Values(
    std::tuple{"000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"},
    std::tuple{"000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"},
    std::tuple{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"}
));
class RijndaelConfiguration : public testing::TestWithParam<std::tuple<int, int, std::byte>> {};
TEST_P(RijndaelConfiguration, RoundTripAndKeyReplacement) {
    const auto [block_size, key_size, modulus] = GetParam();
    Rijndael cipher(block_size, modulus);
    const auto block = Data(block_size);
    auto key = Data(key_size);
    cipher.SetKey(key);
    const auto encrypted = cipher.EncryptBlock(block);
    EXPECT_EQ(cipher.DecryptBlock(encrypted), block);
    EXPECT_EQ(cipher.EncryptBlock(block), encrypted);
    key[0] ^= std::byte{1};
    cipher.SetKey(key);
    EXPECT_NE(cipher.EncryptBlock(block), encrypted);
    EXPECT_EQ(cipher.DecryptBlock(cipher.EncryptBlock(block)), block);
    key[0] ^= std::byte{1};
    cipher.SetKey(key);
    EXPECT_EQ(cipher.EncryptBlock(block), encrypted);
}
INSTANTIATE_TEST_SUITE_P(AllSizesAndModuli, RijndaelConfiguration, testing::Combine(
    testing::Values(16,24,32), testing::Values(16,24,32),
    testing::ValuesIn(crypto::gf256::GF256::IrreducibleCollection())));
TEST(Rijndael, RejectsInvalidBlockSizesAndModulus) {
    for (const auto size : {0, 1, 15, 17, 20, 23, 25, 28, 31, 33}) {
        EXPECT_THROW((Rijndael(size, mod)), std::invalid_argument);
    }
    EXPECT_THROW((Rijndael(16, std::byte{0})), std::invalid_argument);
}
TEST(Rijndael, RejectsMissingKeyAndInvalidBlockOrKeyLengths) {
    Rijndael cipher(16, mod);
    EXPECT_THROW(cipher.EncryptBlock(Data(16)), std::logic_error);
    EXPECT_THROW(cipher.DecryptBlock(Data(16)), std::logic_error);
    cipher.SetKey(Data(16));
    const auto expected = cipher.EncryptBlock(Data(16));
    for (const auto size : {0, 1, 15, 17, 20, 23, 25, 28, 31, 33}) {
        EXPECT_THROW(cipher.SetKey(Data(size)), std::invalid_argument);
    }
    EXPECT_EQ(cipher.EncryptBlock(Data(16)), expected);
    for (const auto size : {0, 1, 15, 17, 24, 32}) {
        EXPECT_THROW(cipher.EncryptBlock(Data(size)), std::invalid_argument);
        EXPECT_THROW(cipher.DecryptBlock(Data(size)), std::invalid_argument);
    }
}

class WideRijndaelVector : public testing::TestWithParam<std::tuple<int, int, std::string>> {};
TEST_P(WideRijndaelVector, EncryptAndDecryptKnownAnswerIndependently) {
    const auto [block_size, key_size, expected] = GetParam();
    const auto key = Hex("2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe");
    const auto plain = Hex("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8");
    Rijndael cipher(block_size, mod);
    cipher.SetKey(std::span(key).first(key_size));
    const auto block = std::span(plain).first(block_size);
    EXPECT_EQ(cipher.EncryptBlock(block), Hex(expected));
    EXPECT_EQ(cipher.DecryptBlock(Hex(expected)), std::vector(block.begin(), block.end()));
}
INSTANTIATE_TEST_SUITE_P(GladmanVectors, WideRijndaelVector, testing::Values(
    std::tuple{24,16,"b24d275489e82bb8f7375e0d5fcdb1f481757c538b65148a"},
    std::tuple{24,24,"725ae43b5f3161de806a7c93e0bca93c967ec1ae1b71e1cf"},
    std::tuple{24,32,"0ebacf199e3315c2e34b24fcc7c46ef4388aa475d66c194c"},
    std::tuple{32,16,"7d15479076b69a46ffb3b3beae97ad8313f622f67fedb487de9f06b9ed9c8f19"},
    std::tuple{32,24,"5d7101727bb25781bf6715b0e6955282b9610e23a43c2eb062699f0ebf5887b2"},
    std::tuple{32,32,"a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a"}
));
