#include "test_support.hpp"
#include <gtest/gtest.h>
#include <tuple>
using namespace test_support;
using crypto::modes::CipherMode;
using crypto::padding::PaddingMode;
class ModeVector : public testing::TestWithParam<std::tuple<CipherMode, std::string, std::string>> {};
TEST_P(ModeVector, EncryptAndDecryptKnownAnswers) {
    const auto& [mode, iv, expected] = GetParam();
    crypto::cipher::Rijndael cipher(16, std::byte{0x1b});
    cipher.SetKey(Hex("2b7e151628aed2a6abf7158809cf4f3c"));
    const auto plain = Hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    auto strategy = crypto::modes::MakeCipherModeStrategy(mode, Hex(iv));
    EXPECT_EQ(strategy->Encrypt(cipher, plain, PaddingMode::Zeros), Hex(expected));
    EXPECT_EQ(strategy->Decrypt(cipher, Hex(expected), PaddingMode::Zeros), plain);
}
INSTANTIATE_TEST_SUITE_P(Aes128, ModeVector, testing::Values(
    std::tuple{CipherMode::ECB, "", "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"},
    std::tuple{CipherMode::CBC, "000102030405060708090a0b0c0d0e0f", "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"},
    std::tuple{CipherMode::CFB, "000102030405060708090a0b0c0d0e0f", "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6"},
    std::tuple{CipherMode::OFB, "000102030405060708090a0b0c0d0e0f", "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed8259740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e"},
    std::tuple{CipherMode::CTR, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee"}
));
