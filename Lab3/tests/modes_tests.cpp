#include "context.hpp"
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <gtest/gtest.h>


namespace {

std::vector<std::byte> Bytes(std::initializer_list<unsigned int> values) {
    std::vector<std::byte> result;
    result.reserve(values.size());

    for (const auto value : values) {
        result.push_back(static_cast<std::byte>(value));
    }

    return result;
}

class XorCipher final : public crypto::cipher::SymmetricCipher {
public:
    explicit XorCipher(std::size_t block_size = 4)
        : block_size_(block_size) {}

    void SetKey(std::span<const std::byte>) override {}

    [[nodiscard]]
    std::vector<std::byte> EncryptBlock(std::span<const std::byte> block) const override {
        std::vector<std::byte> result(block.begin(), block.end());

        for (auto& byte : result) {
            byte ^= std::byte{0xAA};
        }

        return result;
    }

    [[nodiscard]]
    std::vector<std::byte> DecryptBlock(std::span<const std::byte> block) const override {
        return EncryptBlock(block);
    }

    [[nodiscard]]
    std::size_t BlockSize() const override {
        return block_size_;
    }

private:
    std::size_t block_size_;
};

class EncryptOnlyXorCipher final : public crypto::cipher::SymmetricCipher {
public:
    void SetKey(std::span<const std::byte>) override {}

    [[nodiscard]]
    std::vector<std::byte> EncryptBlock(std::span<const std::byte> block) const override {
        std::vector<std::byte> result(block.begin(), block.end());

        for (auto& byte : result) {
            byte ^= std::byte{0x55};
        }

        return result;
    }

    [[nodiscard]]
    std::vector<std::byte> DecryptBlock(std::span<const std::byte>) const override {
        throw std::logic_error("DecryptBlock must not be used by this mode");
    }

    [[nodiscard]]
    std::size_t BlockSize() const override {
        return 4;
    }
};

std::vector<std::byte> Iv() {
    return Bytes({0x01, 0x02, 0x03, 0x04});
}

std::vector<std::byte> RandomDeltaIv() {
    return Bytes({0x10, 0x20, 0x00, 0x03});
}

void ExpectRoundTrip(
    crypto::modes::CipherMode cipher_mode,
    std::span<const std::byte> iv = {}
) {
    XorCipher cipher;
    const auto input = Bytes({0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70});

    auto mode = crypto::modes::MakeCipherModeStrategy(cipher_mode, iv);

    const auto encrypted = mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7);
    const auto decrypted = mode->Decrypt(cipher, encrypted, crypto::padding::PaddingMode::PKCS7);

    EXPECT_EQ(decrypted, input);
}

void ExpectEncryptOnlyRoundTrip(
    crypto::modes::CipherMode cipher_mode,
    std::span<const std::byte> iv
) {
    EncryptOnlyXorCipher cipher;
    const auto input = Bytes({0x10, 0x20, 0x30, 0x40, 0x50});

    auto mode = crypto::modes::MakeCipherModeStrategy(cipher_mode, iv);

    const auto encrypted = mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7);
    const auto decrypted = mode->Decrypt(cipher, encrypted, crypto::padding::PaddingMode::PKCS7);

    EXPECT_EQ(decrypted, input);
}

std::vector<std::byte> GenerateLargeInput(std::size_t size) {
    std::vector<std::byte> input;
    input.reserve(size);

    for (std::size_t i = 0; i < size; ++i) {
        input.push_back(static_cast<std::byte>((i * 31 + 17) & 0xFF));
    }

    return input;
}

void ExpectLargeRoundTrip(
    crypto::modes::CipherMode cipher_mode,
    std::span<const std::byte> iv = {}
) {
    XorCipher cipher;
    const auto input = GenerateLargeInput(16 * 1024 + 3);

    auto mode = crypto::modes::MakeCipherModeStrategy(cipher_mode, iv);

    const auto encrypted = mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7);
    const auto decrypted = mode->Decrypt(cipher, encrypted, crypto::padding::PaddingMode::PKCS7);

    EXPECT_EQ(decrypted, input);
}

}

TEST(Modes, EcbDecryptsEncryptedData) {
    ExpectRoundTrip(crypto::modes::CipherMode::ECB);
}

TEST(Modes, CbcDecryptsEncryptedData) {
    const auto iv = Iv();

    ExpectRoundTrip(crypto::modes::CipherMode::CBC, iv);
}

TEST(Modes, PcbcDecryptsEncryptedData) {
    const auto iv = Iv();

    ExpectRoundTrip(crypto::modes::CipherMode::PCBC, iv);
}

TEST(Modes, CfbDecryptsEncryptedData) {
    const auto iv = Iv();

    ExpectRoundTrip(crypto::modes::CipherMode::CFB, iv);
}

TEST(Modes, OfbDecryptsEncryptedData) {
    const auto iv = Iv();

    ExpectRoundTrip(crypto::modes::CipherMode::OFB, iv);
}

TEST(Modes, CtrDecryptsEncryptedData) {
    const auto iv = Iv();

    ExpectRoundTrip(crypto::modes::CipherMode::CTR, iv);
}

TEST(Modes, RandomDeltaDecryptsEncryptedData) {
    const auto iv = RandomDeltaIv();

    ExpectRoundTrip(crypto::modes::CipherMode::RandomDelta, iv);
}

TEST(Modes, CfbDecryptUsesEncryptBlock) {
    const auto iv = Iv();

    ExpectEncryptOnlyRoundTrip(crypto::modes::CipherMode::CFB, iv);
}

TEST(Modes, OfbDecryptUsesEncryptBlock) {
    const auto iv = Iv();

    ExpectEncryptOnlyRoundTrip(crypto::modes::CipherMode::OFB, iv);
}

TEST(Modes, CtrDecryptUsesEncryptBlock) {
    const auto iv = Iv();

    ExpectEncryptOnlyRoundTrip(crypto::modes::CipherMode::CTR, iv);
}

TEST(Modes, RandomDeltaDecryptUsesEncryptBlock) {
    const auto iv = RandomDeltaIv();

    ExpectEncryptOnlyRoundTrip(crypto::modes::CipherMode::RandomDelta, iv);
}

TEST(Modes, EcbRejectsIv) {
    const auto iv = Iv();

    EXPECT_THROW(
        static_cast<void>(crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::ECB, iv)),
        std::invalid_argument
    );
}

TEST(Modes, RejectsExtraParameters) {
    const auto iv = Iv();
    const std::vector<std::vector<std::byte>> extra_parameters{
        Bytes({0x01, 0x02, 0x03, 0x04})
    };

    EXPECT_THROW(
        static_cast<void>(crypto::modes::MakeCipherModeStrategy(
            crypto::modes::CipherMode::CBC,
            iv,
            extra_parameters
        )),
        std::invalid_argument
    );
}

TEST(Modes, CbcRejectsInvalidIvSize) {
    XorCipher cipher;
    const auto input = Bytes({0x10, 0x20, 0x30});
    const auto invalid_iv = Bytes({0x01, 0x02});

    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::CBC, invalid_iv);

    EXPECT_THROW(
        static_cast<void>(mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7)),
        std::invalid_argument
    );
}

TEST(Modes, DecryptRejectsUnalignedData) {
    XorCipher cipher;
    const auto iv = Iv();
    const auto encrypted = Bytes({0x10, 0x20, 0x30});

    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::CTR, iv);

    EXPECT_THROW(
        static_cast<void>(mode->Decrypt(cipher, encrypted, crypto::padding::PaddingMode::PKCS7)),
        std::invalid_argument
    );
}

TEST(Modes, RandomDeltaRejectsOddBlockSize) {
    XorCipher cipher(3);
    const auto input = Bytes({0x10, 0x20, 0x30});
    const auto iv = Bytes({0x01, 0x02, 0x03});

    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::RandomDelta, iv);

    EXPECT_THROW(
        static_cast<void>(mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7)),
        std::invalid_argument
    );
}

TEST(Modes, CbcDoesNotProduceEqualBlocksForEqualPlainBlocks) {
    XorCipher cipher;
    const auto iv = Iv();
    const auto input = Bytes({
        0x10, 0x20, 0x30, 0x40,
        0x10, 0x20, 0x30, 0x40
    });

    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::CBC, iv);
    const auto encrypted = mode->Encrypt(cipher, input, crypto::padding::PaddingMode::Zeros);

    ASSERT_GE(encrypted.size(), 8);
    EXPECT_FALSE(std::equal(encrypted.begin(), encrypted.begin() + 4, encrypted.begin() + 4));
}

TEST(Modes, EcbLargeInputRoundTripPreservesBlockOrder) {
    ExpectLargeRoundTrip(crypto::modes::CipherMode::ECB);
}

TEST(Modes, CbcLargeInputRoundTripPreservesBlockOrder) {
    const auto iv = Iv();

    ExpectLargeRoundTrip(crypto::modes::CipherMode::CBC, iv);
}

TEST(Modes, CtrLargeInputRoundTripPreservesBlockOrder) {
    const auto iv = Iv();

    ExpectLargeRoundTrip(crypto::modes::CipherMode::CTR, iv);
}

TEST(Modes, RandomDeltaLargeInputRoundTripPreservesBlockOrder) {
    const auto iv = RandomDeltaIv();

    ExpectLargeRoundTrip(crypto::modes::CipherMode::RandomDelta, iv);
}

TEST(Modes, RejectsUnknownMode) {
    EXPECT_THROW(crypto::modes::MakeCipherModeStrategy(static_cast<crypto::modes::CipherMode>(99)),
                 std::invalid_argument);
}

TEST(Modes, EveryModeRejectsZeroBlockSizeAndMalformedCiphertext) {
    for (int value = 0; value < 7; ++value) {
        const auto mode_value = static_cast<crypto::modes::CipherMode>(value);
        auto mode = crypto::modes::MakeCipherModeStrategy(mode_value, value == 0 ? std::vector<std::byte>{} : Iv());
        XorCipher invalid(0);
        EXPECT_THROW(mode->Encrypt(invalid, {}, crypto::padding::PaddingMode::PKCS7), std::invalid_argument);
        XorCipher valid;
        EXPECT_THROW(mode->Decrypt(valid, {}, crypto::padding::PaddingMode::PKCS7), std::invalid_argument);
        EXPECT_THROW(mode->Decrypt(valid, Bytes({1,2,3}), crypto::padding::PaddingMode::PKCS7), std::invalid_argument);
        if (value != 0) {
            auto bad_iv = crypto::modes::MakeCipherModeStrategy(mode_value, Bytes({1,2}));
            EXPECT_THROW(bad_iv->Encrypt(valid, Bytes({1}), crypto::padding::PaddingMode::PKCS7), std::invalid_argument);
            EXPECT_THROW(bad_iv->Decrypt(valid, Bytes({1,2,3,4}), crypto::padding::PaddingMode::PKCS7), std::invalid_argument);
        }
    }
}

namespace {
class WrongSizeCipher final : public crypto::cipher::SymmetricCipher {
public:
    void SetKey(std::span<const std::byte>) override {}
    std::size_t BlockSize() const override { return 4; }
    std::vector<std::byte> EncryptBlock(std::span<const std::byte>) const override { return {}; }
    std::vector<std::byte> DecryptBlock(std::span<const std::byte>) const override { return {}; }
};
class ThrowingCipher final : public crypto::cipher::SymmetricCipher {
public:
    void SetKey(std::span<const std::byte>) override {}
    std::size_t BlockSize() const override { return 4; }
    std::vector<std::byte> EncryptBlock(std::span<const std::byte>) const override {
        throw std::runtime_error("cipher failed");
    }
    std::vector<std::byte> DecryptBlock(std::span<const std::byte>) const override {
        throw std::runtime_error("cipher failed");
    }
};
}
TEST(Modes, RejectsWrongCipherOutputSizeForEveryMode) {
    WrongSizeCipher cipher;
    for (int value = 0; value < 7; ++value) {
        auto mode = crypto::modes::MakeCipherModeStrategy(static_cast<crypto::modes::CipherMode>(value),
            value == 0 ? std::vector<std::byte>{} : Iv());
        EXPECT_THROW(mode->Encrypt(cipher, Bytes({1}), crypto::padding::PaddingMode::PKCS7), std::logic_error);
        EXPECT_THROW(mode->Decrypt(cipher, Bytes({1,2,3,4}), crypto::padding::PaddingMode::PKCS7), std::logic_error);
    }
}
TEST(Modes, PropagatesWorkerExceptionsInsteadOfTerminating) {
    ThrowingCipher cipher;
    const auto input = GenerateLargeInput(4096);
    for (auto value : {crypto::modes::CipherMode::ECB, crypto::modes::CipherMode::CBC,
                      crypto::modes::CipherMode::CFB, crypto::modes::CipherMode::CTR, crypto::modes::CipherMode::RandomDelta}) {
        auto mode = crypto::modes::MakeCipherModeStrategy(value,
            value == crypto::modes::CipherMode::ECB ? std::vector<std::byte>{} : Iv());
        EXPECT_THROW(mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7), std::runtime_error);
        EXPECT_THROW(mode->Decrypt(cipher, input, crypto::padding::PaddingMode::PKCS7), std::runtime_error);
    }
}
TEST(Modes, CounterCarriesAcrossBytesAndWrapsAtBlockWidth) {
    XorCipher cipher;
    const std::vector<std::byte> plain(12, std::byte{0});
    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::CTR,
                                                  Bytes({0xff,0xff,0xff,0xfe}));
    EXPECT_EQ(mode->Encrypt(cipher, plain, crypto::padding::PaddingMode::Zeros),
              Bytes({0x55,0x55,0x55,0x54, 0x55,0x55,0x55,0x55, 0xaa,0xaa,0xaa,0xaa}));
}
TEST(Modes, RandomDeltaUsesSecondHalfOfIvAndCarriesAcrossBytes) {
    XorCipher cipher;
    const std::vector<std::byte> plain(12, std::byte{0});
    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::RandomDelta,
                                                  Bytes({0xff,0xff,0xff,0xff}));
    EXPECT_EQ(mode->Encrypt(cipher, plain, crypto::padding::PaddingMode::Zeros),
              Bytes({0x55,0x55,0x55,0x55, 0xaa,0xaa,0x55,0x54, 0xaa,0xab,0x55,0x57}));
}
TEST(Modes, PcbcMatchesManuallyCalculatedBlocks) {
    XorCipher cipher;
    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::PCBC, Iv());
    const auto plain = Bytes({0x10,0x20,0x30,0x40, 0x50,0x60,0x70,0x80});
    const auto expected = Bytes({0xbb,0x88,0x99,0xee, 0x51,0x62,0x73,0x84});
    EXPECT_EQ(mode->Encrypt(cipher, plain, crypto::padding::PaddingMode::Zeros), expected);
    EXPECT_EQ(mode->Decrypt(cipher, expected, crypto::padding::PaddingMode::Zeros), plain);
}

TEST(Modes, CfbLargeInputRoundTripPreservesBlockOrder) {
    ExpectLargeRoundTrip(crypto::modes::CipherMode::CFB, Iv());
}

TEST(Modes, CfbParallelDecryptUsesOnlyEncryptBlock) {
    EncryptOnlyXorCipher cipher;
    auto mode = crypto::modes::MakeCipherModeStrategy(crypto::modes::CipherMode::CFB, Iv());
    const auto input = GenerateLargeInput(64 * 1024 + 3);
    const auto encrypted = mode->Encrypt(cipher, input, crypto::padding::PaddingMode::PKCS7);
    EXPECT_EQ(mode->Decrypt(cipher, encrypted, crypto::padding::PaddingMode::PKCS7), input);
}
