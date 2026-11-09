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

}

TEST(Padding, AddsZerosPaddingToBlockBoundary) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE});

    const auto result = crypto::padding::AddPadding(input, 8, crypto::padding::PaddingMode::Zeros);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00, 0x00, 0x00}));
}

TEST(Padding, DoesNotAddZerosPaddingWhenAlreadyAligned) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD});

    const auto result = crypto::padding::AddPadding(input, 4, crypto::padding::PaddingMode::Zeros);

    EXPECT_EQ(result, input);
}

TEST(Padding, RemovesZerosPaddingFromEnd) {
    const auto input = Bytes({0xAA, 0xBB, 0x00, 0x00});

    const auto result = crypto::padding::RemovePadding(input, 4, crypto::padding::PaddingMode::Zeros);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB}));
}

TEST(Padding, ThrowsOnZeroBlockSizeForZerosPadding) {
    const auto input = Bytes({0xAA});

    EXPECT_THROW(
        static_cast<void>(crypto::padding::AddPadding(input, 0, crypto::padding::PaddingMode::Zeros)),
        std::invalid_argument
    );
}

TEST(Padding, ThrowsWhenZerosPaddedDataSizeIsNotBlockAligned) {
    const auto input = Bytes({0xAA, 0xBB, 0x00});

    EXPECT_THROW(
        static_cast<void>(crypto::padding::RemovePadding(input, 4, crypto::padding::PaddingMode::Zeros)),
        std::invalid_argument
    );
}

TEST(Padding, AddsPkcs7Padding) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE});

    const auto result = crypto::padding::AddPadding(input, 8, crypto::padding::PaddingMode::PKCS7);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03, 0x03, 0x03}));
}

TEST(Padding, AddsFullPkcs7BlockWhenAlreadyAligned) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD});

    const auto result = crypto::padding::AddPadding(input, 4, crypto::padding::PaddingMode::PKCS7);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0x04, 0x04, 0x04, 0x04}));
}

TEST(Padding, RemovesPkcs7Padding) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0x03, 0x03, 0x03});

    const auto result = crypto::padding::RemovePadding(input, 6, crypto::padding::PaddingMode::PKCS7);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC}));
}

TEST(Padding, ThrowsOnInvalidPkcs7PaddingBytes) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0x03, 0x00, 0x03});

    EXPECT_THROW(
        static_cast<void>(crypto::padding::RemovePadding(input, 6, crypto::padding::PaddingMode::PKCS7)),
        std::invalid_argument
    );
}

TEST(Padding, AddsAnsiX923Padding) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE});

    const auto result = crypto::padding::AddPadding(input, 8, crypto::padding::PaddingMode::ANSIX923);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00, 0x00, 0x03}));
}

TEST(Padding, AddsFullAnsiX923BlockWhenAlreadyAligned) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD});

    const auto result = crypto::padding::AddPadding(input, 4, crypto::padding::PaddingMode::ANSIX923);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x04}));
}

TEST(Padding, RemovesAnsiX923Padding) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x03});

    const auto result = crypto::padding::RemovePadding(input, 6, crypto::padding::PaddingMode::ANSIX923);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC}));
}

TEST(Padding, ThrowsOnInvalidAnsiX923PaddingBytes) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0x00, 0xFF, 0x03});

    EXPECT_THROW(
        static_cast<void>(crypto::padding::RemovePadding(input, 6, crypto::padding::PaddingMode::ANSIX923)),
        std::invalid_argument
    );
}

TEST(Padding, AddsIso10126PaddingWithCorrectSizeByte) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD, 0xEE});

    const auto result = crypto::padding::AddPadding(input, 8, crypto::padding::PaddingMode::ISO10126);

    ASSERT_EQ(result.size(), 8);
    EXPECT_TRUE(std::equal(input.begin(), input.end(), result.begin()));
    EXPECT_EQ(result.back(), std::byte{0x03});
}

TEST(Padding, AddsFullIso10126BlockWhenAlreadyAligned) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0xDD});

    const auto result = crypto::padding::AddPadding(input, 4, crypto::padding::PaddingMode::ISO10126);

    ASSERT_EQ(result.size(), 8);
    EXPECT_TRUE(std::equal(input.begin(), input.end(), result.begin()));
    EXPECT_EQ(result.back(), std::byte{0x04});
}

TEST(Padding, RemovesIso10126Padding) {
    const auto input = Bytes({0xAA, 0xBB, 0xCC, 0x17, 0x81, 0x03});

    const auto result = crypto::padding::RemovePadding(input, 6, crypto::padding::PaddingMode::ISO10126);

    EXPECT_EQ(result, Bytes({0xAA, 0xBB, 0xCC}));
}

TEST(Padding, ThrowsOnZeroBlockSize) {
    const auto input = Bytes({0xAA});

    EXPECT_THROW(
        static_cast<void>(crypto::padding::AddPadding(input, 0, crypto::padding::PaddingMode::PKCS7)),
        std::invalid_argument
    );
}

TEST(Padding, ThrowsWhenPaddedDataSizeIsNotBlockAligned) {
    const auto input = Bytes({0xAA, 0xBB, 0x01});

    EXPECT_THROW(
        static_cast<void>(crypto::padding::RemovePadding(input, 4, crypto::padding::PaddingMode::PKCS7)),
        std::invalid_argument
    );
}

TEST(Padding, EmptyInputForEveryPadding) {
    for (auto mode : {crypto::padding::PaddingMode::Zeros, crypto::padding::PaddingMode::ANSIX923,
                     crypto::padding::PaddingMode::PKCS7, crypto::padding::PaddingMode::ISO10126}) {
        auto padded = crypto::padding::AddPadding({}, 16, mode);
        EXPECT_EQ(padded.size(), mode == crypto::padding::PaddingMode::Zeros ? 0 : 16);
        EXPECT_TRUE(crypto::padding::RemovePadding(padded, 16, mode).empty());
    }
}
TEST(Padding, RejectsUnknownPaddingAndInvalidSizes) {
    auto invalid = static_cast<crypto::padding::PaddingMode>(99);
    EXPECT_THROW(crypto::padding::AddPadding({}, 16, invalid), std::invalid_argument);
    EXPECT_THROW(crypto::padding::RemovePadding({}, 16, invalid), std::invalid_argument);
    for (auto mode : {crypto::padding::PaddingMode::ANSIX923, crypto::padding::PaddingMode::PKCS7,
                     crypto::padding::PaddingMode::ISO10126}) {
        EXPECT_THROW(crypto::padding::AddPadding({}, 256, mode), std::invalid_argument);
        EXPECT_THROW(crypto::padding::RemovePadding({}, 16, mode), std::invalid_argument);
        for (auto last : {0, 17, 255}) {
            std::vector<std::byte> data(16, std::byte(last));
            EXPECT_THROW(crypto::padding::RemovePadding(data, 16, mode), std::invalid_argument);
        }
    }
}
TEST(Padding, EveryRemainderAndSupportedRijndaelBlockSize) {
    for (const auto size : {16,24,32}) for (int length = 0; length <= 2 * size; ++length) {
        for (auto mode : {crypto::padding::PaddingMode::Zeros, crypto::padding::PaddingMode::ANSIX923,
                         crypto::padding::PaddingMode::PKCS7, crypto::padding::PaddingMode::ISO10126}) {
            std::vector<std::byte> input(length, std::byte{0x91});
            const auto padded = crypto::padding::AddPadding(input, size, mode);
            EXPECT_EQ(padded.size() % size, 0);
            EXPECT_EQ(crypto::padding::RemovePadding(padded, size, mode), input);
        }
    }
}
TEST(Padding, ZerosCannotPreserveOriginalTrailingZeros) {
    auto input = Bytes({1,2,0});
    auto padded = crypto::padding::AddPadding(input, 16, crypto::padding::PaddingMode::Zeros);
    EXPECT_EQ(crypto::padding::RemovePadding(padded, 16, crypto::padding::PaddingMode::Zeros), Bytes({1,2}));
    EXPECT_EQ(crypto::padding::RemovePadding(std::vector<std::byte>(16), 16,
        crypto::padding::PaddingMode::Zeros), Bytes({0}));
}
