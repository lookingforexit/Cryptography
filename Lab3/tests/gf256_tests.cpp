#include "gf256.hpp"
#include <gtest/gtest.h>
#include <algorithm>

using crypto::gf256::GF256;
namespace {
constexpr auto mod = std::byte{0x1b};
static_assert(GF256::Add(std::byte{0x57}, std::byte{0x83}) == std::byte{0xd4});
static_assert(GF256::Multiply(std::byte{0x57}, std::byte{0x13}, mod) == std::byte{0xfe});
static_assert(GF256::Inverse(std::byte{0x53}, mod) == std::byte{0xca});
static_assert(GF256::IrreducibleCollection().size() == 30);

std::byte ReferenceMultiply(unsigned a, unsigned b, unsigned modulus) {
    unsigned product = 0;
    for (unsigned bit = 0; bit < 8; ++bit) {
        if (b & (1u << bit)) product ^= a << bit;
    }
    for (int bit = 14; bit >= 8; --bit) {
        if (product & (1u << bit)) product ^= (0x100 | modulus) << (bit - 8);
    }
    return static_cast<std::byte>(product);
}
}
TEST(GF256, AdditionForEveryPair) {
    for (unsigned a = 0; a < 256; ++a) for (unsigned b = 0; b < 256; ++b) {
        ASSERT_EQ(GF256::Add(std::byte(a), std::byte(b)), std::byte(a ^ b));
    }
}
TEST(GF256, IrreducibleCollectionMatchesKnownPolynomials) {
    constexpr std::array<unsigned, 30> expected{
        0x1b,0x1d,0x2b,0x2d,0x39,0x3f,0x4d,0x5f,0x63,0x65,
        0x69,0x71,0x77,0x7b,0x87,0x8b,0x8d,0x9f,0xa3,0xa9,
        0xb1,0xbd,0xc3,0xcf,0xd7,0xdd,0xe7,0xf3,0xf5,0xf9
    };
    auto actual = GF256::IrreducibleCollection();
    for (std::size_t i = 0; i < expected.size(); ++i) EXPECT_EQ(actual[i], std::byte(expected[i]));
    for (unsigned value = 0; value < 256; ++value) {
        EXPECT_EQ(GF256::IsIrreducible(std::byte(value)), std::ranges::find(expected, value) != expected.end());
    }
}
class FieldModulus : public testing::TestWithParam<std::byte> {};
TEST_P(FieldModulus, EveryProductMatchesPolynomialLongDivision) {
    for (unsigned a = 0; a < 256; ++a) for (unsigned b = 0; b < 256; ++b) {
        ASSERT_EQ(GF256::Multiply(std::byte(a), std::byte(b), GetParam()),
                  ReferenceMultiply(a, b, std::to_integer<unsigned>(GetParam())));
    }
}
TEST_P(FieldModulus, EveryNonzeroElementHasInverse) {
    for (unsigned value = 1; value < 256; ++value) {
        const auto inverse = GF256::Inverse(std::byte(value), GetParam());
        ASSERT_EQ(GF256::Multiply(std::byte(value), inverse, GetParam()), std::byte{1});
        ASSERT_EQ(GF256::Inverse(inverse, GetParam()), std::byte(value));
    }
    EXPECT_THROW(GF256::Inverse(std::byte{0}, GetParam()), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(AllIrreducibleModuli, FieldModulus, testing::ValuesIn(GF256::IrreducibleCollection()));
TEST(GF256, EveryReducibleModulusIsRejected) {
    for (unsigned m = 0; m < 256; ++m) if (!GF256::IsIrreducible(std::byte(m))) {
        EXPECT_THROW(GF256::Multiply(std::byte{0}, std::byte{1}, std::byte(m)), std::invalid_argument);
        EXPECT_THROW(GF256::Inverse(std::byte{1}, std::byte(m)), std::invalid_argument);
    }
}
