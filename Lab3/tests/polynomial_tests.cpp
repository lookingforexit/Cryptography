#include "polynomial.hpp"
#include <gtest/gtest.h>
#include <bit>
#include <limits>
#include <stdexcept>

namespace crypto::polynomial {
    namespace {
        unsigned Remainder(unsigned a, unsigned b) {
            while (a && std::bit_width(a) >= std::bit_width(b)) {
                a ^= b << (std::bit_width(a) - std::bit_width(b));
            }
            return a;
        }
        unsigned Product(unsigned a, unsigned b) {
            unsigned result = 0;
            for (unsigned bit = 0; bit < 8; ++bit) {
                if (b & (1u << bit)) {
                    result ^= a << bit;
                }
            }
            return result;
        }
    }
    TEST(BinaryPolynomial, PowersInSameByteAndDescendingOrder) {
        EXPECT_EQ(BinaryPolynomial::FromPowers({3, 1, 0}), BinaryPolynomial{0b1011});
        EXPECT_EQ(BinaryPolynomial::FromPowers({8, 4, 3, 1, 0}), BinaryPolynomial{0x11B});
        EXPECT_EQ(BinaryPolynomial::FromPowers({0, 0, 8, 8}), BinaryPolynomial::FromPowers({0, 8}));
    }
    TEST(BinaryPolynomial, LeftShiftPreservesCarryFromPreviousByte) {
        EXPECT_EQ(BinaryPolynomial{0x0180} << 1, BinaryPolynomial{0x0300});
    }
    TEST(BinaryPolynomial, RightShiftUsesNextByteAndStopsAtEnd) {
        EXPECT_EQ(BinaryPolynomial{0x0100} >> 1, BinaryPolynomial{0x0080});
        EXPECT_EQ(BinaryPolynomial{0x0181} >> 1, BinaryPolynomial{0x00C0});
        EXPECT_TRUE((BinaryPolynomial{1} >> std::numeric_limits<std::size_t>::max()).IsZero());
    }
    TEST(BinaryPolynomial, XorDifferentLengthsAndSelf) {
        EXPECT_EQ(BinaryPolynomial{0x100} ^ BinaryPolynomial{1}, BinaryPolynomial{0x101});
        EXPECT_EQ(BinaryPolynomial{1} ^ BinaryPolynomial{0x100}, BinaryPolynomial{0x101});
        BinaryPolynomial p{0x101};
        p ^= p;
        EXPECT_TRUE(p.IsZero());
    }
    TEST(BinaryPolynomial, CanonicalZeroAndEquality) {
        EXPECT_TRUE(BinaryPolynomial{}.IsZero());
        EXPECT_TRUE(BinaryPolynomial{0}.IsZero());
        EXPECT_EQ(BinaryPolynomial(std::vector<std::byte>{std::byte{1}, std::byte{0}}), BinaryPolynomial{1});
        EXPECT_TRUE(BinaryPolynomial(std::vector<std::byte>(3)).IsZero());
        EXPECT_THROW(BinaryPolynomial{}.Degree(), std::invalid_argument);
        EXPECT_EQ(BinaryPolynomial{1}.Degree(), 0);
        EXPECT_FALSE(BinaryPolynomial{}.Bit(1234));
    }
    TEST(BinaryPolynomial, EveryPairOfBytePolynomials) {
        for (unsigned a = 0; a < 256; ++a) {
            for (unsigned b = 0; b < 256; ++b) {
                ASSERT_EQ(BinaryPolynomial{a} ^ BinaryPolynomial{b}, BinaryPolynomial{a ^ b});
                ASSERT_EQ(BinaryPolynomial{a} * BinaryPolynomial{b}, BinaryPolynomial{Product(a, b)});
                if (b) {
                    ASSERT_EQ(BinaryPolynomial{a} % BinaryPolynomial{b}, BinaryPolynomial{Remainder(a, b)});
                }
                unsigned x = a, y = b;
                while (y) {
                    auto r = Remainder(x, y);
                    x = y;
                    y = r;
                }
                ASSERT_EQ(BinaryPolynomial::GCD(BinaryPolynomial{a}, BinaryPolynomial{b}), BinaryPolynomial{x});
            }
        }
    }
    TEST(BinaryPolynomial, Degree257ShiftsMultiplicationAndGcd) {
        const auto p = BinaryPolynomial::FromPowers({257, 128, 127, 64, 63, 8, 7, 0});
        for (auto shift : {0u, 1u, 7u, 8u, 9u, 63u, 64u, 65u, 128u, 512u}) {
            EXPECT_EQ((p << shift) >> shift, p);
            auto shifted = p >> shift;
            for (std::size_t bit = 0; bit < 300; ++bit) {
                EXPECT_EQ(shifted.Bit(bit), p.Bit(bit + shift));
            }
        }
        EXPECT_TRUE(((p * BinaryPolynomial{7}) % p).IsZero());
        EXPECT_EQ(BinaryPolynomial::GCD(p, p * BinaryPolynomial{7}), p);
    }
    TEST(BinaryPolynomial, AliasingAndZeroDivisor) {
        BinaryPolynomial p{11};
        p *= p;
        EXPECT_EQ(p, BinaryPolynomial{11} * BinaryPolynomial{11});
        p %= p;
        EXPECT_TRUE(p.IsZero());
        EXPECT_TRUE(BinaryPolynomial::GCD(BinaryPolynomial{}, BinaryPolynomial{}).IsZero());
        EXPECT_THROW(BinaryPolynomial{1} % BinaryPolynomial{}, std::invalid_argument);
    }


    TEST(BinaryPolynomial, EmptyPowersProduceZero) {
        EXPECT_EQ(BinaryPolynomial::FromPowers({}), BinaryPolynomial{});
    }

    TEST(BinaryPolynomial, BytesAreLittleEndian) {
        const BinaryPolynomial value(std::vector<std::byte>{std::byte{0x80}, std::byte{0x01}, std::byte{0}});
        EXPECT_EQ(value, BinaryPolynomial{0x180});
        EXPECT_EQ(value.Degree(), 8u);
        EXPECT_TRUE(value.Bit(7));
        EXPECT_TRUE(value.Bit(8));
        EXPECT_FALSE(value.Bit(9));
    }

    TEST(BinaryPolynomial, BitOutsideStorageIsZero) {
        EXPECT_FALSE(BinaryPolynomial{1}.Bit(std::numeric_limits<std::size_t>::max()));
    }

    TEST(BinaryPolynomial, ZeroShiftsStayZero) {
        EXPECT_TRUE((BinaryPolynomial{} << 100).IsZero());
        EXPECT_TRUE((BinaryPolynomial{} >> 100).IsZero());
    }

    TEST(BinaryPolynomial, ShiftingByZeroPreservesValue) {
        const auto value = BinaryPolynomial::FromPowers({128, 65, 0});
        EXPECT_EQ(value << 0, value);
        EXPECT_EQ(value >> 0, value);
    }

    TEST(BinaryPolynomial, MultiplicationByZeroAndOne) {
        const auto value = BinaryPolynomial::FromPowers({128, 65, 0});
        EXPECT_TRUE((value * BinaryPolynomial{}).IsZero());
        EXPECT_TRUE((BinaryPolynomial{} * value).IsZero());
        EXPECT_EQ(value * BinaryPolynomial{1}, value);
        EXPECT_EQ(BinaryPolynomial{1} * value, value);
    }

    TEST(BinaryPolynomial, RemainderBoundaries) {
        EXPECT_EQ(BinaryPolynomial{3} % BinaryPolynomial{11}, BinaryPolynomial{3});
        EXPECT_TRUE((BinaryPolynomial{11} % BinaryPolynomial{1}).IsZero());
        EXPECT_TRUE((BinaryPolynomial{} % BinaryPolynomial{11}).IsZero());
        EXPECT_THROW(BinaryPolynomial{} % BinaryPolynomial{}, std::invalid_argument);
    }

    TEST(BinaryPolynomial, GcdWithZeroAndOne) {
        const auto value = BinaryPolynomial::FromPowers({128, 65, 0});
        EXPECT_EQ(BinaryPolynomial::GCD(value, BinaryPolynomial{}), value);
        EXPECT_EQ(BinaryPolynomial::GCD(BinaryPolynomial{}, value), value);
        EXPECT_EQ(BinaryPolynomial::GCD(value, BinaryPolynomial{1}), BinaryPolynomial{1});
    }

    TEST(BinaryPolynomial, OperationsDoNotChangeOperands) {
        const BinaryPolynomial lhs{11};
        const BinaryPolynomial rhs{7};
        const auto sum = lhs ^ rhs;
        const auto product = lhs * rhs;
        const auto remainder = lhs % rhs;
        const auto left = lhs << 10;
        const auto right = rhs >> 1;
        EXPECT_EQ(lhs, BinaryPolynomial{11});
        EXPECT_EQ(rhs, BinaryPolynomial{7});
        EXPECT_EQ(sum, BinaryPolynomial{12});
        EXPECT_EQ(product % lhs, BinaryPolynomial{});
        EXPECT_LT(remainder.Degree(), rhs.Degree());
        EXPECT_EQ(left >> 10, lhs);
        EXPECT_EQ(right, BinaryPolynomial{3});
    }

    TEST(BinaryPolynomial, CompoundOperatorsReturnSameObject) {
        BinaryPolynomial value{11};
        EXPECT_EQ(&(value <<= 1), &value);
        EXPECT_EQ(&(value >>= 1), &value);
        EXPECT_EQ(&(value ^= BinaryPolynomial{1}), &value);
        EXPECT_EQ(&(value *= BinaryPolynomial{1}), &value);
        EXPECT_EQ(&(value %= BinaryPolynomial{19}), &value);
    }
}
