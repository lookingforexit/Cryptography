#include "gf2n.hpp"

#include <gtest/gtest.h>

#include <array>
#include <bit>
#include <random>
#include <stdexcept>

namespace crypto::gf2n {
    namespace {
        unsigned Remainder(unsigned lhs, unsigned rhs) {
            while (lhs != 0 && std::bit_width(lhs) >= std::bit_width(rhs)) {
                lhs ^= rhs << (std::bit_width(lhs) - std::bit_width(rhs));
            }
            return lhs;
        }

        unsigned Product(unsigned lhs, unsigned rhs, unsigned mod) {
            unsigned result = 0;
            for (unsigned bit = 0; bit < 8; ++bit) {
                if ((rhs & (1u << bit)) != 0) {
                    result ^= lhs << bit;
                }
            }
            return Remainder(result, mod);
        }

        polynomial::BinaryPolynomial Random(std::size_t n, std::mt19937_64& generator) {
            std::vector<std::byte> bytes(n / 8 + (n % 8 != 0));
            for (auto& byte : bytes) {
                byte = static_cast<std::byte>(generator() & 255u);
            }
            if (n % 8 != 0) {
                bytes.back() &= static_cast<std::byte>((1u << (n % 8)) - 1u);
            }
            return polynomial::BinaryPolynomial{std::move(bytes)};
        }
    }

    TEST(GF2n, IrreducibilityMatchesTrialDivision) {
        for (unsigned mod = 2; mod < 1024; ++mod) {
            SCOPED_TRACE(mod);
            const auto degree = std::bit_width(mod) - 1;
            bool expected = true;
            for (unsigned divisor = 2; divisor < (1u << (degree / 2 + 1)); ++divisor) {
                if (Remainder(mod, divisor) == 0) {
                    expected = false;
                    break;
                }
            }
            ASSERT_EQ(GF2n::IsIrreducible(polynomial::BinaryPolynomial{mod}), expected);
        }
    }

    TEST(GF2n, ZeroAndOneAreNotIrreducible) {
        EXPECT_FALSE(GF2n::IsIrreducible(polynomial::BinaryPolynomial{}));
        EXPECT_FALSE(GF2n::IsIrreducible(polynomial::BinaryPolynomial{1}));
    }

    TEST(GF2n, RejectsZeroDegree) {
        EXPECT_THROW((BinaryField(0, polynomial::BinaryPolynomial{1})), std::invalid_argument);
    }

    TEST(GF2n, RejectsZeroModulus) {
        EXPECT_THROW((BinaryField(1, polynomial::BinaryPolynomial{})), std::invalid_argument);
    }

    TEST(GF2n, RejectsWrongModulusDegree) {
        EXPECT_THROW((BinaryField(1, polynomial::BinaryPolynomial{7})), std::invalid_argument);
        EXPECT_THROW((BinaryField(3, polynomial::BinaryPolynomial{7})), std::invalid_argument);
    }

    TEST(GF2n, RejectsReducibleModuli) {
        for (unsigned mod : {4u, 5u, 6u, 9u, 15u, 21u}) {
            EXPECT_THROW((BinaryField(std::bit_width(mod) - 1, polynomial::BinaryPolynomial{mod})),
                         std::invalid_argument);
        }
    }

    TEST(GF2n, KeepsItsOwnModulus) {
        polynomial::BinaryPolynomial mod{11};
        const BinaryField field(3, mod);
        mod ^= polynomial::BinaryPolynomial{1};
        EXPECT_EQ(field.ExtensionDegree(), 3u);
        EXPECT_EQ(field.Mod(), polynomial::BinaryPolynomial{11});
    }

    TEST(GF2n, BothLinearModuliDefineGF2) {
        for (std::size_t mod : {2u, 3u}) {
            const BinaryField field(1, polynomial::BinaryPolynomial{mod});
            EXPECT_EQ(GF2n::Inverse(polynomial::BinaryPolynomial{1}, field), polynomial::BinaryPolynomial{1});
            EXPECT_EQ(GF2n::Multiply(polynomial::BinaryPolynomial{1}, polynomial::BinaryPolynomial{1}, field),
                      polynomial::BinaryPolynomial{1});
        }
    }

    class FieldArithmetic : public testing::TestWithParam<unsigned> {};

    TEST_P(FieldArithmetic, EverySumAndProduct) {
        constexpr std::array<unsigned, 8> mods{3, 7, 11, 19, 37, 67, 131, 283};
        const auto n = GetParam();
        const BinaryField field(n, polynomial::BinaryPolynomial{mods[n - 1]});
        for (unsigned lhs = 0; lhs < (1u << n); ++lhs) {
            for (unsigned rhs = 0; rhs < (1u << n); ++rhs) {
                ASSERT_EQ(GF2n::Add(polynomial::BinaryPolynomial{lhs}, polynomial::BinaryPolynomial{rhs}),
                          polynomial::BinaryPolynomial{lhs ^ rhs});
                ASSERT_EQ(GF2n::Multiply(polynomial::BinaryPolynomial{lhs}, polynomial::BinaryPolynomial{rhs}, field),
                          polynomial::BinaryPolynomial{Product(lhs, rhs, mods[n - 1])});
            }
        }
    }

    TEST_P(FieldArithmetic, EveryInverse) {
        constexpr std::array<unsigned, 8> mods{3, 7, 11, 19, 37, 67, 131, 283};
        const auto n = GetParam();
        const BinaryField field(n, polynomial::BinaryPolynomial{mods[n - 1]});
        for (unsigned bits = 1; bits < (1u << n); ++bits) {
            const polynomial::BinaryPolynomial value{bits};
            const auto inverse = GF2n::Inverse(value, field);
            EXPECT_EQ(GF2n::Multiply(value, inverse, field), polynomial::BinaryPolynomial{1});
            EXPECT_EQ(GF2n::Inverse(inverse, field), value);
        }
    }

    TEST_P(FieldArithmetic, RejectsInvalidElements) {
        constexpr std::array<unsigned, 8> mods{3, 7, 11, 19, 37, 67, 131, 283};
        const auto n = GetParam();
        const BinaryField field(n, polynomial::BinaryPolynomial{mods[n - 1]});
        const auto invalid = polynomial::BinaryPolynomial::FromPowers({n});
        EXPECT_THROW(GF2n::Inverse(polynomial::BinaryPolynomial{}, field), std::invalid_argument);
        EXPECT_THROW(GF2n::Inverse(invalid, field), std::invalid_argument);
        EXPECT_THROW(GF2n::Multiply(invalid, polynomial::BinaryPolynomial{1}, field), std::invalid_argument);
        EXPECT_THROW(GF2n::Multiply(polynomial::BinaryPolynomial{1}, invalid, field), std::invalid_argument);
        EXPECT_THROW(GF2n::Multiply(polynomial::BinaryPolynomial{}, invalid, field), std::invalid_argument);
    }

    INSTANTIATE_TEST_SUITE_P(DegreesOneThroughEight, FieldArithmetic, testing::Range(1u, 9u));

    TEST(GF2n, InverseRegressionForX) {
        const BinaryField field(3, polynomial::BinaryPolynomial{11});
        EXPECT_EQ(GF2n::Inverse(polynomial::BinaryPolynomial{2}, field), polynomial::BinaryPolynomial{5});
    }

    TEST(GF2n, WideFieldLaws) {
        const std::array fields{BinaryField(65, polynomial::BinaryPolynomial::FromPowers({65, 18, 0})),
                                BinaryField(128, polynomial::BinaryPolynomial::FromPowers({128, 7, 2, 1, 0}))};
        std::mt19937_64 generator{42};
        for (const auto& field : fields) {
            for (unsigned iteration = 0; iteration < 50; ++iteration) {
                const auto a = Random(field.ExtensionDegree(), generator);
                const auto b = Random(field.ExtensionDegree(), generator);
                const auto c = Random(field.ExtensionDegree(), generator);
                const auto product = GF2n::Multiply(a, b, field);
                EXPECT_TRUE(product.IsZero() || product.Degree() < field.ExtensionDegree());
                EXPECT_EQ(product, GF2n::Multiply(b, a, field));
                EXPECT_EQ(GF2n::Multiply(product, c, field), GF2n::Multiply(a, GF2n::Multiply(b, c, field), field));
                EXPECT_EQ(GF2n::Multiply(a, GF2n::Add(b, c), field), GF2n::Add(product, GF2n::Multiply(a, c, field)));
                EXPECT_EQ(GF2n::Multiply(a, polynomial::BinaryPolynomial{1}, field), a);
                EXPECT_TRUE(GF2n::Multiply(a, polynomial::BinaryPolynomial{}, field).IsZero());
                EXPECT_TRUE(GF2n::Add(a, a).IsZero());
                if (!a.IsZero()) {
                    EXPECT_EQ(GF2n::Multiply(a, GF2n::Inverse(a, field), field), polynomial::BinaryPolynomial{1});
                }
            }
        }
    }
}
