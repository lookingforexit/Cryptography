#include "factorization.hpp"

#include <gtest/gtest.h>

#include <bit>
#include <array>
#include <numeric>
#include <stdexcept>

namespace crypto::polynomial {
    namespace {
        std::vector<BinaryPolynomial> Multiply(const std::vector<BinaryPolynomial>& lhs,
                                               const std::vector<BinaryPolynomial>& rhs,
                                               const gf2n::BinaryField& field) {
            if (lhs.empty() || rhs.empty()) {
                return {};
            }

            std::vector<BinaryPolynomial> result(lhs.size() + rhs.size() - 1);
            for (std::size_t i = 0; i < lhs.size(); ++i) {
                for (std::size_t j = 0; j < rhs.size(); ++j) {
                    result[i + j] ^= gf2n::GF2n::Multiply(lhs[i], rhs[j], field);
                }
            }
            return result;
        }

        std::vector<BinaryPolynomial> Restore(const std::vector<PolynomialFactorization::Factor>& factors,
                                              const gf2n::BinaryField& field) {
            std::vector<BinaryPolynomial> result{BinaryPolynomial{1}};
            for (const auto& factor : factors) {
                for (std::size_t i = 0; i < factor.multiplicity; ++i) {
                    result = Multiply(result, factor.polynomial, field);
                }
            }
            return result;
        }

        std::vector<BinaryPolynomial> Coefficients(const BinaryPolynomial& polynomial) {
            std::vector<BinaryPolynomial> result(polynomial.Degree() + 1);
            for (std::size_t i = 0; i < result.size(); ++i) {
                result[i] = BinaryPolynomial{polynomial.Bit(i) ? 1u : 0u};
            }
            return result;
        }

        bool Contains(const std::vector<PolynomialFactorization::Factor>& factors,
                      const std::vector<BinaryPolynomial>& polynomial, std::size_t multiplicity) {
            for (const auto& factor : factors) {
                if (factor.polynomial == polynomial && factor.multiplicity == multiplicity) {
                    return true;
                }
            }
            return false;
        }

        unsigned Remainder(unsigned lhs, unsigned rhs) {
            while (lhs != 0 && std::bit_width(lhs) >= std::bit_width(rhs)) {
                lhs ^= rhs << (std::bit_width(lhs) - std::bit_width(rhs));
            }
            return lhs;
        }
    }

    TEST(Factorization, RejectsZero) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        std::mt19937_64 generator{42};
        EXPECT_THROW(PolynomialFactorization::Factorize(BinaryPolynomial{}, field, generator), std::invalid_argument);
    }

    TEST(Factorization, OneHasNoFactors) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(BinaryPolynomial{1}, field, generator);
        EXPECT_TRUE(result.empty());
        EXPECT_EQ(Restore(result, field), Coefficients(BinaryPolynomial{1}));
    }

    TEST(Factorization, LinearPolynomials) {
        const gf2n::BinaryField field(3, BinaryPolynomial{11});
        std::mt19937_64 generator{42};
        for (std::size_t bits = 2; bits <= 3; ++bits) {
            const BinaryPolynomial input{bits};
            const auto result = PolynomialFactorization::Factorize(input, field, generator);
            ASSERT_EQ(result.size(), 1u);
            EXPECT_TRUE(Contains(result, Coefficients(input), 1));
        }
    }

    TEST(Factorization, FactorsDependOnField) {
        const auto input = BinaryPolynomial::FromPowers({4, 2, 0});
        std::mt19937_64 generator{42};
        const auto binary =
            PolynomialFactorization::Factorize(input, gf2n::BinaryField(1, BinaryPolynomial{3}), generator);
        ASSERT_EQ(binary.size(), 1u);
        EXPECT_TRUE(Contains(binary, {BinaryPolynomial{1}, BinaryPolynomial{1}, BinaryPolynomial{1}}, 2));
        const auto extended =
            PolynomialFactorization::Factorize(input, gf2n::BinaryField(2, BinaryPolynomial{7}), generator);
        ASSERT_EQ(extended.size(), 2u);
        EXPECT_TRUE(Contains(extended, {BinaryPolynomial{2}, BinaryPolynomial{1}}, 2));
        EXPECT_TRUE(Contains(extended, {BinaryPolynomial{3}, BinaryPolynomial{1}}, 2));
    }

    TEST(Factorization, EveryBinaryPolynomialThroughDegreeNine) {
        const gf2n::BinaryField field(1, BinaryPolynomial{3});
        std::mt19937_64 generator{42};
        for (unsigned bits = 1; bits < 1024; ++bits) {
            SCOPED_TRACE(bits);
            const BinaryPolynomial input{bits};
            const auto result = PolynomialFactorization::Factorize(input, field, generator);
            ASSERT_EQ(Restore(result, field), Coefficients(input));
            for (std::size_t index = 0; index < result.size(); ++index) {
                const auto& factor = result[index];
                ASSERT_GT(factor.polynomial.size(), 1u);
                ASSERT_GT(factor.multiplicity, 0u);
                ASSERT_EQ(factor.polynomial.back(), BinaryPolynomial{1});
                for (std::size_t other = 0; other < index; ++other) {
                    ASSERT_NE(factor.polynomial, result[other].polynomial);
                }
                unsigned encoded = 0;
                for (std::size_t i = 0; i < factor.polynomial.size(); ++i) {
                    ASSERT_TRUE(factor.polynomial[i] == BinaryPolynomial{} ||
                                factor.polynomial[i] == BinaryPolynomial{1});
                    if (factor.polynomial[i] == BinaryPolynomial{1}) {
                        encoded |= 1u << i;
                    }
                }
                const auto degree = std::bit_width(encoded) - 1;
                for (unsigned divisor = 2; divisor < (1u << (degree / 2 + 1)); ++divisor) {
                    ASSERT_NE(Remainder(encoded, divisor), 0u);
                }
            }
        }
    }

    TEST(Factorization, SplitsQuadraticsOverGF4) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        std::mt19937_64 generator{42};
        const BinaryPolynomial input{31};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 2u);
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{1}, BinaryPolynomial{2}, BinaryPolynomial{1}}, 1));
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{1}, BinaryPolynomial{3}, BinaryPolynomial{1}}, 1));
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    TEST(Factorization, MixedDegreesAndMultiplicities) {
        const gf2n::BinaryField field(1, BinaryPolynomial{3});
        const BinaryPolynomial linear{3};
        const BinaryPolynomial quadratic{7};
        const BinaryPolynomial cubic{11};
        const auto input = linear * linear * quadratic * quadratic * quadratic * cubic;
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 3u);
        EXPECT_TRUE(Contains(result, Coefficients(linear), 2));
        EXPECT_TRUE(Contains(result, Coefficients(quadratic), 3));
        EXPECT_TRUE(Contains(result, Coefficients(cubic), 1));
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    TEST(Factorization, DifferentSeedsGiveSameFactors) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        const auto input = BinaryPolynomial{2} * BinaryPolynomial{3} * BinaryPolynomial{7};
        for (unsigned seed = 0; seed < 100; ++seed) {
            SCOPED_TRACE(seed);
            std::mt19937_64 generator{seed};
            const auto result = PolynomialFactorization::Factorize(input, field, generator);
            ASSERT_EQ(result.size(), 4u);
            for (std::size_t coefficient = 0; coefficient < 4; ++coefficient) {
                EXPECT_TRUE(Contains(result, {BinaryPolynomial{coefficient}, BinaryPolynomial{1}}, 1));
            }
            EXPECT_EQ(Restore(result, field), Coefficients(input));
        }
    }

    TEST(Factorization, ZeroDerivativeAndDegree128) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        std::mt19937_64 generator{42};
        const auto input = BinaryPolynomial::FromPowers({128, 0});
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 1u);
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{1}, BinaryPolynomial{1}}, 128));
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    TEST(Factorization, PowerOfX) {
        const gf2n::BinaryField field(3, BinaryPolynomial{11});
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(BinaryPolynomial::FromPowers({65}), field, generator);
        ASSERT_EQ(result.size(), 1u);
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{}, BinaryPolynomial{1}}, 65));
    }

    TEST(Factorization, FieldDegree65) {
        const gf2n::BinaryField field(65, BinaryPolynomial::FromPowers({65, 18, 0}));
        std::mt19937_64 generator{42};
        const BinaryPolynomial input{7};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 1u);
        EXPECT_TRUE(Contains(result, Coefficients(input), 1));
    }

    TEST(Factorization, FieldDegree128) {
        const gf2n::BinaryField field(128, BinaryPolynomial::FromPowers({128, 7, 2, 1, 0}));
        std::mt19937_64 generator{42};
        const BinaryPolynomial input{7};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 2u);
        for (const auto& factor : result) {
            EXPECT_EQ(factor.polynomial.size(), 2u);
            EXPECT_EQ(factor.multiplicity, 1u);
        }
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    namespace {
        unsigned FieldProduct(unsigned lhs, unsigned rhs, unsigned mod) {
            unsigned product = 0;
            for (unsigned bit = 0; bit < 8; ++bit) {
                if ((rhs & (1u << bit)) != 0) {
                    product ^= lhs << bit;
                }
            }
            return Remainder(product, mod);
        }

        bool Divides(std::vector<unsigned> polynomial, const std::vector<unsigned>& divisor, unsigned mod) {
            while (polynomial.size() >= divisor.size()) {
                const auto shift = polynomial.size() - divisor.size();
                const auto coefficient = polynomial.back();
                for (std::size_t i = 0; i < divisor.size(); ++i) {
                    polynomial[i + shift] ^= FieldProduct(coefficient, divisor[i], mod);
                }
                while (!polynomial.empty() && polynomial.back() == 0) {
                    polynomial.pop_back();
                }
            }
            return polynomial.empty();
        }

        bool Irreducible(const std::vector<BinaryPolynomial>& polynomial, unsigned n, unsigned mod) {
            std::vector<unsigned> coefficients;
            for (const auto& coefficient : polynomial) {
                unsigned bits = 0;
                for (unsigned bit = 0; bit < n; ++bit) {
                    if (coefficient.Bit(bit)) {
                        bits |= 1u << bit;
                    }
                }
                coefficients.push_back(bits);
            }
            const auto degree = polynomial.size() - 1;
            for (unsigned d = 1; d <= degree / 2; ++d) {
                for (unsigned candidate = 0; candidate < (1u << (n * d)); ++candidate) {
                    std::vector<unsigned> divisor(d + 1, 1);
                    auto bits = candidate;
                    for (unsigned i = 0; i < d; ++i) {
                        divisor[i] = bits & ((1u << n) - 1);
                        bits >>= n;
                    }
                    if (Divides(coefficients, divisor, mod)) {
                        return false;
                    }
                }
            }
            return true;
        }
    }

    class SmallFactorization : public testing::TestWithParam<unsigned> {};

    TEST_P(SmallFactorization, EveryBinaryInputThroughDegreeSix) {
        constexpr std::array<unsigned, 4> mods{3, 7, 11, 19};
        const auto n = GetParam();
        const gf2n::BinaryField field(n, BinaryPolynomial{mods[n - 1]});
        std::mt19937_64 generator{123};
        for (unsigned bits = 1; bits < 128; ++bits) {
            SCOPED_TRACE(bits);
            const BinaryPolynomial input{bits};
            const auto saved = input;
            const auto result = PolynomialFactorization::Factorize(input, field, generator);
            ASSERT_EQ(input, saved);
            ASSERT_EQ(Restore(result, field), Coefficients(input));
            std::size_t degree = 0;
            for (std::size_t index = 0; index < result.size(); ++index) {
                const auto& factor = result[index];
                ASSERT_GT(factor.polynomial.size(), 1u);
                ASSERT_GT(factor.multiplicity, 0u);
                ASSERT_EQ(factor.polynomial.back(), BinaryPolynomial{1});
                for (const auto& coefficient : factor.polynomial) {
                    ASSERT_TRUE(coefficient.IsZero() || coefficient.Degree() < n);
                }
                ASSERT_TRUE(Irreducible(factor.polynomial, n, mods[n - 1]));
                for (std::size_t other = 0; other < index; ++other) {
                    ASSERT_NE(factor.polynomial, result[other].polynomial);
                }
                degree += (factor.polynomial.size() - 1) * factor.multiplicity;
            }
            ASSERT_EQ(degree, input.Degree());
        }
    }

    INSTANTIATE_TEST_SUITE_P(DegreesOneThroughFour, SmallFactorization, testing::Range(1u, 5u));

    class ExtensionFactorization : public testing::TestWithParam<std::tuple<unsigned, unsigned>> {};

    TEST_P(ExtensionFactorization, BinaryIrreducibleSplitsAccordingToExtensionDegree) {
        constexpr std::array<unsigned, 8> mods{3, 7, 11, 19, 37, 67, 131, 283};
        constexpr std::array<unsigned, 5> inputs{3, 7, 11, 19, 37};
        const auto [n, degree] = GetParam();
        const gf2n::BinaryField field(n, BinaryPolynomial{mods[n - 1]});
        const BinaryPolynomial input{inputs[degree - 1]};
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        const auto count = std::gcd(n, degree);
        ASSERT_EQ(result.size(), count);
        for (const auto& factor : result) {
            EXPECT_EQ(factor.polynomial.size() - 1, degree / count);
            EXPECT_EQ(factor.multiplicity, 1u);
        }
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    INSTANTIATE_TEST_SUITE_P(FieldAndInputDegrees, ExtensionFactorization,
                             testing::Combine(testing::Range(1u, 9u), testing::Range(1u, 6u)));

    TEST(Factorization, FrobeniusPolynomialContainsEveryElementOfGF16) {
        const gf2n::BinaryField field(4, BinaryPolynomial{19});
        const auto input = BinaryPolynomial::FromPowers({16, 1});
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 16u);
        for (std::size_t value = 0; value < 16; ++value) {
            EXPECT_TRUE(Contains(result, {BinaryPolynomial{value}, BinaryPolynomial{1}}, 1));
        }
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    TEST(Factorization, RepeatedNonBinaryFactors) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        const BinaryPolynomial base{31};
        auto input = base;
        for (unsigned i = 1; i < 6; ++i) {
            input *= base;
        }
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 2u);
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{1}, BinaryPolynomial{2}, BinaryPolynomial{1}}, 6));
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{1}, BinaryPolynomial{3}, BinaryPolynomial{1}}, 6));
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    TEST(Factorization, MixedMultiplicitiesOverGF4) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        BinaryPolynomial input{1};
        for (unsigned i = 0; i < 3; ++i) {
            input *= BinaryPolynomial{2};
        }
        for (unsigned i = 0; i < 5; ++i) {
            input *= BinaryPolynomial{3};
        }
        for (unsigned i = 0; i < 4; ++i) {
            input *= BinaryPolynomial{7};
        }
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 4u);
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{}, BinaryPolynomial{1}}, 3));
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{1}, BinaryPolynomial{1}}, 5));
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{2}, BinaryPolynomial{1}}, 4));
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{3}, BinaryPolynomial{1}}, 4));
        EXPECT_EQ(Restore(result, field), Coefficients(input));
    }

    TEST(Factorization, BothRepresentationsOfGF2Agree) {
        std::mt19937_64 generator{42};
        for (std::size_t mod : {2u, 3u}) {
            const gf2n::BinaryField field(1, BinaryPolynomial{mod});
            const auto input = BinaryPolynomial{3} * BinaryPolynomial{7};
            const auto result = PolynomialFactorization::Factorize(input, field, generator);
            ASSERT_EQ(result.size(), 2u);
            EXPECT_TRUE(Contains(result, Coefficients(BinaryPolynomial{3}), 1));
            EXPECT_TRUE(Contains(result, Coefficients(BinaryPolynomial{7}), 1));
        }
    }

    TEST(Factorization, BothModuliOfGF8GiveLinearFactors) {
        std::mt19937_64 generator{42};
        const BinaryPolynomial input{11};
        for (std::size_t mod : {11u, 13u}) {
            const gf2n::BinaryField field(3, BinaryPolynomial{mod});
            const auto result = PolynomialFactorization::Factorize(input, field, generator);
            ASSERT_EQ(result.size(), 3u);
            for (const auto& factor : result) {
                EXPECT_EQ(factor.polynomial.size(), 2u);
                EXPECT_EQ(factor.multiplicity, 1u);
            }
            EXPECT_EQ(Restore(result, field), Coefficients(input));
        }
    }

    TEST(Factorization, ZeroDoesNotConsumeRandomState) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        std::mt19937_64 generator{42};
        const auto saved = generator;
        EXPECT_THROW(PolynomialFactorization::Factorize(BinaryPolynomial{}, field, generator), std::invalid_argument);
        EXPECT_EQ(generator, saved);
    }

    TEST(Factorization, NormalizedByteInputMatchesBitInput) {
        const gf2n::BinaryField field(2, BinaryPolynomial{7});
        const BinaryPolynomial input(std::vector<std::byte>{std::byte{21}, std::byte{}, std::byte{}});
        std::mt19937_64 generator{42};
        const auto result = PolynomialFactorization::Factorize(input, field, generator);
        ASSERT_EQ(result.size(), 2u);
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{2}, BinaryPolynomial{1}}, 2));
        EXPECT_TRUE(Contains(result, {BinaryPolynomial{3}, BinaryPolynomial{1}}, 2));
    }
}
