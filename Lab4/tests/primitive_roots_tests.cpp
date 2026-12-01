#include "primitive_roots.hpp"

#include <algorithm>
#include <cstdint>
#include <numeric>
#include <stdexcept>
#include <vector>
#include <gtest/gtest.h>

namespace {
    // Считает phi напрямую по определению, независимо от факторизации в библиотеке.
    std::uint32_t CountCoprimes(std::uint32_t mod) {
        std::uint32_t count = 0;
        for (std::uint32_t number = 1; number <= mod; ++number) {
            count += std::gcd(number, mod) == 1;
        }
        return count;
    }
}

// Проверяет границы области определения.
TEST(PrimitiveRoots, RejectsModuliBelowTwo) {
    for (const auto mod : {0U, 1U}) {
        EXPECT_THROW((void)crypto::PrimitiveRoots::HasPrimitiveRoots(mod), std::invalid_argument);
        EXPECT_THROW((void)crypto::PrimitiveRoots::FindPrimitiveRoots(mod), std::invalid_argument);
    }
}

// Проверяет особые случаи, простые модули и степени нечётного простого.
TEST(PrimitiveRoots, MatchesKnownRoots) {
    EXPECT_EQ(crypto::PrimitiveRoots::FindPrimitiveRoots(2), (std::vector<std::uint32_t>{1}));
    EXPECT_EQ(crypto::PrimitiveRoots::FindPrimitiveRoots(4), (std::vector<std::uint32_t>{3}));
    EXPECT_EQ(crypto::PrimitiveRoots::FindPrimitiveRoots(7), (std::vector<std::uint32_t>{3, 5}));
    EXPECT_EQ(crypto::PrimitiveRoots::FindPrimitiveRoots(9), (std::vector<std::uint32_t>{2, 5}));
    EXPECT_EQ(crypto::PrimitiveRoots::FindPrimitiveRoots(18), (std::vector<std::uint32_t>{5, 11}));
}

// Проверяет все формы модулей из первого указания задания.
TEST(PrimitiveRoots, RecognizesExistenceConditions) {
    for (const auto mod : {2U, 4U, 3U, 6U, 25U, 50U, 6561U, 13122U}) {
        EXPECT_TRUE(crypto::PrimitiveRoots::HasPrimitiveRoots(mod)) << mod;
    }
    for (const auto mod : {8U, 12U, 15U, 16U, 21U, 30U, 100000U}) {
        EXPECT_FALSE(crypto::PrimitiveRoots::HasPrimitiveRoots(mod)) << mod;
        EXPECT_TRUE(crypto::PrimitiveRoots::FindPrimitiveRoots(mod).empty()) << mod;
    }
}

// Находит корни другим способом: перебирает элементы и считает их порядок умножением.
TEST(PrimitiveRoots, MatchesIndependentOrderEnumeration) {
    for (std::uint32_t mod = 2; mod <= 300; ++mod) {
        const auto phi = CountCoprimes(mod);
        std::vector<std::uint32_t> expected;
        for (std::uint32_t candidate = 1; candidate < mod; ++candidate) {
            if (std::gcd(candidate, mod) != 1) {
                continue;
            }
            std::uint32_t power = 1;
            std::uint32_t order = 0;
            do {
                power = power * candidate % mod;
                ++order;
            } while (power != 1);
            if (order == phi) {
                expected.push_back(candidate);
            }
        }
        EXPECT_EQ(crypto::PrimitiveRoots::FindPrimitiveRoots(mod), expected) << mod;
    }
}

// Проверяет число корней phi(phi(mod)) и отсутствие повторов на больших примерах.
TEST(PrimitiveRoots, HasExpectedCountAndNoDuplicates) {
    for (const auto mod : {257U, 1009U, 6561U, 99991U}) {
        const auto roots = crypto::PrimitiveRoots::FindPrimitiveRoots(mod);
        EXPECT_EQ(roots.size(), CountCoprimes(CountCoprimes(mod))) << mod;
        EXPECT_TRUE(std::is_sorted(roots.begin(), roots.end())) << mod;
        EXPECT_EQ(std::adjacent_find(roots.begin(), roots.end()), roots.end()) << mod;
    }
}
