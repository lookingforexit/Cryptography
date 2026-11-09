#ifndef CRYPTOGRAPHY_GF256_HPP
#define CRYPTOGRAPHY_GF256_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace crypto::gf256 {
    inline constexpr std::uint8_t kIrreducibleCount = 30;

    class GF256 final {
    public:
        static constexpr std::byte Add(std::byte lhs, std::byte rhs) noexcept;

        static constexpr std::byte Multiply(std::byte lhs, std::byte rhs, std::byte mod);

        static constexpr std::byte Inverse(std::byte elem, std::byte mod);

        static constexpr bool IsIrreducible(std::byte mod) noexcept;

        static constexpr std::array<std::byte, kIrreducibleCount> IrreducibleCollection() noexcept;

    private:
        static constexpr std::byte MultiplyRaw(std::byte lhs, std::byte rhs, std::byte mod) noexcept;

        static constexpr std::byte PowMod(std::byte base, std::byte exp, std::byte mod) noexcept;

        static constexpr std::uint16_t Remainder(std::uint16_t dividend, std::uint16_t divisor) noexcept;

        static constexpr int PolynomialDegree(std::uint16_t polynomial) noexcept;
    };
}


constexpr std::byte crypto::gf256::GF256::Add(std::byte lhs, std::byte rhs) noexcept {
    return lhs ^ rhs;
}

constexpr std::byte crypto::gf256::GF256::Multiply(std::byte lhs, std::byte rhs, std::byte mod) {
    if (!IsIrreducible(mod)) {
        throw std::invalid_argument("reducible modulus");
    }

    return MultiplyRaw(lhs, rhs, mod);
}

constexpr std::byte crypto::gf256::GF256::Inverse(std::byte elem, std::byte mod) {
    if (elem == std::byte{0}) {
        throw std::invalid_argument("zero element for inverse");
    }
    if (!IsIrreducible(mod)) {
        throw std::invalid_argument("reducible modulus");
    }

    return PowMod(elem, std::byte{254}, mod);
}

constexpr bool crypto::gf256::GF256::IsIrreducible(std::byte mod) noexcept {
    const std::uint16_t full_mod = 0x100u | std::to_integer<std::uint16_t>(mod);
    for (std::uint16_t degree = 1; degree <= 4; ++degree) {
        const std::uint16_t first = 1u << degree;
        const std::uint16_t after_last = 1u << (degree + 1);

        for (std::uint16_t divisor = first; divisor < after_last; ++divisor) {
            if (Remainder(full_mod, divisor) == 0) {
                return false;
            }
        }
    }

    return true;
}

constexpr std::array<std::byte, crypto::gf256::kIrreducibleCount> crypto::gf256::GF256::IrreducibleCollection() noexcept {
    std::array<std::byte, kIrreducibleCount> result{};
    std::size_t next = 0;

    for (std::uint16_t i = 0; i < 256; ++i) {
        if (const auto polynomial = static_cast<std::byte>(i); IsIrreducible(polynomial)) {
            result[next++] = polynomial;
        }
    }

    return result;
}

constexpr std::byte crypto::gf256::GF256::MultiplyRaw(std::byte lhs, std::byte rhs, std::byte mod) noexcept {
    std::byte result{0};

    while (rhs != std::byte{0}) {
        if ((rhs & std::byte{1}) != std::byte{0}) {
            result ^= lhs;
        }

        const bool reduction_flag = (lhs & (std::byte{1} << 7)) != std::byte{0};

        lhs <<= 1;

        if (reduction_flag) {
            lhs ^= mod;
        }

        rhs >>= 1;
    }

    return result;
}

constexpr std::byte crypto::gf256::GF256::PowMod(std::byte base, std::byte exp, std::byte mod) noexcept {
    std::byte result{1};

    while (exp != std::byte{0}) {
        if ((exp & std::byte{1}) != std::byte{0}) {
            result = MultiplyRaw(result, base, mod);
        }

        exp >>= 1;
        base = MultiplyRaw(base, base, mod);
    }

    return result;
}

constexpr std::uint16_t crypto::gf256::GF256::Remainder(std::uint16_t dividend, std::uint16_t divisor) noexcept {
    const auto divisor_degree = PolynomialDegree(divisor);

    while (dividend != 0 && PolynomialDegree(dividend) >= divisor_degree) {
        const auto shift = PolynomialDegree(dividend) - divisor_degree;
        dividend ^= divisor << shift;
    }

    return dividend;
}

constexpr int crypto::gf256::GF256::PolynomialDegree(std::uint16_t polynomial) noexcept {
    int degree = -1;

    while (polynomial != 0) {
        ++degree;
        polynomial >>= 1;
    }

    return degree;
}

#endif //CRYPTOGRAPHY_GF256_HPP
