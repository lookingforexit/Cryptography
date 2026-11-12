#include "gf2n.hpp"

#include <utility>
#include <stdexcept>

namespace crypto::gf2n {
    BinaryField::BinaryField(std::size_t n, polynomial::BinaryPolynomial mod) : n_(n), mod_(std::move(mod)) {
        if (n_ == 0) {
            throw std::invalid_argument("field degree is equals to 0");
        }
        if (mod_.IsZero() || mod_.Degree() != n_) {
            throw std::invalid_argument("mod degree is invalid");
        }
        if (!GF2n::IsIrreducible(mod_)) {
            throw std::invalid_argument("mod degree is reducible");
        }
    }

    std::size_t BinaryField::ExtensionDegree() const noexcept {
        return n_;
    }

    const polynomial::BinaryPolynomial &BinaryField::Mod() const noexcept {
        return mod_;
    }

     GF2n::Polynomial GF2n::Add(const Polynomial &lhs, const Polynomial &rhs) {
        return lhs ^ rhs;
    }

     GF2n::Polynomial GF2n::Multiply(const Polynomial &lhs, const Polynomial &rhs, const BinaryField &field) {
        ValidatePolynomial(lhs, field);
        ValidatePolynomial(rhs, field);

        Polynomial result;
        Polynomial multiplicand = lhs;
        Polynomial multiplier = rhs;

        const auto n = field.ExtensionDegree();
        const auto& mod = field.Mod();

        while (!multiplier.IsZero()) {
            if (multiplier.Bit(0)) {
                result ^= multiplicand;
            }

            multiplier >>= 1;
            multiplicand <<= 1;

            if (multiplicand.Bit(n)) {
                multiplicand ^= mod;
            }
        }

        return result;
    }

     GF2n::Polynomial GF2n::Inverse(const Polynomial &elem, const BinaryField &field) {
        ValidatePolynomial(elem, field);

        if (elem.IsZero()) {
            throw std::invalid_argument("zero elem doesnt have inverse elem ");
        }

        const Polynomial one{1};
        Polynomial a = elem;
        Polynomial b = field.Mod();
        Polynomial left{1};
        Polynomial right;

        while (a != one) {
            if (a.Degree() < b.Degree()) {
                std::swap(a, b);
                std::swap(left, right);
            }

            const auto shift = a.Degree() - b.Degree();

            a ^= b << shift;
            left ^= right << shift;
            left %= field.Mod();
        }

        return left;
    }

     bool GF2n::IsIrreducible(const Polynomial &mod) {
        if (mod.IsZero() || mod.Degree() == 0) {
            return false;
        }

        const auto n = mod.Degree();
        const Polynomial one{1};
        const Polynomial x = Polynomial{2} % mod;
        Polynomial power = x;

        for (std::size_t i = 1; i <= n; ++i) {
            power = power * power % mod;

            if (i <= n / 2) {
                if (const auto divisor = Polynomial::GCD(power ^ x, mod); divisor != one) {
                    return false;
                }
            }
        }

        return power == x;
    }

     void GF2n::ValidatePolynomial(const Polynomial &elem, const BinaryField &field) {
        if (!elem.IsZero() && elem.Degree() >= field.ExtensionDegree()) {
            throw std::invalid_argument("elem degree is bigger than field degree");
        }
    }
}
