#ifndef CRYPTOGRAPHY_GF2N_HPP
#define CRYPTOGRAPHY_GF2N_HPP

#include "polynomial.hpp"

namespace crypto::gf2n {
    class BinaryField final {
    public:
        BinaryField(std::size_t n, polynomial::BinaryPolynomial mod);

        std::size_t ExtensionDegree() const noexcept;
        const polynomial::BinaryPolynomial& Mod() const noexcept;

    private:
        std::size_t n_;
        polynomial::BinaryPolynomial mod_;
    };

    class GF2n final {
    private:
        using Polynomial = polynomial::BinaryPolynomial;

    public:
        static Polynomial Add(const Polynomial& lhs, const Polynomial& rhs);

        static Polynomial Multiply(const Polynomial& lhs, const Polynomial& rhs, const BinaryField& field);

        static Polynomial Inverse(const Polynomial& elem, const BinaryField& field);

        static bool IsIrreducible(const Polynomial& mod);

    private:
        static void ValidatePolynomial(const Polynomial& elem, const BinaryField& field);
    };
}

#endif //CRYPTOGRAPHY_GF2N_HPP
