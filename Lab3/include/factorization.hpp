#ifndef CRYPTOGRAPHY_FACTORIZATION_HPP
#define CRYPTOGRAPHY_FACTORIZATION_HPP

#include "gf2n.hpp"

#include <cstddef>
#include <random>
#include <utility>
#include <vector>

namespace crypto::polynomial {
    class PolynomialFactorization final {
    public:
        struct Factor {
            std::vector<BinaryPolynomial> polynomial;
            std::size_t multiplicity;
        };

        static std::vector<Factor> Factorize(const BinaryPolynomial& input, const gf2n::BinaryField& field, std::mt19937_64& generator);

    private:
        static void Trim(std::vector<BinaryPolynomial>& polynomial);

        static std::vector<BinaryPolynomial> Monic(std::vector<BinaryPolynomial> polynomial, const gf2n::BinaryField& field);
        static std::vector<BinaryPolynomial> Add(std::vector<BinaryPolynomial> lhs, const std::vector<BinaryPolynomial>& rhs);
        static std::pair<std::vector<BinaryPolynomial>, std::vector<BinaryPolynomial>> Divide(std::vector<BinaryPolynomial> lhs, std::vector<BinaryPolynomial> rhs, const gf2n::BinaryField& field);
        static std::vector<BinaryPolynomial> GCD(std::vector<BinaryPolynomial> lhs, std::vector<BinaryPolynomial> rhs, const gf2n::BinaryField& field);
        static std::vector<BinaryPolynomial> Derivative(const std::vector<BinaryPolynomial>& polynomial);
        static std::vector<BinaryPolynomial> Root(const std::vector<BinaryPolynomial>& polynomial, const gf2n::BinaryField& field);
        static std::vector<BinaryPolynomial> Square(const std::vector<BinaryPolynomial>& polynomial, const std::vector<BinaryPolynomial>& mod, const gf2n::BinaryField& field);

        static BinaryPolynomial Random(const gf2n::BinaryField& field, std::mt19937_64& generator);

        static void Save(std::vector<BinaryPolynomial> polynomial, std::size_t multiplicity, std::vector<Factor>& result);

        static void Split(const std::vector<BinaryPolynomial>& polynomial, std::size_t degree, std::size_t multiplicity, const gf2n::BinaryField& field, std::mt19937_64& generator, std::vector<Factor>& result);
        static void SplitByDegree(std::vector<BinaryPolynomial> polynomial, std::size_t multiplicity, const gf2n::BinaryField& field, std::mt19937_64& generator, std::vector<Factor>& result);

        static void Find(std::vector<BinaryPolynomial> polynomial, std::size_t multiplicity, const gf2n::BinaryField& field, std::mt19937_64& generator, std::vector<Factor>& result);
    };
}

#endif
