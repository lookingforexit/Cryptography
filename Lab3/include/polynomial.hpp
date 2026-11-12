#ifndef CRYPTOGRAPHY_POLYNOMIAL_HPP
#define CRYPTOGRAPHY_POLYNOMIAL_HPP

#include <vector>
#include <cstddef>
#include <initializer_list>

namespace crypto::polynomial {
    class BinaryPolynomial final {
    public:
        BinaryPolynomial() = default;
        explicit BinaryPolynomial(std::size_t bits);
        explicit BinaryPolynomial(std::vector<std::byte> bytes);

        static BinaryPolynomial FromPowers(std::initializer_list<std::size_t> powers);

        bool IsZero() const;
        std::size_t Degree() const;
        bool Bit(std::size_t index) const;

        static BinaryPolynomial GCD(BinaryPolynomial lhs, BinaryPolynomial rhs);

        bool operator==(const BinaryPolynomial& rhs) const = default;
        BinaryPolynomial& operator<<=(std::size_t shift);
        BinaryPolynomial& operator>>=(std::size_t shift);
        BinaryPolynomial& operator^=(const BinaryPolynomial &other);
        BinaryPolynomial& operator*=(const BinaryPolynomial &other);
        BinaryPolynomial& operator%=(const BinaryPolynomial &other);

    private:
        void Normalize();

    private:
        std::vector<std::byte> bytes_;
    };

    BinaryPolynomial operator<<(BinaryPolynomial lhs, std::size_t shift);
    BinaryPolynomial operator>>(BinaryPolynomial lhs, std::size_t shift);
    BinaryPolynomial operator^(BinaryPolynomial lhs, const BinaryPolynomial& rhs);
    BinaryPolynomial operator*(BinaryPolynomial lhs, const BinaryPolynomial& rhs);
    BinaryPolynomial operator%(BinaryPolynomial lhs, const BinaryPolynomial& rhs);
}




#endif //CRYPTOGRAPHY_POLYNOMIAL_HPP
