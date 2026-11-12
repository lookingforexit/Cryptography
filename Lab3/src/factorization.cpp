#include "factorization.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace crypto::polynomial {
    void PolynomialFactorization::Trim(std::vector<BinaryPolynomial>& polynomial) {
        while (!polynomial.empty() && polynomial.back().IsZero()) {
            polynomial.pop_back();
        }
    }

    std::vector<BinaryPolynomial> PolynomialFactorization::Monic(std::vector<BinaryPolynomial> polynomial, const gf2n::BinaryField& field) {
        Trim(polynomial);
        if (polynomial.empty()) {
            return polynomial;
        }
        const auto inverse = gf2n::GF2n::Inverse(polynomial.back(), field);
        for (auto& value : polynomial) {
            value = gf2n::GF2n::Multiply(value, inverse, field);
        }

        return polynomial;
    }

    std::vector<BinaryPolynomial> PolynomialFactorization::Add(std::vector<BinaryPolynomial> lhs, const std::vector<BinaryPolynomial>& rhs) {
        lhs.resize(std::max(lhs.size(), rhs.size()));

        for (std::size_t i = 0; i < rhs.size(); ++i) {
            lhs[i] = gf2n::GF2n::Add(lhs[i], rhs[i]);
        }

        Trim(lhs);

        return lhs;
    }

    std::pair<std::vector<BinaryPolynomial>, std::vector<BinaryPolynomial>> PolynomialFactorization::Divide(std::vector<BinaryPolynomial> lhs, std::vector<BinaryPolynomial> rhs, const gf2n::BinaryField& field) {
        Trim(lhs);
        Trim(rhs);
        if (rhs.empty()) {
            throw std::invalid_argument("division by zero polynomial");
        }
        if (lhs.size() < rhs.size()) {
            return {{}, std::move(lhs)};
        }

        std::vector<BinaryPolynomial> quotient(lhs.size() - rhs.size() + 1);
        const auto inverse = gf2n::GF2n::Inverse(rhs.back(), field);

        while (!lhs.empty() && lhs.size() >= rhs.size()) {
            const auto shift = lhs.size() - rhs.size();
            const auto coefficient = gf2n::GF2n::Multiply(lhs.back(), inverse, field);
            quotient[shift] = coefficient;

            for (std::size_t i = 0; i < rhs.size(); ++i) {
                lhs[i + shift] = gf2n::GF2n::Add(lhs[i + shift], gf2n::GF2n::Multiply(coefficient, rhs[i], field));
            }

            Trim(lhs);
        }

        Trim(quotient);

        return {std::move(quotient), std::move(lhs)};
    }

    std::vector<BinaryPolynomial> PolynomialFactorization::GCD(std::vector<BinaryPolynomial> lhs, std::vector<BinaryPolynomial> rhs, const gf2n::BinaryField& field) {
        Trim(lhs);
        Trim(rhs);

        while (!rhs.empty()) {
            auto remainder = Divide(lhs, rhs, field).second;
            lhs = std::move(rhs);
            rhs = std::move(remainder);
        }

        return Monic(std::move(lhs), field);
    }

    std::vector<BinaryPolynomial> PolynomialFactorization::Derivative(const std::vector<BinaryPolynomial>& polynomial) {
        if (polynomial.size() <= 1) {
            return {};
        }

        std::vector<BinaryPolynomial> result(polynomial.size() - 1);
        for (std::size_t i = 1; i < polynomial.size(); i += 2) {
            result[i - 1] = polynomial[i];
        }

        Trim(result);

        return result;
    }

    std::vector<BinaryPolynomial> PolynomialFactorization::Root(const std::vector<BinaryPolynomial>& polynomial, const gf2n::BinaryField& field) {
        std::vector<BinaryPolynomial> result((polynomial.size() + 1) >> 1);

        for (std::size_t i = 0; i < polynomial.size(); i += 2) {
            auto coefficient = polynomial[i];
            for (std::size_t j = 1; j < field.ExtensionDegree(); ++j) {
                coefficient = gf2n::GF2n::Multiply(coefficient, coefficient, field);
            }

            result[i >> 1] = coefficient;
        }

        Trim(result);

        return result;
    }

    std::vector<BinaryPolynomial> PolynomialFactorization::Square(const std::vector<BinaryPolynomial>& polynomial, const std::vector<BinaryPolynomial>& mod, const gf2n::BinaryField& field) {
        if (polynomial.empty()) {
            return {};
        }

        std::vector<BinaryPolynomial> square((polynomial.size() << 1) - 1);
        for (std::size_t i = 0; i < polynomial.size(); ++i) {
            square[i << 1] = gf2n::GF2n::Multiply(polynomial[i], polynomial[i], field);
        }

        return Divide(std::move(square), mod, field).second;
    }

    void PolynomialFactorization::Save(std::vector<BinaryPolynomial> polynomial, std::size_t multiplicity, std::vector<Factor>& result) {
        for (auto& [polynom, mult] : result) {
            if (polynom == polynomial) {
                mult += multiplicity;
                return;
            }
        }

        result.push_back({.polynomial = std::move(polynomial), .multiplicity = multiplicity});
    }

    void PolynomialFactorization::Split(const std::vector<BinaryPolynomial>& polynomial, std::size_t degree, std::size_t multiplicity, const gf2n::BinaryField& field, std::mt19937_64& generator, std::vector<Factor>& result) {
        if (polynomial.size() - 1 == degree) {
            Save(polynomial, multiplicity, result);
            return;
        }

        while (true) {
            std::vector<BinaryPolynomial> power(polynomial.size() - 1);
            for (auto& value : power) {
                value = Random(field, generator);
            }

            Trim(power);

            std::vector<BinaryPolynomial> trace;
            for (std::size_t i = 0; i < degree; ++i) {
                for (std::size_t j = 0; j < field.ExtensionDegree(); ++j) {
                    trace = Add(std::move(trace), power);
                    power = Square(power, polynomial, field);
                }
            }

            auto divisor = GCD(polynomial, trace, field);
            if (divisor.size() <= 1 || divisor.size() == polynomial.size()) {
                continue;
            }

            const auto quotient = Divide(polynomial, divisor, field).first;
            Split(divisor, degree, multiplicity, field, generator, result);
            Split(quotient, degree, multiplicity, field, generator, result);

            break;
        }
    }

    void PolynomialFactorization::SplitByDegree(std::vector<BinaryPolynomial> polynomial, std::size_t multiplicity, const gf2n::BinaryField& field, std::mt19937_64& generator, std::vector<Factor>& result) {
        const std::vector x{BinaryPolynomial{}, BinaryPolynomial{1}};
        auto power = x;
        for (std::size_t degree = 1; degree <= (polynomial.size() - 1) >> 1; ++degree) {
            for (std::size_t j = 0; j < field.ExtensionDegree(); ++j) {
                power = Square(power, polynomial, field);
            }

            if (auto divisor = GCD(polynomial, Add(power, x), field); divisor.size() > 1) {
                Split(divisor, degree, multiplicity, field, generator, result);
                polynomial = Divide(polynomial, divisor, field).first;
                if (polynomial.size() <= 1) {
                    return;
                }

                power = Divide(std::move(power), polynomial, field).second;
            }
        }

        if (polynomial.size() > 1) {
            Save(std::move(polynomial), multiplicity, result);
        }
    }

    void PolynomialFactorization::Find(std::vector<BinaryPolynomial> polynomial, std::size_t multiplicity, const gf2n::BinaryField& field, std::mt19937_64& generator, std::vector<Factor>& result) {
        if (polynomial.size() <= 1) {
            return;
        }

        const auto derivative = Derivative(polynomial);
        if (derivative.empty()) {
            Find(Root(polynomial, field), multiplicity << 1, field, generator, result);
            return;
        }

        if (auto divisor = GCD(polynomial, derivative, field); divisor.size() > 1) {
            auto quotient = Divide(polynomial, divisor, field).first;
            Find(std::move(divisor), multiplicity, field, generator, result);
            Find(std::move(quotient), multiplicity, field, generator, result);

            return;
        }

        SplitByDegree(std::move(polynomial), multiplicity, field, generator, result);
    }

    std::vector<PolynomialFactorization::Factor> PolynomialFactorization::Factorize(const BinaryPolynomial& input, const gf2n::BinaryField& field, std::mt19937_64& generator) {
        if (input.IsZero()) {
            throw std::invalid_argument("zero polynomial has no finite factorization");
        }

        std::vector<BinaryPolynomial> polynomial(input.Degree() + 1);
        for (std::size_t i = 0; i < polynomial.size(); ++i) {
            if (input.Bit(i)) {
                polynomial[i] = BinaryPolynomial{1};
            }
        }

        std::vector<Factor> result;
        Find(std::move(polynomial), 1, field, generator, result);
        return result;
    }

    BinaryPolynomial PolynomialFactorization::Random(const gf2n::BinaryField& field, std::mt19937_64& generator) {
        const auto n = field.ExtensionDegree();

        std::vector<std::byte> bytes((n >> 3) + ((n & 7) != 0));
        std::uniform_int_distribution<unsigned int> distribution(0, 255);

        for (auto& byte : bytes) {
            byte = static_cast<std::byte>(distribution(generator));
        }

        if ((n & 7) != 0) {
            bytes.back() &= static_cast<std::byte>((1 << (n & 7)) - 1);
        }

        return BinaryPolynomial{std::move(bytes)};
    }
}
