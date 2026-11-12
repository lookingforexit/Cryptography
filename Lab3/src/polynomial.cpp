#include "polynomial.hpp"

#include <bit>
#include <algorithm>
#include <utility>
#include <stdexcept>

namespace crypto::polynomial {
    BinaryPolynomial::BinaryPolynomial(std::size_t bits) {
        while (bits != 0) {
            bytes_.push_back(static_cast<std::byte>(bits & 0xFF));

            bits >>= 8;
        }
    }

    BinaryPolynomial::BinaryPolynomial(std::vector<std::byte> bytes) : bytes_(std::move(bytes)) {
        Normalize();
    }

    BinaryPolynomial BinaryPolynomial::FromPowers(std::initializer_list<std::size_t> powers) {
        BinaryPolynomial result;

        for (const auto power: powers) {
            const auto byte_i = power >> 3;
            const auto bit_i = power & 7;

            if (byte_i >= result.bytes_.size()) {
                result.bytes_.resize(byte_i + 1, std::byte{0});
            }
            result.bytes_[byte_i] |= std::byte{1} << bit_i;
        }

        return result;
    }

    bool BinaryPolynomial::IsZero() const {
        return bytes_.empty();
    }

    std::size_t BinaryPolynomial::Degree() const {
        if (IsZero()) {
            throw std::invalid_argument("polynomial hasnt degree");
        }

        const auto last_byte = std::to_integer<std::size_t>(bytes_.back());

        return ((bytes_.size() - 1) << 3) + std::bit_width(last_byte) - 1;
    }

    bool BinaryPolynomial::Bit(std::size_t index) const {
        const auto byte_i = index >> 3;
        const auto bit_i = index & 7;

        return byte_i < bytes_.size() && (bytes_[byte_i] & (std::byte{1} << bit_i)) != std::byte{0};
    }

    BinaryPolynomial BinaryPolynomial::GCD(BinaryPolynomial lhs, BinaryPolynomial rhs) {
        while (!rhs.IsZero()) {
            lhs %= rhs;
            std::swap(lhs, rhs);
        }

        return lhs;
    }

    BinaryPolynomial& BinaryPolynomial::operator<<=(std::size_t shift) {
        if (IsZero() || shift == 0) {
            return *this;
        }

        const auto byte_shift = shift >> 3;
        const auto bit_shift = shift & 7;

        std::vector result(bytes_.size() + byte_shift + (bit_shift != 0), std::byte{0});

        for (std::size_t i = 0; i < bytes_.size(); ++i) {
            result[i + byte_shift] |= bytes_[i] << bit_shift;
            if (bit_shift != 0) {
                result[i + byte_shift + 1] |= bytes_[i] >> (8 - bit_shift);
            }
        }

        bytes_ = std::move(result);
        Normalize();

        return *this;
    }

    BinaryPolynomial& BinaryPolynomial::operator>>=(std::size_t shift) {
        if (IsZero() || shift == 0) {
            return *this;
        }

        const auto byte_shift = shift >> 3;
        const auto bit_shift = shift & 7;

        if (byte_shift >= bytes_.size()) {
            bytes_.clear();
            return *this;
        }

        std::vector result(bytes_.size() - byte_shift, std::byte{0});

        for (std::size_t i = 0; i < result.size(); ++i) {
            result[i] |= bytes_[i + byte_shift] >> bit_shift;
            if (bit_shift != 0 && i + byte_shift + 1 < bytes_.size()) {
                result[i] |= bytes_[i + byte_shift + 1] << (8 - bit_shift);
            }
        }

        bytes_ = std::move(result);
        Normalize();

        return *this;
    }

    BinaryPolynomial& BinaryPolynomial::operator^=(const BinaryPolynomial &other) {
        bytes_.resize(std::max(bytes_.size(), other.bytes_.size()), std::byte{0});

        for (std::size_t i = 0; i < other.bytes_.size(); ++i) {
            bytes_[i] ^= other.bytes_[i];
        }

        Normalize();

        return *this;
    }

    BinaryPolynomial& BinaryPolynomial::operator*=(const BinaryPolynomial &other) {
        BinaryPolynomial result;

        if (!IsZero() && !other.IsZero()) {
            const auto degree = other.Degree();
            for (std::size_t i = 0; i <= degree; ++i) {
                if (other.Bit(i)) {
                    result ^= *this << i;
                }
            }
        }
        bytes_ = std::move(result.bytes_);

        return *this;
    }

    BinaryPolynomial& BinaryPolynomial::operator%=(const BinaryPolynomial &other) {
        if (other.IsZero()) {
            throw std::invalid_argument("division by zero polynomial");
        }

        const auto degree = other.Degree();
        while (!IsZero() && Degree() >= degree) {
            *this ^= other << (Degree() - degree);
        }

        return *this;
    }

    BinaryPolynomial operator<<(BinaryPolynomial lhs, std::size_t shift) {
        lhs <<= shift;
        return lhs;
    }

    BinaryPolynomial operator>>(BinaryPolynomial lhs, std::size_t shift) {
        lhs >>= shift;
        return lhs;
    }

    BinaryPolynomial operator^(BinaryPolynomial lhs, const BinaryPolynomial &rhs) {
        lhs ^= rhs;
        return lhs;
    }

    BinaryPolynomial operator*(BinaryPolynomial lhs, const BinaryPolynomial &rhs) {
        lhs *= rhs;
        return lhs;
    }

    BinaryPolynomial operator%(BinaryPolynomial lhs, const BinaryPolynomial &rhs) {
        lhs %= rhs;
        return lhs;
    }

    void BinaryPolynomial::Normalize() {
        while (!bytes_.empty() && bytes_.back() == std::byte{0}) {
            bytes_.pop_back();
        }
    }
}
