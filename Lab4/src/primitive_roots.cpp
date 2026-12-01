#include "primitive_roots.hpp"

#include <algorithm>
#include <numeric>
#include <stdexcept>

namespace crypto {
    namespace {
        std::vector<std::uint32_t> Factorization(std::uint32_t n) {
            std::vector<std::uint32_t> factors;

            for (std::uint32_t divisor = 2; divisor <= n / divisor; divisor += divisor == 2 ? 1 : 2) {
                if (n % divisor != 0) {
                    continue;
                }

                factors.push_back(divisor);

                do {
                    n /= divisor;
                } while (n % divisor == 0);
            }

            if (n > 1) {
                factors.push_back(n);
            }

            return factors;
        }

        std::uint32_t EulerFunction(std::uint32_t n) {
            auto result = n;

            for (const auto factor : Factorization(n)) {
                result = result / factor * (factor - 1);
            }

            return result;
        }

        std::uint32_t PowMod(std::uint32_t base, std::uint32_t exp, std::uint32_t mod) {
            std::uint64_t result = 1;
            std::uint64_t power = base % mod;

            while (exp != 0) {
                if (exp & 1) {
                    result = result * power % mod;
                }

                exp >>= 1;
                power = power * power % mod;
            }

            return static_cast<std::uint32_t>(result);
        }

        std::uint32_t FindRoot(std::uint32_t phi, std::uint32_t mod) {
            // candidate^(phi/prime) mod mod != 1
            const auto factors = Factorization(phi);

            for (std::uint32_t candidate = 1; candidate < mod; ++candidate) {
                if (std::gcd(candidate, mod) != 1) {
                    continue;
                }

                bool flag = true;

                for (const auto factor : factors) {
                    if (PowMod(candidate, phi / factor, mod) == 1) {
                        flag = false;
                        break;
                    }
                }

                if (flag) {
                    return candidate;
                }
            }

            throw std::logic_error("expected primitive root");
        }
    }

    bool PrimitiveRoots::HasPrimitiveRoots(std::uint32_t mod) {
        if (mod < 2) {
            throw std::invalid_argument("mod must be at least 2");
        }

        if (mod == 2 || mod == 4) {
            return true;
        }

        auto odd_part = mod;

        if ((odd_part & 1) == 0) {
            odd_part >>= 1;
        }

        if ((odd_part & 1) == 0) {
            return false;
        }

        return Factorization(odd_part).size() == 1;
    }

    std::vector<std::uint32_t> PrimitiveRoots::FindPrimitiveRoots(std::uint32_t mod) {
        if (!HasPrimitiveRoots(mod)) {
            return {};
        }

        const auto phi = EulerFunction(mod);
        const auto root = FindRoot(phi, mod);

        std::vector<std::uint32_t> roots;
        roots.reserve(EulerFunction(phi));

        std::uint64_t power = 1;

        for (std::uint32_t exp = 0; exp < phi; ++exp) {
            if (std::gcd(exp, phi) == 1) {
                roots.push_back(static_cast<std::uint32_t>(power));
            }

            power = power * root % mod;
        }

        std::ranges::sort(roots);
        return roots;
    }
}
