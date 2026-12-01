#ifndef CRYPTOGRAPHY_PRIMITIVE_ROOTS_HPP
#define CRYPTOGRAPHY_PRIMITIVE_ROOTS_HPP

#include <cstdint>
#include <vector>

namespace crypto {
    class PrimitiveRoots final {
    public:
        PrimitiveRoots() = delete;

        [[nodiscard]]
        static bool HasPrimitiveRoots(std::uint32_t mod);

        [[nodiscard]]
        static std::vector<std::uint32_t> FindPrimitiveRoots(std::uint32_t mod);
    };
}

#endif //CRYPTOGRAPHY_PRIMITIVE_ROOTS_HPP
