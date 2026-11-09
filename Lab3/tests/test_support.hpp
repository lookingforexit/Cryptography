#ifndef LAB3_TEST_SUPPORT_HPP
#define LAB3_TEST_SUPPORT_HPP

#include "rijndael.hpp"
#include "context.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <string_view>
#include <chrono>
#include <atomic>
#include <stdexcept>

namespace test_support {
inline std::vector<std::byte> Hex(std::string_view text) {
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::invalid_argument("invalid hex digit");
    };
    if (text.size() % 2) throw std::invalid_argument("odd hex length");
    std::vector<std::byte> result;
    for (std::size_t i = 0; i < text.size(); i += 2) {
        result.push_back(static_cast<std::byte>(digit(text[i]) * 16 + digit(text[i + 1])));
    }
    return result;
}
inline std::vector<std::byte> Data(std::size_t size) {
    std::vector<std::byte> result(size);
    for (std::size_t i = 0; i < size; ++i) result[i] = static_cast<std::byte>(i * 29 + 11);
    if (!result.empty()) result.back() = std::byte{1};
    return result;
}
inline constexpr std::array modes{
    crypto::modes::CipherMode::ECB, crypto::modes::CipherMode::CBC,
    crypto::modes::CipherMode::PCBC, crypto::modes::CipherMode::CFB,
    crypto::modes::CipherMode::OFB, crypto::modes::CipherMode::CTR,
    crypto::modes::CipherMode::RandomDelta
};
inline constexpr std::array paddings{
    crypto::padding::PaddingMode::Zeros, crypto::padding::PaddingMode::ANSIX923,
    crypto::padding::PaddingMode::PKCS7, crypto::padding::PaddingMode::ISO10126
};
class TempDirectory {
public:
    TempDirectory() {
        static std::atomic<unsigned> counter{0};
        for (;;) {
            path = std::filesystem::temp_directory_path() /
                ("lab3-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                 "-" + std::to_string(counter++));
            if (std::filesystem::create_directory(path)) break;
        }
    }
    ~TempDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
    std::filesystem::path path;
};
inline void Write(const std::filesystem::path& path, std::span<const std::byte> data) {
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    out.close();
}
inline std::vector<std::byte> Read(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    in.exceptions(std::ios::failbit | std::ios::badbit);
    std::vector<std::byte> result(static_cast<std::size_t>(in.tellg()));
    in.seekg(0);
    in.read(reinterpret_cast<char*>(result.data()), static_cast<std::streamsize>(result.size()));
    return result;
}
class XorCipher : public crypto::cipher::SymmetricCipher {
public:
    explicit XorCipher(std::size_t size = 16) : size_(size) {}
    void SetKey(std::span<const std::byte>) override {}
    std::size_t BlockSize() const override { return size_; }
    std::vector<std::byte> EncryptBlock(std::span<const std::byte> block) const override {
        std::vector result(block.begin(), block.end());
        for (auto& value : result) value ^= std::byte{0xaa};
        return result;
    }
    std::vector<std::byte> DecryptBlock(std::span<const std::byte> block) const override {
        return EncryptBlock(block);
    }
private:
    std::size_t size_;
};
}
#endif
