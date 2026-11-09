#include "context.hpp"
#include "rijndael.hpp"
#include "gf256.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <limits>
#include <random>

namespace {
    std::vector<std::byte> GenerateRandomBytes(std::size_t bytes_size) {
        std::vector<std::byte> bytes(bytes_size);

        std::random_device random_device;
        std::mt19937_64 generator(random_device());
        std::uniform_int_distribution distribution(0, std::numeric_limits<int>::max());

        for (auto& byte : bytes) {
            byte = static_cast<std::byte>(distribution(generator));
        }

        return bytes;
    }

    void RijndaelDemo(
        std::size_t block_size,
        std::byte mod,
        crypto::padding::PaddingMode padding_mode,
        crypto::modes::CipherMode cipher_mode,
        std::span<const std::byte> key,
        std::span<const std::byte> iv,
        std::span<const std::byte> input
    ) {
        const crypto::context::SymmetricCipherContext context(
            std::make_unique<crypto::cipher::Rijndael>(block_size, mod),
            key,
            cipher_mode,
            padding_mode,
            iv
        );

        std::vector<std::byte> encrypted;
        context.EncryptAsync(input, encrypted).get();

        std::vector<std::byte> decrypted;
        context.DecryptAsync(encrypted, decrypted).get();

        if (!std::ranges::equal(input, decrypted)) {
            throw std::runtime_error("input != D(E(input))");
        }
    }

    void RijndaelDemo(
        std::size_t block_size,
        std::byte mod,
        crypto::padding::PaddingMode padding_mode,
        crypto::modes::CipherMode cipher_mode,
        std::span<const std::byte> key,
        std::span<const std::byte> iv,
        const std::filesystem::path& input_path,
        const std::filesystem::path& output_path
    ) {
        const crypto::context::SymmetricCipherContext context(
            std::make_unique<crypto::cipher::Rijndael>(block_size, mod),
            key,
            cipher_mode,
            padding_mode,
            iv
        );

        std::ifstream input_file(input_path, std::ios::binary | std::ios::ate);
        if (!input_file.is_open()) {
            throw std::runtime_error("failed to open input file: " + input_path.string());
        }
        const std::streamsize input_file_size = input_file.tellg();
        if (input_file_size < 0) {
            throw std::runtime_error("failed to get input file size");
        }
        input_file.seekg(0, std::ios::beg);
        std::vector<char> buffer_start(input_file_size);
        if (!input_file.read(buffer_start.data(), input_file_size)) {
            throw std::runtime_error("failed to read input file");
        }
        input_file.close();

        context.EncryptFileAsync(input_path, output_path).get();
        context.DecryptFileAsync(output_path, input_path).get();

        std::ifstream output_file(input_path, std::ios::binary | std::ios::ate);
        if (!output_file.is_open()) {
            throw std::runtime_error("failed to open output file: " + input_path.string());
        }
        const std::streamsize output_file_size = output_file.tellg();
        if (output_file_size < 0) {
            throw std::runtime_error("failed to get output file size");
        }
        output_file.seekg(0, std::ios::beg);
        std::vector<char> buffer_end(output_file_size);
        if (!output_file.read(buffer_end.data(), output_file_size)) {
            throw std::runtime_error("failed to read output file");
        }

        if (buffer_end != buffer_start) {
            throw std::runtime_error("file != D(E(file))");
        }

        output_file.close();
    }

}

int main() {
    try {
        try {
            static_cast<void>(crypto::gf256::GF256::Multiply(
                std::byte{1}, std::byte{2}, std::byte{0}
            ));
        } catch (const std::invalid_argument& error) {
            std::cout << "Expected error: " << error.what() << std::endl;
        }

        std::vector<std::byte> input = GenerateRandomBytes(5251);
        input.push_back(std::byte{1});

        constexpr std::array padding_modes = {
            crypto::padding::PaddingMode::Zeros,
            crypto::padding::PaddingMode::ANSIX923,
            crypto::padding::PaddingMode::PKCS7,
            crypto::padding::PaddingMode::ISO10126,
        };
        constexpr std::array cipher_modes = {
            crypto::modes::CipherMode::CBC,
            crypto::modes::CipherMode::PCBC,
            crypto::modes::CipherMode::CFB,
            crypto::modes::CipherMode::OFB,
            crypto::modes::CipherMode::CTR,
            crypto::modes::CipherMode::RandomDelta,
        };

        const std::filesystem::path temp_file("assets/temp.bin");
        const std::filesystem::path file1("assets/text.txt");
        const std::filesystem::path file2("assets/homyak.jpeg");

        for (const auto mod : {std::byte{0x1B}, std::byte{0x1D}}) {
            for (const auto block_size : {16, 24, 32}) {
                for (const auto key_size : {16, 24, 32}) {
                    std::vector<std::byte> key = GenerateRandomBytes(key_size);
                    std::vector<std::byte> iv = GenerateRandomBytes(block_size);

                    for (const auto& padding_mode : padding_modes) {
                        RijndaelDemo(block_size, mod, padding_mode,
                                     crypto::modes::CipherMode::ECB, key, {}, input);
                    }
                    for (const auto& padding_mode : padding_modes) {
                        for (const auto& cipher_mode : cipher_modes) {
                            RijndaelDemo(block_size, mod, padding_mode, cipher_mode, key, iv, input);
                        }
                    }

                    for (const auto& padding_mode : padding_modes) {
                        RijndaelDemo(block_size, mod, padding_mode,
                                     crypto::modes::CipherMode::ECB, key, {}, file1, temp_file);
                    }
                    for (const auto& padding_mode : padding_modes) {
                        for (const auto& cipher_mode : cipher_modes) {
                            RijndaelDemo(block_size, mod, padding_mode, cipher_mode, key, iv, file1, temp_file);
                        }
                    }

                    for (const auto& padding_mode : padding_modes) {
                        RijndaelDemo(block_size, mod, padding_mode,
                                     crypto::modes::CipherMode::ECB, key, {}, file2, temp_file);
                    }
                    for (const auto& padding_mode : padding_modes) {
                        for (const auto& cipher_mode : cipher_modes) {
                            RijndaelDemo(block_size, mod, padding_mode, cipher_mode, key, iv, file2, temp_file);
                        }
                    }

                    std::cout << "Rijndael: block=" << block_size * 8 << ", key=" << key_size * 8
                              << ", mod=0x" << std::hex << std::to_integer<std::uint32_t>(mod)
                              << std::dec << " demonstration finished" << std::endl;
                }
            }
        }

        std::cout << "Rijndael demonstration finished" << std::endl;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
