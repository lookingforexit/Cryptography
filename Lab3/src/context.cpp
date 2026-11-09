#include "context.hpp"

#include <fstream>
#include <stdexcept>

namespace crypto::context {
    class SymmetricCipherContext::SymmetricCipherContextImpl {
    public:
        SymmetricCipherContextImpl(
            std::unique_ptr<cipher::SymmetricCipher> cipher,
            std::span<const std::byte> key,
            modes::CipherMode cipher_mode,
            padding::PaddingMode padding_mode,
            std::span<const std::byte> iv,
            const std::vector<std::vector<std::byte>>& extra_parameters
        )
        :
            cipher_(std::move(cipher)),
            cipher_mode_strategy_(modes::MakeCipherModeStrategy(
                cipher_mode,
                iv,
                extra_parameters
            )),
            padding_mode_(padding_mode)
        {
            if (!cipher_) {
                throw std::invalid_argument("cipher is null");
            }

            cipher_->SetKey(key);
        }

        ~SymmetricCipherContextImpl() = default;

        [[nodiscard]]
        std::vector<std::byte> Encrypt(std::span<const std::byte> input) const {
            return cipher_mode_strategy_->Encrypt(*cipher_, input, padding_mode_);
        }
        [[nodiscard]]
        std::vector<std::byte> Decrypt(std::span<const std::byte> input) const {
            return cipher_mode_strategy_->Decrypt(*cipher_, input, padding_mode_);
        }
        void ProcessFile(const std::filesystem::path& input_path,
                         const std::filesystem::path& output_path, bool decrypt) const {
            std::ifstream input(input_path, std::ios::binary);
            if (!input) {
                throw std::runtime_error("unable to open input file");
            }
            if (std::filesystem::exists(output_path) && std::filesystem::equivalent(input_path, output_path)) {
                throw std::invalid_argument("input and output files must be different");
            }
            std::ofstream output(output_path, std::ios::binary | std::ios::trunc);
            if (!output) {
                throw std::runtime_error("unable to open output file");
            }
            if (decrypt) {
                cipher_mode_strategy_->DecryptStream(*cipher_, input, output, padding_mode_);
            } else {
                cipher_mode_strategy_->EncryptStream(*cipher_, input, output, padding_mode_);
            }
            output.close();
            if (!output) {
                throw std::runtime_error("unable to close output file after writing");
            }
        }
    private:
        std::unique_ptr<cipher::SymmetricCipher> cipher_;
        std::unique_ptr<modes::CipherModeStrategy> cipher_mode_strategy_;
        padding::PaddingMode padding_mode_;
    };

    SymmetricCipherContext::SymmetricCipherContext(
        std::unique_ptr<cipher::SymmetricCipher> cipher,
        std::span<const std::byte> key,
        modes::CipherMode cipher_mode,
        padding::PaddingMode padding_mode,
        std::span<const std::byte> iv,
        const std::vector<std::vector<std::byte>>& extra_parameters
    ) : symmetric_cipher_context_impl_(std::make_unique<SymmetricCipherContextImpl>(
            std::move(cipher),
            key,
            cipher_mode,
            padding_mode,
            iv,
            extra_parameters
        )
    ) {}

    SymmetricCipherContext::~SymmetricCipherContext() = default;

    SymmetricCipherContext::SymmetricCipherContext(SymmetricCipherContext&& rhs) noexcept = default;
    SymmetricCipherContext& SymmetricCipherContext::operator=(SymmetricCipherContext&& rhs) noexcept = default;

    std::future<void> SymmetricCipherContext::EncryptAsync(
        std::span<const std::byte> input,
        std::vector<std::byte>& result
    ) const {
        std::vector input_copy(input.begin(), input.end());

        return std::async(
            std::launch::async,
            [this, input_copy = std::move(input_copy), &result]() {
                result = symmetric_cipher_context_impl_->Encrypt(input_copy);
            }
        );
    }

    std::future<void> SymmetricCipherContext::DecryptAsync(
        std::span<const std::byte> input,
        std::vector<std::byte>& result
    ) const {
        std::vector input_copy(input.begin(), input.end());

        return std::async(
            std::launch::async,
            [this, input_copy = std::move(input_copy), &result]() {
                result = symmetric_cipher_context_impl_->Decrypt(input_copy);
            }
        );
    }

    std::future<void> SymmetricCipherContext::EncryptFileAsync(
        const std::filesystem::path& input_path,
        const std::filesystem::path& output_path
    ) const {
        return std::async(
            std::launch::async,
            [this, input_path, output_path]() {
                symmetric_cipher_context_impl_->ProcessFile(input_path, output_path, false);
            }
        );
    }

    std::future<void> SymmetricCipherContext::DecryptFileAsync(
        const std::filesystem::path& input_path,
        const std::filesystem::path& output_path
    ) const {
        return std::async(
            std::launch::async,
            [this, input_path, output_path]() {
                symmetric_cipher_context_impl_->ProcessFile(input_path, output_path, true);
            }
        );
    }
}
