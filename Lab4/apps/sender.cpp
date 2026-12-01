#include "channel.hpp"
#include "context.hpp"
#include "des_adapter.hpp"
#include "diffie_hellman.hpp"
#include "rijndael.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

namespace {
    std::unique_ptr<crypto::cipher::SymmetricCipher> MakeCipher(crypto::Algorithm algorithm) {
        if (algorithm == crypto::Algorithm::DES) {
            return std::make_unique<crypto::cipher::DESAdapter>();
        }
        return std::make_unique<crypto::cipher::Rijndael>(16, std::byte{0x1b});
    }
}

int main(int argc, char* argv[]) {
    try {
        const auto algorithm = std::string_view(argv[1]) == "des"
            ? crypto::Algorithm::DES : crypto::Algorithm::RIJNDAEL;

        const std::string_view text = argv[2];

        const auto input = std::as_bytes(std::span{text.data(), text.size()});

        const int descriptor = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (descriptor < 0) {
            throw std::system_error(errno, std::generic_category(), "socket");
        }

        crypto::Channel channel(descriptor);

        constexpr timeval timeout{.tv_sec = 30, .tv_usec = 0};

        if (setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
            setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
            throw std::system_error(errno, std::generic_category(), "socket timeout");
        }

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(45454);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (connect(descriptor, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
            throw std::system_error(errno, std::generic_category(), "connect (start receiver first)");
        }

        channel.Send(std::array{static_cast<std::byte>(algorithm)});

        const auto keys = crypto::DiffieHellman::GenerateKeyPair();

        channel.Send(crypto::DiffieHellman::Encode(keys.public_key));

        const auto peer_key = crypto::DiffieHellman::Decode(channel.Receive());
        const auto secret = crypto::DiffieHellman::CalcSharedSecret(keys.private_key, peer_key);
        const auto key = crypto::DiffieHellman::GetKey(secret, algorithm);

        auto cipher = MakeCipher(algorithm);
        const auto block_size = cipher->BlockSize();
        const auto iv = crypto::GenerateRandomBytes(block_size);
        crypto::context::SymmetricCipherContext encryptor(
            std::move(cipher), key, crypto::modes::CipherMode::CBC,
            crypto::padding::PaddingMode::PKCS7, iv
        );
        std::vector<std::byte> encrypted;
        encryptor.EncryptAsync(input, encrypted).get();
        channel.Send(iv);
        channel.Send(encrypted);

        const auto reply_iv = channel.Receive();
        const auto reply = channel.Receive();
        if (reply_iv.size() != block_size || reply.empty() || reply.size() % block_size != 0) {
            throw std::runtime_error("invalid encrypted reply");
        }
        crypto::context::SymmetricCipherContext decryptor(
            MakeCipher(algorithm), key, crypto::modes::CipherMode::CBC,
            crypto::padding::PaddingMode::PKCS7, reply_iv
        );
        std::vector<std::byte> restored;
        decryptor.DecryptAsync(reply, restored).get();

        if (restored != std::vector(input.begin(), input.end())) {
            throw std::runtime_error("decrypted reply differs from original message");
        }

        std::cout << "key agreed; encrypted reply matches the original message\n";
    } catch (const std::exception& error) {
        std::cerr << "Sender: " << error.what() << '\n';
        return 1;
    }
}
