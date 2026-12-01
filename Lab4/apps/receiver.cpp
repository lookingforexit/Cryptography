#include "channel.hpp"
#include "context.hpp"
#include "des_adapter.hpp"
#include "diffie_hellman.hpp"
#include "rijndael.hpp"

#include <cerrno>
#include <cstddef>
#include <iostream>
#include <memory>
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

        const int descriptor = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (descriptor < 0) {
            throw std::system_error(errno, std::generic_category(), "socket");
        }

        crypto::Channel listener(descriptor);

        constexpr int reuse = 1;
        if (setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
            throw std::system_error(errno, std::generic_category(), "reuse address");
        }

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(45454);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (bind(descriptor, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0 ||
            listen(descriptor, 1) < 0) {
            throw std::system_error(errno, std::generic_category(), "listen");
        }

        std::cout << "127.0.0.1:45454 (" << argv[1] << ")..." << std::endl;

        int peer;
        do {
            peer = accept(descriptor, nullptr, nullptr);
        } while (peer < 0 && errno == EINTR);

        if (peer < 0) {
            throw std::system_error(errno, std::generic_category(), "accept");
        }

        crypto::Channel channel(peer);

        listener.Close();

        constexpr timeval timeout{.tv_sec = 30, .tv_usec = 0};

        if (setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
            setsockopt(peer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
            throw std::system_error(errno, std::generic_category(), "socket timeout");
        }

        if (channel.Receive() != std::vector{static_cast<std::byte>(algorithm)}) {
            throw std::runtime_error("sender and receiver must use the same cipher");
        }

        const auto peer_key = crypto::DiffieHellman::Decode(channel.Receive());
        const auto keys = crypto::DiffieHellman::GenerateKeyPair();
        const auto secret = crypto::DiffieHellman::CalcSharedSecret(keys.private_key, peer_key);
        const auto key = crypto::DiffieHellman::GetKey(secret, algorithm);

        channel.Send(crypto::DiffieHellman::Encode(keys.public_key));

        auto cipher = MakeCipher(algorithm);
        const auto block_size = cipher->BlockSize();
        const auto iv = channel.Receive();
        const auto encrypted = channel.Receive();
        if (iv.size() != block_size || encrypted.empty() || encrypted.size() % block_size != 0) {
            throw std::runtime_error("invalid encrypted message");
        }

        crypto::context::SymmetricCipherContext decryptor(
            std::move(cipher), key, crypto::modes::CipherMode::CBC,
            crypto::padding::PaddingMode::PKCS7, iv
        );

        std::vector<std::byte> message;

        decryptor.DecryptAsync(encrypted, message).get();

        std::cout << "Decrypted: ";

        if (!message.empty()) {
            std::cout.write(reinterpret_cast<const char*>(message.data()),
                            static_cast<std::streamsize>(message.size()));
        }

        std::cout << '\n';

        const auto reply_iv = crypto::GenerateRandomBytes(block_size);
        crypto::context::SymmetricCipherContext encryptor(
            MakeCipher(algorithm), key, crypto::modes::CipherMode::CBC,
            crypto::padding::PaddingMode::PKCS7, reply_iv
        );

        std::vector<std::byte> reply;

        encryptor.EncryptAsync(message, reply).get();

        channel.Send(reply_iv);
        channel.Send(reply);
    } catch (const std::exception& error) {
        std::cerr << "Receiver: " << error.what() << '\n';
        return 1;
    }
}
