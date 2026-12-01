#include "diffie_hellman.hpp"

#include <bit>
#include <limits>
#include <random>
#include <stdexcept>

import std;
import crypto.number_theory;

namespace crypto {
    std::vector<std::byte> GenerateRandomBytes(std::size_t size) {
        std::vector<std::byte> bytes(size);

        std::random_device random_device;
        std::mt19937_64 generator(random_device());
        std::uniform_int_distribution distribution(0, std::numeric_limits<int>::max());

        for (auto& byte : bytes) {
            byte = static_cast<std::byte>(distribution(generator));
        }

        return bytes;
    }

    const DiffieHellman::BigInt& DiffieHellman::Mod() {
        // RFC 3526
        static const BigInt mod{
            "0x"
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
        };

        return mod;
    }

    DiffieHellman::KeyPair DiffieHellman::GenerateKeyPair() {
        BigInt private_key;

        do {
            private_key = 0;

            for (const auto byte: GenerateRandomBytes(32)) {
                private_key <<= 8;
                private_key += std::to_integer<unsigned int>(byte);
            }
        } while (private_key < 2);

        // public_key = g^private_key mod mod = 2^private_key mod mod (gen group = 2)
        const BigInt public_key = NumberTheoryService::PowMod(BigInt{2}, private_key, Mod());

        return {.public_key = public_key, .private_key = private_key};
    }

    DiffieHellman::BigInt DiffieHellman::CalcSharedSecret(const BigInt &private_key, const BigInt &peer_public_key) {
        // in RFC 3526 swapping complete in subgroup with order (mod - 1) >> 1
        const auto& mod = Mod();
        const BigInt order = (mod - 1) >> 1;

        if (private_key < 2 || private_key >= order) {
            throw std::invalid_argument("invalid private_key");
        }

        if (peer_public_key < 2 || peer_public_key > mod - 2) {
            throw std::invalid_argument("invalid peer_public_key");
        }

        if (NumberTheoryService::PowMod(peer_public_key, order, mod) != 1) {
            throw std::invalid_argument("peer_public_key isnt belong to subgroup");
        }

        return NumberTheoryService::PowMod(peer_public_key, private_key, mod);
    }

    std::vector<std::byte> DiffieHellman::Encode(const BigInt &number) {
        if (number < 0 || number >= Mod()) {
            throw std::invalid_argument("number isnt belong to field");
        }

        BigInt remainder = number;
        std::vector<std::byte> result(kModSizeInBytes);

        for (std::size_t i = kModSizeInBytes; i != 0; --i) {
            const BigInt byte = remainder & 0xFF;

            result[i - 1] = static_cast<std::byte>(byte.convert_to<unsigned int>());

            remainder >>= 8;
        }

        return result;
    }

    DiffieHellman::BigInt DiffieHellman::Decode(std::span<const std::byte> data) {
        if (data.size() != kModSizeInBytes) {
            throw std::invalid_argument("invalid number size");
        }

        BigInt result{0};

        for (const auto byte: data) {
            result <<= 8;
            result += std::to_integer<unsigned int>(byte);
        }

        if (result >= Mod()) {
            throw std::invalid_argument("number isnt belong to field");
        }

        return result;
    }

    std::vector<std::byte> DiffieHellman::GetKey(const BigInt &shared_secret, Algorithm algorithm) {
        if (shared_secret < 2 || shared_secret >= Mod()) {
            throw std::invalid_argument("invalid shared_secret");
        }

        std::size_t key_size;
        switch (algorithm) {
            case Algorithm::DES:
                key_size = 8;
                break;
            case Algorithm::RIJNDAEL:
                key_size = 16;
                break;
            default:
                throw std::invalid_argument("invalid algorithm");
        }

        const auto secret_bytes = Encode(shared_secret);
        const auto key_bytes = std::span(secret_bytes).last(key_size);

        std::vector key(key_bytes.begin(), key_bytes.end());

        if (algorithm == Algorithm::DES) {
            for (auto& byte: key) {
                auto value = static_cast<std::uint8_t>(byte & std::byte{0xFE});

                if ((std::popcount(value) & 1) == 0) {
                    value |= 1;
                }

                byte = std::byte{value};
            }
        }

        return key;
    }
}
