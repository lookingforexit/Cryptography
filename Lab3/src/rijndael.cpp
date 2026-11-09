#include "rijndael.hpp"

#include <algorithm>
#include <bit>
#include "gf256.hpp"

namespace crypto::cipher {
    namespace {
        inline constexpr std::byte kAffineShift{0x63};
        inline constexpr std::byte kInverseAffineShift{0x05};
        inline constexpr std::array<std::array<std::byte, 4>, 4> kMix = {{
            std::byte{2}, std::byte{3}, std::byte{1}, std::byte{1},
            std::byte{1}, std::byte{2}, std::byte{3}, std::byte{1},
            std::byte{1}, std::byte{1}, std::byte{2}, std::byte{3},
            std::byte{3}, std::byte{1}, std::byte{1}, std::byte{2}
        }};
        inline constexpr std::array<std::array<std::byte, 4>, 4> kInverseMix{{
            std::byte{14}, std::byte{11}, std::byte{13}, std::byte{9},
            std::byte{9}, std::byte{14}, std::byte{11}, std::byte{13},
            std::byte{13}, std::byte{9}, std::byte{14}, std::byte{11},
            std::byte{11}, std::byte{13}, std::byte{9}, std::byte{14}
        }};

        enum class Direction {
            Encrypt = 0,
            Decrypt = 1,
        };

        constexpr std::size_t Index(std::size_t row, std::size_t col) {
            return 4 * col + row;
        }


        std::byte RotateLeft(std::byte block, std::int32_t shift) {
            const auto value = static_cast<std::uint8_t>(block);
            return static_cast<std::byte>(std::rotl(value, shift));
        }

        std::byte ForwardAffine(std::byte block) {
            return block ^
                RotateLeft(block, 1) ^
                RotateLeft(block, 2) ^
                RotateLeft(block, 3) ^
                RotateLeft(block, 4) ^
                kAffineShift;
        }

        std::byte InverseAffine(std::byte block) {
            return RotateLeft(block, 1) ^
                RotateLeft(block, 3) ^
                RotateLeft(block, 6) ^
                kInverseAffineShift;
        }

        void Substitute(std::span<std::byte> bytes, const std::array<std::byte, 256>& table) {
            for (auto& value : bytes) {
                value = table[static_cast<std::uint8_t>(value)];
            }
        }

        void AddRoundKey(std::vector<std::byte>& state, std::span<const std::byte> round_keys) {
            for (std::size_t i = 0; i < state.size(); ++i) {
                state[i] ^= round_keys[i];
            }
        }

        void ShiftRows(std::vector<std::byte>& state, std::size_t nb, bool inverse) {
            const std::array<std::uint8_t, 4> shifts =
                nb == 8 ? std::array<std::uint8_t, 4>{0, 1, 3, 4} : std::array<std::uint8_t, 4>{0, 1, 2, 3};

            for (std::size_t row_i = 0; row_i < 4; ++row_i) {
                std::array<std::byte, 8> row{};

                for (std::size_t col_i = 0; col_i < nb; ++col_i) {
                    row[col_i] = state[Index(row_i, col_i)];
                }

                const auto first = row.begin();
                const auto last = first + nb;
                const auto middle = inverse ? last - shifts[row_i] : first + shifts[row_i];
                std::rotate(first, middle, last);

                for (std::size_t col_i = 0; col_i < nb; ++col_i) {
                    state[Index(row_i, col_i)] = row[col_i];
                }
            }
        }

        void MixCols(
            std::vector<std::byte>& state, std::size_t nb,
            std::byte mod, const std::array<std::array<std::byte, 4>, 4>& matrix)
        {
            for (std::size_t col_i = 0; col_i < nb; ++col_i) {
                std::array<std::byte, 4> input{};
                std::array<std::byte, 4> output{};

                for (std::size_t row_i = 0; row_i < 4; ++row_i) {
                    input[row_i] = state[Index(row_i, col_i)];
                }

                for (std::size_t row_i = 0; row_i < 4; ++row_i) {
                    for (std::size_t i = 0; i < 4; ++i) {
                        output[row_i] ^= gf256::GF256::Multiply(matrix[row_i][i], input[i], mod);
                    }
                }

                for (std::size_t row_i = 0; row_i < 4; ++row_i) {
                    state[Index(row_i, col_i)] = output[row_i];
                }
            }
        }

        std::array<std::byte, 4> RotateLeftWord(std::array<std::byte, 4> word) {
            std::ranges::rotate(word, word.begin() + 1);
            return word;
        }

        class RijndaelKeyExpansion final : public KeyExpansion {
        public:
            RijndaelKeyExpansion(std::size_t nb, std::byte mod, const std::array<std::byte, 256>& sbox) :
            nb_(nb), mod_(mod), sbox_(sbox) {}

            [[nodiscard]]
            std::vector<std::vector<std::byte>> GenerateRoundKeys(std::span<const std::byte> input_key) const override {
                const std::size_t nk = input_key.size() >> 2;
                const std::size_t nr = std::max(nb_, nk) + 6;
                const std::size_t words_count = nb_ * (nr + 1);

                std::vector<std::array<std::byte, 4>> words(words_count);
                for (std::size_t i = 0; i < nk; ++i) {
                    for (std::size_t j = 0; j < 4; ++j) {
                        words[i][j] = input_key[Index(j, i)];
                    }
                }

                std::byte rcon{1};

                for (std::size_t i = nk; i < words_count; ++i) {
                    auto temp = words[i - 1];

                    if (i % nk == 0) {
                        temp = RotateLeftWord(temp);
                        Substitute(temp, sbox_);
                        temp[0] ^= rcon;

                        rcon = gf256::GF256::Multiply(rcon, std::byte{2}, mod_);
                    } else if (nk > 6 && i % nk == 4) {
                        Substitute(temp, sbox_);
                    }

                    for (std::size_t j = 0; j < 4; ++j) {
                        words[i][j] = words[i - nk][j] ^ temp[j];
                    }
                }

                std::vector keys(nr + 1, std::vector<std::byte>(nb_ << 2));
                for (std::size_t round = 0; round < nr + 1; ++round) {
                    for (std::size_t col_i = 0; col_i < nb_; ++col_i) {
                        const auto& word = words[round * nb_ + col_i];

                        for (std::size_t row_i = 0; row_i < 4; ++row_i) {
                            keys[round][Index(row_i, col_i)] = word[row_i];
                        }
                    }
                }

                return keys;
            }

        private:
            std::size_t nb_;
            std::byte mod_;
            const std::array<std::byte, 256>& sbox_;
        };

        class RijndaelRoundTransformation final : public RoundTransformation {
        public:
            RijndaelRoundTransformation(
                std::size_t nb, std::byte mod,
                const std::array<std::byte, 256>& table,
                Direction direction, bool last_round
            )
            :
            nb_(nb), mod_(mod), table_(table), direction_(direction), last_round_(last_round) {}

            [[nodiscard]]
            std::vector<std::byte> Transform(
                std::span<const std::byte> input_block,
                std::span<const std::byte> round_key
            ) const override {
                std::vector state(input_block.begin(), input_block.end());

                if (direction_ == Direction::Encrypt) {
                    Substitute(state, table_);
                    ShiftRows(state, nb_, false);

                    if (!last_round_) {
                        MixCols(state, nb_, mod_, kMix);
                    }

                    AddRoundKey(state, round_key);
                } else {
                    ShiftRows(state, nb_, true);
                    Substitute(state, table_);
                    AddRoundKey(state, round_key);

                    if (!last_round_) {
                        MixCols(state, nb_, mod_, kInverseMix);
                    }
                }

                return state;
            }

        private:
            std::size_t nb_;
            std::byte mod_;
            const std::array<std::byte, 256>& table_;
            Direction direction_;
            bool last_round_;
        };
    }

    Rijndael::Rijndael(std::size_t block_size, std::byte mod)
    :
    nb_(block_size >> 2),
    mod_(mod)
    {
        if (block_size != 16 && block_size != 24 && block_size != 32) {
            throw std::invalid_argument("invalid block size");
        }
        if (!gf256::GF256::IsIrreducible(mod_)) {
            throw std::invalid_argument("reducible mod");
        }
    }

    std::vector<std::byte> Rijndael::EncryptBlock(std::span<const std::byte> block) const {
        if (round_keys_.empty()) {
            throw std::logic_error("key isnt set");
        }
        if (block.size() != BlockSize()) {
            throw std::invalid_argument("invalid block size");
        }

        std::vector state(
            block.begin(),
            block.end()
        );

        AddRoundKey(state, round_keys_.front());

        const std::size_t last = round_keys_.size() - 1;

        const RijndaelRoundTransformation normal(
            nb_, mod_, tables_->direct,
            Direction::Encrypt, false
        );
        const RijndaelRoundTransformation final(
            nb_, mod_, tables_->direct,
            Direction::Encrypt, true
        );

        for (std::size_t round = 1; round < last; ++round) {
            state = normal.Transform(state, round_keys_[round]);
        }

        return final.Transform(state, round_keys_[last]);
    }

    std::vector<std::byte> Rijndael::DecryptBlock(std::span<const std::byte> block) const {
        if (round_keys_.empty()) {
            throw std::logic_error("key isnt set");
        }
        if (block.size() != BlockSize()) {
            throw std::invalid_argument("invalid block size");
        }

        std::vector state(
            block.begin(),
            block.end()
        );

        AddRoundKey(state, round_keys_.back());

        const std::size_t last = round_keys_.size() - 1;

        const RijndaelRoundTransformation normal(
            nb_, mod_, tables_->inverse,
            Direction::Decrypt, false
        );
        const RijndaelRoundTransformation final(
            nb_, mod_, tables_->inverse,
            Direction::Decrypt, true
        );

        for (std::size_t round = last - 1; round > 0; --round) {
            state = normal.Transform(state, round_keys_[round]);
        }

        return final.Transform(state, round_keys_.front());
    }

    void Rijndael::SetKey(std::span<const std::byte> key) {
        if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
            throw std::invalid_argument("invalid key size");
        }

        InitializeTables();

        const RijndaelKeyExpansion expansion{nb_, mod_, tables_->direct};
        round_keys_ = expansion.GenerateRoundKeys(key);
    }

    std::size_t Rijndael::BlockSize() const {
        return nb_ << 2;
    }

    void Rijndael::InitializeTables() {
        if (tables_) {
            return;
        }

        Tables tables{};

        const auto inverse_or_zero = [this](std::byte value) {
            return value == std::byte{0} ? std::byte{0} : gf256::GF256::Inverse(value, mod_);
        };

        for (std::size_t i = 0; i < 256; ++i) {
            const auto value = static_cast<std::byte>(i);

            tables.direct[i] = ForwardAffine(inverse_or_zero(value));
            tables.inverse[i] = inverse_or_zero(InverseAffine(value));
        }

        tables_.emplace(tables);
    }
}
