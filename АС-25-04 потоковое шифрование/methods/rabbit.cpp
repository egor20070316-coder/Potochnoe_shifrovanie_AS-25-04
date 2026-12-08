// Rabbit, RFC 4503: https://www.rfc-editor.org/rfc/rfc4503.html
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

using Bytes = std::vector<unsigned char>;

namespace {

using Word = std::uint32_t;
using Wide = std::uint64_t;
constexpr std::size_t block_size = 16;
using Block = std::array<unsigned char, block_size>;

constexpr Wide pack(Word low, Word high) noexcept {
    return (Wide{high} << 32) | low;
}

constexpr std::array<Wide, 4> counter_steps{
    pack(0x4D34D34D, 0xD34D34D3),
    pack(0x34D34D34, 0x4D34D34D),
    pack(0xD34D34D3, 0x34D34D34),
    pack(0x4D34D34D, 0xD34D34D3),
};

template <unsigned bits>
constexpr Word rotl(Word word) noexcept {
    return (word << bits) | (word >> (32 - bits));
}

Word load_word(const unsigned char* input) noexcept {
    return Word{input[0]} | (Word{input[1]} << 8) |
           (Word{input[2]} << 16) | (Word{input[3]} << 24);
}

void store_word(unsigned char* output, Word word) noexcept {
    output[0] = static_cast<unsigned char>(word);
    output[1] = static_cast<unsigned char>(word >> 8);
    output[2] = static_cast<unsigned char>(word >> 16);
    output[3] = static_cast<unsigned char>(word >> 24);
}

Word g(Word state, Word counter) noexcept {
    const Word value = state + counter;
    const Wide square = Wide{value} * value;
    return static_cast<Word>(square) ^ static_cast<Word>(square >> 32);
}

class RabbitState {
public:
    RabbitState(const Bytes& key, const Bytes& iv) noexcept {
        std::array<Word, 8> k;
        for (std::size_t j = 0; j < k.size(); ++j) {
            k[j] = Word{key[2 * j]} | (Word{key[2 * j + 1]} << 8);
        }

        // 32-битные счётчики C0 и C1 хранятся в младшей и старшей частях первой пары.
        for (std::size_t j = 0; j < x_.size(); j += 2) {
            x_[j] = (k[j + 1] << 16) | k[j];
            x_[j + 1] = (k[(j + 6) % 8] << 16) | k[(j + 5) % 8];
            const Word even_counter = (k[(j + 4) % 8] << 16) | k[(j + 5) % 8];
            const Word odd_counter = (k[j + 1] << 16) | k[(j + 2) % 8];
            counters_[j / 2] = pack(even_counter, odd_counter);
        }
        for (int round = 0; round < 4; ++round) {
            advance();
        }
        for (std::size_t pair = 0; pair < counters_.size(); ++pair) {
            const std::size_t j = (2 * pair + 4) % 8;
            counters_[pair] ^= pack(x_[j], x_[j + 1]);
        }

        const Word low = load_word(iv.data());
        const Word high = load_word(iv.data() + 4);
        const Word mixed_high = (high & 0xFFFF0000u) | (low >> 16);
        const Word mixed_low = (high << 16) | (low & 0xFFFFu);
        counters_[0] ^= pack(low, mixed_high);
        counters_[1] ^= pack(high, mixed_low);
        counters_[2] ^= pack(low, mixed_high);
        counters_[3] ^= pack(high, mixed_low);
        for (int round = 0; round < 4; ++round) {
            advance();
        }
    }

    Block next_block() noexcept {
        advance();
        Block block;
        store_word(block.data(),      x_[0] ^ (x_[5] >> 16) ^ (x_[3] << 16));
        store_word(block.data() + 4,  x_[2] ^ (x_[7] >> 16) ^ (x_[5] << 16));
        store_word(block.data() + 8,  x_[4] ^ (x_[1] >> 16) ^ (x_[7] << 16));
        store_word(block.data() + 12, x_[6] ^ (x_[3] >> 16) ^ (x_[1] << 16));
        return block;
    }

private:
    void advance() noexcept {
        std::array<Word, 8> values;
        for (std::size_t pair = 0; pair < counters_.size(); ++pair) {
            const Wide previous = counters_[pair];
            const Wide updated = previous + (counter_steps[pair] + carry_);
            // После переполнения 64-битная сумма меньше исходной пары.
            carry_ = static_cast<Word>(updated < previous);
            counters_[pair] = updated;

            const std::size_t j = 2 * pair;
            values[j] = g(x_[j], static_cast<Word>(updated));
            values[j + 1] = g(x_[j + 1], static_cast<Word>(updated >> 32));
        }

        const auto [g0, g1, g2, g3, g4, g5, g6, g7] = values;
        x_ = {
            g0 + rotl<16>(g7) + rotl<16>(g6),
            g1 + rotl<8>(g0) + g7,
            g2 + rotl<16>(g1) + rotl<16>(g0),
            g3 + rotl<8>(g2) + g1,
            g4 + rotl<16>(g3) + rotl<16>(g2),
            g5 + rotl<8>(g4) + g3,
            g6 + rotl<16>(g5) + rotl<16>(g4),
            g7 + rotl<8>(g6) + g5,
        };
    }

    std::array<Word, 8> x_;
    std::array<Wide, 4> counters_;
    Word carry_ = 0;
};

}  // namespace

void rabbit(const Bytes& input, Bytes& output, const Bytes& key, const Bytes& iv) {
    if (key.size() != 16 || iv.size() != 8 || input.size() != output.size()) {
        throw std::invalid_argument("Rabbit requires a 16-byte key, an 8-byte IV, and equal input/output lengths");
    }

    RabbitState cipher(key, iv);
    std::size_t offset = 0;
    for (; input.size() - offset >= block_size; offset += block_size) {
        const Block block = cipher.next_block();
        for (std::size_t j = 0; j < block.size(); ++j) {
            output[offset + j] = input[offset + j] ^ block[j];
        }
    }
    if (offset < input.size()) {
        const Block block = cipher.next_block();
        for (std::size_t j = 0; j < input.size() - offset; ++j) {
            output[offset + j] = input[offset + j] ^ block[j];
        }
    }
}
