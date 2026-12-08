#include <stdint.h>
#include <string.h>
#include <vector>
#include <stdexcept>

class Trivium {
public:
    Trivium(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);
    void process(uint8_t* data, size_t length);
    std::vector<uint8_t> process(const std::vector<uint8_t>& input);

private:
    uint64_t s11, s12, s21, s22, s31, s32;
    uint64_t clock64();
};

static uint64_t reverse64(uint64_t n) {
    n = ((n >> 1) & 0x5555555555555555ULL) | ((n & 0x5555555555555555ULL) << 1);
    n = ((n >> 2) & 0x3333333333333333ULL) | ((n & 0x3333333333333333ULL) << 2);
    n = ((n >> 4) & 0x0F0F0F0F0F0F0F0FULL) | ((n & 0x0F0F0F0F0F0F0F0FULL) << 4);
    n = ((n >> 8) & 0x00FF00FF00FF00FFULL) | ((n & 0x00FF00FF00FF00FFULL) << 8);
    n = ((n >> 16) & 0x0000FFFF0000FFFFULL) | ((n & 0x0000FFFF0000FFFFULL) << 16);
    n = ((n >> 32) & 0x00000000FFFFFFFFULL) | ((n & 0x00000000FFFFFFFFULL) << 32);
    return n;
}

Trivium::Trivium(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
    if (key.size() != 10 || iv.size() != 10) {
        throw std::invalid_argument("Trivium: key and iv must be exactly 10 bytes");
    }

    uint8_t state[288] = { 0 };
    for (int i = 0; i < 80; ++i) {
        state[i] = (key[9 - i / 8] >> (7 - i % 8)) & 1;
        state[i + 93] = (iv[9 - i / 8] >> (7 - i % 8)) & 1;
    }
    state[285] = 1; state[286] = 1; state[287] = 1;

    auto clock1 = [&]() -> uint8_t {
        uint8_t t1 = state[65] ^ state[92];
        uint8_t t2 = state[161] ^ state[176];
        uint8_t t3 = state[242] ^ state[287];
        uint8_t output = t1 ^ t2 ^ t3;
        t1 ^= (state[90] & state[91]) ^ state[170];
        t2 ^= (state[174] & state[175]) ^ state[263];
        t3 ^= (state[285] & state[286]) ^ state[68];
        for (int i = 92; i > 0; --i)   state[i] = state[i - 1];
        state[0] = t3;
        for (int i = 176; i > 93; --i) state[i] = state[i - 1];
        state[93] = t1;
        for (int i = 287; i > 177; --i) state[i] = state[i - 1];
        state[177] = t2;
        return output;
        };

    for (int i = 0; i < 1152; ++i) clock1();

    uint64_t temp_s11 = 0, temp_s12 = 0, temp_s21 = 0, temp_s22 = 0, temp_s31 = 0, temp_s32 = 0;

    for (int i = 0; i < 64; ++i) if (state[i]) temp_s11 |= (1ULL << i);
    for (int i = 64; i < 93; ++i) if (state[i]) temp_s12 |= (1ULL << (i - 64));

    for (int i = 0; i < 64; ++i) if (state[93 + i]) temp_s21 |= (1ULL << i);
    for (int i = 64; i < 84; ++i) if (state[93 + i]) temp_s22 |= (1ULL << (i - 64));

    for (int i = 0; i < 64; ++i) if (state[177 + i]) temp_s31 |= (1ULL << i);
    for (int i = 64; i < 111; ++i) if (state[177 + i]) temp_s32 |= (1ULL << (i - 64));

    s11 = reverse64(temp_s11);
    s12 = reverse64(temp_s12);
    s21 = reverse64(temp_s21);
    s22 = reverse64(temp_s22);
    s31 = reverse64(temp_s31);
    s32 = reverse64(temp_s32);
}

uint64_t Trivium::clock64() {
    uint64_t s66 = (s12 << 62) ^ (s11 >> 2);
    uint64_t s93 = (s12 << 35) ^ (s11 >> 29);
    uint64_t s162 = (s22 << 59) ^ (s21 >> 5);
    uint64_t s177 = (s22 << 44) ^ (s21 >> 20);
    uint64_t s243 = (s32 << 62) ^ (s31 >> 2);
    uint64_t s288 = (s32 << 17) ^ (s31 >> 47);
    uint64_t s91 = (s12 << 37) ^ (s11 >> 27);
    uint64_t s92 = (s12 << 36) ^ (s11 >> 28);
    uint64_t s171 = (s22 << 50) ^ (s21 >> 14);
    uint64_t s175 = (s22 << 46) ^ (s21 >> 18);
    uint64_t s176 = (s22 << 45) ^ (s21 >> 19);
    uint64_t s264 = (s32 << 41) ^ (s31 >> 23);
    uint64_t s286 = (s32 << 19) ^ (s31 >> 45);
    uint64_t s287 = (s32 << 18) ^ (s31 >> 46);
    uint64_t s69 = (s12 << 59) ^ (s11 >> 5);

    uint64_t t1 = s66 ^ s93;
    uint64_t t2 = s162 ^ s177;
    uint64_t t3 = s243 ^ s288;
    uint64_t z = t1 ^ t2 ^ t3;

    t1 ^= (s91 & s92) ^ s171;
    t2 ^= (s175 & s176) ^ s264;
    t3 ^= (s286 & s287) ^ s69;

    s12 = s11; s11 = t3;
    s22 = s21; s21 = t1;
    s32 = s31; s31 = t2;

    return z;
}

void Trivium::process(uint8_t* data, size_t length) {
    size_t i = 0;
    for (; i + 8 <= length; i += 8) {
        uint64_t keystream = clock64();
        uint64_t swapped = 0;
        for (int b = 0; b < 8; ++b) {
            swapped |= ((keystream >> (b * 8)) & 0xFF) << ((7 - b) * 8);
        }
        uint64_t* data64 = reinterpret_cast<uint64_t*>(data + i);
        *data64 ^= swapped;
    }
    if (i < length) {
        uint64_t keystream = clock64();
        uint64_t swapped = 0;
        for (int b = 0; b < 8; ++b) {
            swapped |= ((keystream >> (b * 8)) & 0xFF) << ((7 - b) * 8);
        }
        for (; i < length; ++i) {
            data[i] ^= (uint8_t)(swapped & 0xFF);
            swapped >>= 8;
        }
    }
}

std::vector<uint8_t> Trivium::process(const std::vector<uint8_t>& input) {
    std::vector<uint8_t> output = input;
    process(output.data(), output.size());
    return output;
}

std::vector<uint8_t> trivium_crypt(const std::vector<uint8_t>& input,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& iv) {
    Trivium t(key, iv);
    return t.process(input);
}
void trivium(const std::vector<unsigned char>& input,
             std::vector<unsigned char>& output,
             const std::vector<unsigned char>& key,
             const std::vector<unsigned char>& iv) {
    Trivium cipher(key, iv);
    output = input;
    cipher.process(output.data(), output.size());
}
