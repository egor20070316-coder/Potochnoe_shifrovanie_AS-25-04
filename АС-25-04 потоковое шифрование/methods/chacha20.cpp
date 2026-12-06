#include <algorithm>
#include <vector>
#include <cstdint>

using namespace std;
using Bytes = vector<unsigned char>;

// Циклический сдвиг битов
uint32_t rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

// Чтение 4 байт в число
uint32_t load32(const unsigned char* p) {
    return uint32_t(p[0]) |
        (uint32_t(p[1]) << 8) |
        (uint32_t(p[2]) << 16) |
        (uint32_t(p[3]) << 24);
}

// Запись числа в 4 байта
void store32(unsigned char* p, uint32_t x) {
    for (int i = 0; i < 4; i++)
        p[i] = x >> (8 * i);
}

// Основное преобразование ChaCha20
void quarterRound(uint32_t& a, uint32_t& b,
    uint32_t& c, uint32_t& d) {

    a += b;
    d ^= a;
    d = rotl(d, 16);

    c += d;
    b ^= c;
    b = rotl(b, 12);

    a += b;
    d ^= a;
    d = rotl(d, 8);

    c += d;
    b ^= c;
    b = rotl(b, 7);
}

// Создание блока размером 64 байта
void makeBlock(const Bytes& key, const Bytes& iv,
    uint32_t counter, unsigned char* output) {

    uint32_t s[16] = {
        0x61707865, 0x3320646e,
        0x79622d32, 0x6b206574
    };

    for (int i = 0; i < 8; i++)
        s[4 + i] = load32(&key[i * 4]);

    s[12] = counter;
    s[13] = load32(&iv[0]);
    s[14] = load32(&iv[4]);
    s[15] = load32(&iv[8]);

    uint32_t x[16];

    for (int i = 0; i < 16; i++)
        x[i] = s[i];

    // 20 раундов = 10 циклов по 2 раунда
    for (int i = 0; i < 10; i++) {

        // Вертикальные преобразования
        quarterRound(x[0], x[4], x[8], x[12]);
        quarterRound(x[1], x[5], x[9], x[13]);
        quarterRound(x[2], x[6], x[10], x[14]);
        quarterRound(x[3], x[7], x[11], x[15]);

        // Диагональные преобразования
        quarterRound(x[0], x[5], x[10], x[15]);
        quarterRound(x[1], x[6], x[11], x[12]);
        quarterRound(x[2], x[7], x[8], x[13]);
        quarterRound(x[3], x[4], x[9], x[14]);
    }

    // Прибавляем исходное состояние
    for (int i = 0; i < 16; i++)
        store32(output + i * 4, x[i] + s[i]);
}

// Шифрование и расшифровка
void chacha20(const Bytes& input, Bytes& output,
    const Bytes& key, const Bytes& iv) {

    if (key.size() != 32 || iv.size() != 12)
        return;
    output.resize(input.size());
    uint32_t counter = 1;

    for (size_t pos = 0; pos < input.size(); pos += 64) {

        unsigned char block[64];

        makeBlock(key, iv, counter++, block);

        size_t count = min<size_t>(64, input.size() - pos);

        for (size_t i = 0; i < count; i++)
            output[pos + i] = input[pos + i] ^ block[i];
    }
}