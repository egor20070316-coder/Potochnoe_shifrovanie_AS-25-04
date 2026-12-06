#include <cstdint>
#include <stdexcept>
#include <vector>

using Bytes = std::vector<unsigned char>;

namespace {

    using Word = std::uint32_t;

    struct HC128State {
        Word P[512];
        Word Q[512];
        unsigned counter; 
    };

    Word ROTR32(Word x, unsigned n) {
        return (x >> n) | (x << (32 - n));
    }

    Word ROTL32(Word x, unsigned n) {
        return (x << n) | (x >> (32 - n));
    }

    Word f1(Word x) {
        return ROTR32(x, 7) ^ ROTR32(x, 18) ^ (x >> 3);
    }

    Word f2(Word x) {
        return ROTR32(x, 17) ^ ROTR32(x, 19) ^ (x >> 10);
    }
    
    Word g1(Word x, Word y, Word z) {
        return (ROTR32(x, 10) ^ ROTR32(z, 23)) + ROTR32(y, 8);
    }

    Word g2(Word x, Word y, Word z) {
        return (ROTL32(x, 10) ^ ROTL32(z, 23)) + ROTL32(y, 8);
    }

    Word h1(const HC128State& state, Word x) {
        unsigned x0 = x & 0xFFu;
        unsigned x2 = (x >> 16) & 0xFFu;
        return state.Q[x0] + state.Q[256 + x2];
    }

    Word h2(const HC128State& state, Word x) {
        unsigned x0 = x & 0xFFu;
        unsigned x2 = (x >> 16) & 0xFFu;
        return state.P[x0] + state.P[256 + x2];
    }

    Word OneStep(HC128State& state) {
        const unsigned j = state.counter % 512;
        const unsigned j3 = (j + 512 - 3) % 512;
        const unsigned j10 = (j + 512 - 10) % 512;
        const unsigned j12 = (j + 512 - 12) % 512;
        const unsigned j511 = (j + 512 - 511) % 512;

        Word s;
        if (state.counter < 512) {
            state.P[j] += g1(state.P[j3], state.P[j10], state.P[j511]);
            s = h1(state, state.P[j12]) ^ state.P[j];
        }
        else {
            state.Q[j] += g2(state.Q[j3], state.Q[j10], state.Q[j511]);
            s = h2(state, state.Q[j12]) ^ state.Q[j];
        }

        state.counter = (state.counter + 1) % 1024;
        return s;
    }

    void InitOneStep(HC128State& state) {
        const unsigned j = state.counter % 512;
        const bool updateP = state.counter < 512;

        Word s = OneStep(state);
        if (updateP) {
            state.P[j] = s;
        }
        else {
            state.Q[j] = s;
        }
    }

    Word loadWord(const Bytes& data, std::size_t offset) {
        return static_cast<Word>(data[offset])
            | (static_cast<Word>(data[offset + 1]) << 8)
            | (static_cast<Word>(data[offset + 2]) << 16)
            | (static_cast<Word>(data[offset + 3]) << 24);
    }

    void Initialization(HC128State& state, const Bytes& key, const Bytes& iv) {
        Word W[1280];

        for (unsigned i = 0; i < 4; ++i) {
            W[i] = W[i + 4] = loadWord(key, 4 * i);
            W[i + 8] = W[i + 12] = loadWord(iv, 4 * i);
        }

        for (unsigned i = 16; i < 1280; ++i) {
            W[i] = f2(W[i - 2]) + W[i - 7]
                + f1(W[i - 15]) + W[i - 16] + i;
        }

        for (unsigned i = 0; i < 512; ++i) {
            state.P[i] = W[i + 256];
            state.Q[i] = W[i + 768];
        }

        state.counter = 0;
        for (unsigned i = 0; i < 1024; ++i) {
            InitOneStep(state);
        }
    }

    void EncryptMessage(HC128State& state, const Bytes& input, Bytes& output) {
        std::size_t pos = 0;
        while (input.size() - pos >= 4) {
            Word s = OneStep(state);
            output[pos] = static_cast<unsigned char>(input[pos] ^ (s & 0xFFu));
            output[pos + 1] = static_cast<unsigned char>(input[pos + 1] ^ ((s >> 8) & 0xFFu));
            output[pos + 2] = static_cast<unsigned char>(input[pos + 2] ^ ((s >> 16) & 0xFFu));
            output[pos + 3] = static_cast<unsigned char>(input[pos + 3] ^ (s >> 24));
            pos += 4;
        }

        if (pos < input.size()) {
            Word s = OneStep(state);
            while (pos < input.size()) {
                output[pos] = static_cast<unsigned char>(input[pos] ^ (s & 0xFFu));
                s >>= 8;
                ++pos;
            }
        }
    }

} 
void hc128(const Bytes& input, Bytes& output, const Bytes& key, const Bytes& iv) {
    if (key.size() != 16 || iv.size() != 16) {
        throw std::invalid_argument("HC-128 requires a 16-byte key and a 16-byte IV");
    }

    HC128State state;
    Initialization(state, key, iv);
    output.resize(input.size());
    EncryptMessage(state, input, output);
}
