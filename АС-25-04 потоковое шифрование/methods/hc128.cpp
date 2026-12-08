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

    
