#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace atsc3 {

// Read one A/330 packet from a byte stream without a capture container. Zero is clean EOF.
size_t readAlpPacket(std::FILE* input, std::vector<uint8_t>& buffer);

class AlpDecoder {
public:
    enum class Result { accepted, unsupported, malformed };
    using Output = std::function<void(const uint8_t*, size_t)>;
    Result consume(const uint8_t* bytes, size_t size, std::optional<unsigned> plp, const Output& output);

private:
    struct Segments {
        unsigned next = 1;
        std::vector<uint8_t> bytes;
    };
    std::map<std::pair<unsigned, unsigned>, Segments> pending_;
    std::optional<unsigned> tunerPlp_;
};

}
