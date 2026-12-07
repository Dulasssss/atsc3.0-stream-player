#include "alp.hpp"

#include <array>
#include <stdexcept>
#include <string>

namespace atsc3 {
namespace {

struct Header {
    size_t size = 2;
    size_t payload = 0;
    unsigned components = 1;
    unsigned sid = 256; // Keep untagged packets separate from SID zero.
    std::optional<unsigned> segment;
    std::optional<unsigned> tunerPlp;
    bool last = false;
};

// "ensure" lets the same parser read a bounded capture record or request more header bytes from a file.
template<class Ensure>
std::optional<Header> parseHeader(const uint8_t* bytes, Ensure ensure) {
    if (!ensure(1)) return {};
    const unsigned type = bytes[0] >> 5;
    Header header;
    if (type == 7) {
        const unsigned count = (bytes[0] >> 1) & 15;
        const bool additional = bytes[0] & 1;
        header.size = additional ? 2 : 1;
        if (!ensure(header.size)) return {};
        const bool deletedHeaders = additional && (bytes[1] & 0x80);
        // Sync bytes are always removed. Header deletion keeps three header bytes only on the first TS packet.
        header.payload = (count ? count : 16) * (deletedHeaders ? 184 : 187) + (deletedHeaders ? 3 : 0);
        return header;
    }
    if (!ensure(header.size)) return {};
    const bool multiple = bytes[0] & 0x10;
    const bool extraHeader = bytes[0] & 0x08;
    const bool concatenated = multiple && extraHeader;
    header.payload = (size_t(bytes[0] & 7) << 8) | bytes[1];
    uint8_t flags = 0;
    if (multiple || extraHeader) {
        if (!ensure(3)) return {};
        flags = bytes[2];
        ++header.size;
    }
    if (concatenated) {
        header.payload |= size_t(flags >> 4) << 11;
        header.components = ((flags >> 1) & 7) + 2;
        header.size += ((header.components - 1) * 12 + 7) / 8;
    } else if (multiple) {
        header.segment = flags >> 3;
        header.last = flags & 4;
    } else if (extraHeader) {
        header.payload |= size_t(flags >> 3) << 11;
    }

    if (type == 4) header.size += 5; // Link-layer signaling.
    if (type == 6) header.size += 2; // Extended packet type.
    if (flags & (concatenated ? 1 : 2)) {
        if (!ensure(header.size + 1)) return {};
        header.sid = bytes[header.size++];
    }
    if (!concatenated && (flags & 1)) {
        if (!ensure(header.size + 2)) return {};
        const size_t extension = size_t(bytes[header.size + 1]) + 3;
        if (!ensure(header.size + extension)) return {};
        // SiliconDust captures can announce the current PLP with a Sony extension-only record.
        if (!header.payload && bytes[header.size] == 0xf1 && extension == 3) {
            header.tunerPlp = bytes[header.size + 2] >> 2;
        }
        header.size += extension;
    }
    if (!ensure(header.size)) return {};
    return header;
}

}

size_t readAlpPacket(std::FILE* input, std::vector<uint8_t>& buffer) {
    // The payload is at most 65,535 bytes. The largest optional extension is 258 bytes.
    if (buffer.empty()) buffer.resize(65535 + 280);
    size_t filled = 0;
    auto ensure = [&](size_t needed) {
        if (needed > buffer.size()) return false;
        if (needed > filled) filled += std::fread(buffer.data() + filled, 1, needed - filled, input);
        return filled >= needed;
    };
    if (!ensure(1)) {
        if (std::ferror(input)) throw std::runtime_error("raw ALP read failed");
        return 0;
    }
    const unsigned type = buffer[0] >> 5;
    if ((type & 1) && type != 7) {
        throw std::runtime_error("reserved packet type " + std::to_string(type) + " in raw ALP stream");
    }
    const auto header = parseHeader(buffer.data(), ensure);
    if (header && ensure(header->size + header->payload)) return header->size + header->payload;
    if (std::ferror(input)) throw std::runtime_error("raw ALP read failed");
    throw std::runtime_error("truncated raw ALP packet at end of file");
}

AlpDecoder::Result AlpDecoder::consume(const uint8_t* bytes, size_t size, std::optional<unsigned> plp,
                                       const Output& output) {
    if (size < 2) return Result::malformed;
    if (bytes[0] >> 5) return Result::unsupported; // A/330 packet type 0 carries IPv4.
    const auto header = parseHeader(bytes, [size](size_t needed) { return needed <= size; });
    if (!header || header->payload > size - header->size) return Result::malformed;
    if (!plp && header->tunerPlp) tunerPlp_ = header->tunerPlp;
    if (!header->payload) return Result::unsupported; // Some tuners emit extension-only PLP/timing records.

    auto* payload = bytes + header->size;
    if (!header->segment) {
        std::array<size_t, 9> components{};
        size_t remaining = header->payload;
        for (unsigned i = 0; i + 1 < header->components; ++i) {
            const auto* field = bytes + 3 + i * 12 / 8;
            const size_t length = i % 2 ? (size_t(field[0] & 15) << 8) | field[1]
                                        : (size_t(field[0]) << 4) | (field[1] >> 4);
            if (!length || length >= remaining) return Result::malformed;
            components[i] = length;
            remaining -= length;
        }
        components[header->components - 1] = remaining;
        for (unsigned i = 0; i < header->components; ++i) {
            output(payload, components[i]);
            payload += components[i];
        }
        return Result::accepted;
    }

    const auto key = std::make_pair(plp.value_or(tunerPlp_.value_or(64)), header->sid);
    const unsigned sequence = *header->segment;
    const bool last = header->last;
    const size_t length = header->payload;
    if (!sequence) {
        if (last) return Result::malformed;
        if (pending_.size() >= 64 && !pending_.count(key)) return Result::unsupported;
        pending_[key] = {1, {payload, payload + length}};
        return Result::accepted;
    }
    const auto it = pending_.find(key);
    if (it == pending_.end()) return Result::unsupported; // Capture can start mid-packet.
    auto& segments = it->second;
    if (sequence != segments.next || segments.bytes.size() + length > 65535 || (sequence == 31 && !last)) {
        pending_.erase(it);
        return Result::malformed;
    }
    segments.bytes.insert(segments.bytes.end(), payload, payload + length);
    ++segments.next;
    if (last) {
        output(segments.bytes.data(), segments.bytes.size());
        pending_.erase(it);
    }
    return Result::accepted;
}

}
