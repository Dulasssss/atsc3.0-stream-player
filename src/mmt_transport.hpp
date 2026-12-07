#pragma once

#include "bmff.hpp"
#include "capture.hpp"

#include <openssl/types.h>

#include <map>
#include <string>

namespace atsc3 {

using Octets = std::basic_string_view<uint8_t>;

struct MmtpPacket {
    unsigned type;
    uint16_t id;
    uint32_t sequence;
    Octets payload;
};
std::optional<MmtpPacket> parseMmtp(const Datagram& packet);

enum class MmtKind { video, audio, captions };

struct MmtLocation {
    uint16_t id;
    uint32_t source;
    uint32_t destination;
    uint16_t port;
    bool matches(const Datagram& packet, uint16_t id) const;
};

struct MmtAsset {
    MmtKind kind;
    std::string codec;
    bool preferred;
    std::vector<MmtLocation> locations;
    std::map<uint32_t, uint64_t> presentations;
};
std::optional<std::vector<MmtAsset>> parseMpt(Octets message, const Datagram& signaling);
std::optional<Octets> verifySignedMpt(Octets message, const Signaling& signaling, X509_STORE* trust);

class MmtFragments {
public:
    explicit MmtFragments(size_t limit) : limit_(limit) {}
    std::optional<Bytes> add(unsigned indicator, unsigned counter, Octets data,
                             std::optional<uint32_t> offset = {});
    size_t buffered() const { return size_; }

private:
    struct Part {
        Bytes bytes;
        std::optional<uint32_t> offset;
    };
    void clear();
    std::map<unsigned, Part, std::greater<unsigned>> parts_;
    std::optional<unsigned> first_;
    size_t size_ = 0;
    size_t limit_;
};

}
