#include "mmt_transport.hpp"

#include "atsc3_cms_utils.h"

#include <openssl/cms.h>
#include <openssl/err.h>

#include <algorithm>

namespace atsc3 {
namespace {

// An exact read fails the enclosing table without advancing beyond the message.
class Reader {
public:
    explicit Reader(Octets bytes) : bytes_(bytes) {}
    Octets take(size_t size) {
        if (size > bytes_.size()) {
            valid_ = false;
            return {};
        }
        auto result = bytes_.substr(0, size);
        bytes_.remove_prefix(size);
        return result;
    }
    unsigned byte() {
        const auto bytes = take(1);
        return bytes.empty() ? 0 : bytes[0];
    }
    uint16_t word() {
        const auto bytes = take(2);
        return bytes.empty() ? 0 : read16(bytes.data());
    }
    uint32_t dword() {
        const auto bytes = take(4);
        return bytes.empty() ? 0 : read32(bytes.data());
    }
    bool empty() const { return bytes_.empty(); }
    bool valid() const { return valid_; }

private:
    Octets bytes_;
    bool valid_ = true;
};

std::optional<MmtKind> assetKind(std::string_view type) {
    if (type == "hev1" || type == "hev2" || type == "hvc1" || type == "hvc2" || type == "avc1" ||
        type == "avc3" || type == "av01" || type == "lvh1" || type == "lhe1" ||
        type == "vvc1" || type == "vvi1") return MmtKind::video;
    if (type == "ac-4" || type == "mp4a" || type == "mhm1" || type == "mhm2" ||
        type == "mha1" || type == "mha2" || type == "ec-3" || type == "ac-3") return MmtKind::audio;
    if (type == "stpp" || type == "imsc" || type == "wvtt") return MmtKind::captions;
    return {};
}

bool verifyDetached(Octets content, Octets signature, X509_STORE* trust) {
    auto* at = signature.data();
    std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> cms(
        d2i_CMS_ContentInfo(nullptr, &at, signature.size()), CMS_ContentInfo_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new_mem_buf(content.data(), content.size()), BIO_free);
    const bool verified = cms && at == signature.data() + signature.size() && CMS_is_detached(cms.get()) == 1 &&
        input && CMS_verify(cms.get(), nullptr, trust, input.get(), nullptr, CMS_BINARY) == 1;
    if (!verified) ERR_clear_error();
    return verified;
}

bool verifyBroadcastSignature(Octets content, Octets signature, const Signaling& signaling) {
    auto* cdt = signaling.native()->lls_latest_certification_data_table;
    if (!cdt) return false;
    auto* entity = atsc3_cms_entity_new();
    if (!entity) throw std::bad_alloc();
    auto* context = atsc3_cms_validation_context_new(entity);
    if (!context) {
        atsc3_cms_entity_free(&entity);
        throw std::bad_alloc();
    }
    const auto release = [](atsc3_cms_validation_context_t* value) { atsc3_cms_validation_context_free(&value); };
    std::unique_ptr<atsc3_cms_validation_context_t, decltype(release)> owner(context, release);
    entity->raw_binary_payload = block_Alloc(content.size());
    entity->signature = block_Alloc(signature.size());
    if (!entity->raw_binary_payload || !entity->signature) throw std::bad_alloc();
    block_Write(entity->raw_binary_payload, content.data(), content.size());
    block_Write(entity->signature, signature.data(), signature.size());
    block_Rewind(entity->raw_binary_payload);
    block_Rewind(entity->signature);
    context->transients.atsc3_certification_data = &cdt->certification_data;
    const bool verified = atsc3_cms_validate_from_context(context) && context->cms_signature_valid &&
        entity->cms_verified_extracted_payload && entity->cms_verified_extracted_payload->p_size == content.size() &&
        std::equal(content.begin(), content.end(), entity->cms_verified_extracted_payload->p_buffer);
    if (!verified) ERR_clear_error();
    return verified;
}

}

std::optional<Octets> verifySignedMpt(Octets message, const Signaling& signaling, X509_STORE* trust) {
    if (message.size() < 14 || read16(message.data()) != 0x8101 ||
        read32(message.data() + 3) != message.size() - 7) return {};
    const auto instance = message.substr(7);
    const auto id = read16(instance.data());
    if (id < 0x11 || id > 0x20) return {};
    const size_t length = 5 + read16(instance.data() + 3);
    if (instance.size() - 2 < length) return {};
    const auto signature = instance.substr(length + 2);
    if (signature.empty() || signature.size() != read16(instance.data() + length)) return {};
    const auto content = instance.substr(0, length);
    const bool verified = trust ? verifyDetached(content, signature, trust) :
        verifyBroadcastSignature(content, signature, signaling);
    if (!verified) return {};
    return content;
}

std::optional<MmtpPacket> parseMmtp(const Datagram& packet) {
    const Octets bytes(packet.bytes, packet.size);
    if (bytes.size() < 14 || bytes[0] >> 6 != 1 || (bytes[0] & 0x18) ||
        (bytes[1] & 0x20)) return {}; // Plain MMTP v1, with no FEC payload ID or header compression.
    size_t header = (bytes[0] & 0x20) ? 18 : 14;
    if (bytes.size() < header) return {};
    if (bytes[0] & 4) {
        if (bytes.size() - header < 4) return {};
        header += 4 + read16(bytes.data() + header + 2);
        if (header > bytes.size()) return {};
    }
    return MmtpPacket{unsigned(bytes[1] & 15), read16(bytes.data() + 2),
                      read32(bytes.data() + 8), bytes.substr(header)};
}

bool MmtLocation::matches(const Datagram& packet, uint16_t id) const {
    return this->id == id && packet.destination == destination && packet.destinationPort == port &&
           (!source || source == packet.source);
}

std::optional<std::vector<MmtAsset>> parseMpt(Octets message, const Datagram& signaling) {
    Reader packet(message);
    const auto id = packet.word();
    if (id < 0x0011 || id > 0x0020) return {};
    packet.byte(); // message version
    const auto body = packet.take(packet.word());
    if (!packet.valid() || body.size() < 6) return {};
    Reader table(body);
    const auto tableId = table.byte();
    if (tableId < 0x11 || tableId > 0x20) return {};
    table.byte(); // table version
    const auto length = table.word();
    if (length != body.size() - 4) return {};
    table.byte(); // MP table mode
    if (tableId == 0x11 || tableId == 0x20) {
        table.take(table.byte()); // package ID
        table.take(table.word()); // table descriptors
    }

    std::vector<MmtAsset> assets;
    const unsigned count = table.byte();
    for (unsigned i = 0; i < count && table.valid(); ++i) {
        if (table.byte() != 0) return {}; // ATSC MPT asset identifiers use the Asset ID structure.
        table.dword(); // ID namespace
        table.take(table.dword());
        const auto fourcc = table.take(4);
        if (fourcc.empty()) return {};
        const std::string codec(fourcc.begin(), fourcc.end());
        const auto kind = assetKind(codec);
        const auto flags = table.byte();
        if (flags & 1) {
            table.byte(); // clock relation ID
            if (table.byte() & 1) table.dword(); // optional asset timescale
        }
        std::vector<MmtLocation> locations;
        const auto locationCount = table.byte();
        for (unsigned index = 0; index < locationCount && table.valid(); ++index) {
            switch (table.byte()) {
            case 0:
                locations.push_back({table.word(), signaling.source, signaling.destination,
                                     signaling.destinationPort});
                break;
            case 1: {
                const auto source = table.dword();
                const auto destination = table.dword();
                const auto port = table.word();
                locations.push_back({table.word(), source, destination, port});
                break;
            }
            case 2: // IPv6 has a defined length. Playback still consumes IPv4.
                table.take(36);
                break;
            default:
                return {}; // Unknown location syntax cannot be skipped safely.
            }
        }
        Reader descriptors(table.take(table.word()));
        std::map<uint32_t, uint64_t> presentations;
        while (!descriptors.empty() && descriptors.valid()) {
            const auto tag = descriptors.word();
            const auto value = descriptors.take(descriptors.byte());
            if (tag != 1 || value.size() % 12) continue;
            for (size_t pos = 0; pos < value.size(); pos += 12) {
                const auto* tuple = value.data() + pos;
                presentations[read32(tuple)] = (uint64_t(read32(tuple + 4)) << 32) | read32(tuple + 8);
            }
        }
        if (!descriptors.valid()) return {};
        if (kind && !locations.empty()) {
            assets.push_back({*kind, codec, bool(flags & 2), std::move(locations), std::move(presentations)});
        }
    }
    if (!packet.valid() || !table.valid() || !table.empty()) return {};
    return assets;
}

void MmtFragments::clear() {
    parts_.clear();
    first_.reset();
    size_ = 0;
}

std::optional<Bytes> MmtFragments::add(unsigned indicator, unsigned counter, Octets data,
                                     std::optional<uint32_t> offset) {
    // A timed MFU can end at the declared sample size with a header-only Last fragment.
    if (data.size() > limit_ || (data.empty() && !(indicator == 3 && offset))) return {};
    if (indicator == 0) {
        if ((offset && *offset) || counter) return {};
        clear();
        return Bytes(data.begin(), data.end());
    }
    if ((indicator == 3) != (counter == 0) || (indicator == 1 && offset && *offset)) return {};
    if (indicator == 1) {
        // A new Start with different size supersedes stale state for this data unit.
        if (first_ && *first_ != counter) clear();
        while (!parts_.empty() && parts_.begin()->first > counter) {
            size_ -= parts_.begin()->second.bytes.size();
            parts_.erase(parts_.begin());
        }
        first_ = counter;
    }
    if ((first_ && counter > *first_) || (indicator == 2 && first_ == counter)) return {};
    if (parts_.count(counter)) return {};
    if (size_ + data.size() > limit_) {
        clear();
        return {};
    }
    parts_.emplace(counter, Part{Bytes(data.begin(), data.end()), offset});
    size_ += data.size();
    if (!first_ || parts_.size() < *first_ + 1 || parts_.begin()->first != *first_) return {};

    Bytes result;
    result.reserve(size_);
    for (const auto& part : parts_) {
        if (part.second.offset && *part.second.offset != result.size()) {
            clear();
            return {};
        }
        result.insert(result.end(), part.second.bytes.begin(), part.second.bytes.end());
    }
    clear();
    return result;
}

}
