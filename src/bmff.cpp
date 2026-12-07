#include "bmff.hpp"
#include "capture.hpp"

#include <algorithm>
#include <limits>

namespace atsc3 {

namespace {

struct Box {
    std::string_view type;
    size_t at;
    size_t body;
    size_t end;
};

uint64_t read64(const uint8_t* bytes) {
    return (uint64_t(read32(bytes)) << 32) | read32(bytes + 4);
}

void put32(Bytes& bytes, size_t at, uint32_t value) {
    for (size_t i = 0; i < 4; ++i) bytes[at + i] = value >> (24 - i * 8);
}

std::optional<Box> box(const Bytes& bytes, size_t at, size_t end, bool partialMdat = false) {
    if (at > end || end - at < 8) return {};
    uint64_t length = read32(bytes.data() + at);
    size_t header = 8;
    const std::string_view type(reinterpret_cast<const char*>(bytes.data() + at + 4), 4);
    if (length == 1) {
        if (end - at < 16) return {};
        length = read64(bytes.data() + at + 8);
        header = 16;
    }
    if (length < header) return {};
    if (length > end - at) {
        if (!partialMdat || type != "mdat" || header != 8 || end - at != header) return {};
        return Box{type, at, at + header, end};
    }
    return Box{type, at, at + header, at + static_cast<size_t>(length)};
}

std::optional<Box> find(const Bytes& bytes, size_t from, size_t end, std::string_view type) {
    while (auto current = box(bytes, from, end)) {
        if (current->type == type) return current;
        from = current->end;
    }
    return {};
}

std::optional<Box> child(const Bytes& bytes, const Box& parent, std::string_view type) {
    return find(bytes, parent.body, parent.end, type);
}

bool mediaTrack(const Bytes& bytes, const Box& trak, std::string_view kind) {
    const auto mdia = child(bytes, trak, "mdia");
    if (!mdia) return false;
    const auto hdlr = child(bytes, *mdia, "hdlr");
    return hdlr && hdlr->end - hdlr->body >= 12 &&
        std::string_view(reinterpret_cast<const char*>(bytes.data() + hdlr->body + 8), 4) == kind;
}

std::optional<size_t> trackIdOffset(const Bytes& bytes, const Box& trak) {
    const auto tkhd = child(bytes, trak, "tkhd");
    if (!tkhd || tkhd->end - tkhd->body < 4 || bytes[tkhd->body] > 1) return {};
    const size_t offset = tkhd->body + (bytes[tkhd->body] == 1 ? 20 : 12);
    if (offset + 4 > tkhd->end) return {};
    return offset;
}

bool mediaInit(Bytes& bytes, uint32_t* selectedTrack, std::string_view kind) {
    bool ftyp = false;
    uint32_t video = 0;
    size_t pos = 0;
    while (auto current = box(bytes, pos, bytes.size())) {
        if (current->type == "ftyp") ftyp = true;
        if (current->type == "moov") {
            size_t next = current->body;
            while (auto entry = box(bytes, next, current->end)) {
                if (!video && entry->type == "trak" && mediaTrack(bytes, *entry, kind)) {
                    const auto offset = trackIdOffset(bytes, *entry);
                    if (offset) video = read32(bytes.data() + *offset);
                }
                next = entry->end;
            }
        }
        pos = current->end;
    }
    if (!ftyp || !video || (pos != bytes.size() && (bytes.size() - pos != 1 || bytes[pos] != 0))) return false;
    bytes.resize(pos);
    if (selectedTrack) *selectedTrack = video;
    return true;
}

void append(Bytes& destination, const Bytes& source, size_t begin, size_t end) {
    destination.insert(destination.end(), source.begin() + begin, source.begin() + end);
}

std::optional<Box> matchingFragmentTrack(const Bytes& bytes, const Box& moof, uint32_t track) {
    size_t pos = moof.body;
    while (auto entry = box(bytes, pos, moof.end)) {
        if (entry->type == "traf") {
            const auto tfhd = child(bytes, *entry, "tfhd");
            if (tfhd && tfhd->end - tfhd->body >= 8 && read32(bytes.data() + tfhd->body + 4) == track) return entry;
        }
        pos = entry->end;
    }
    return {};
}

std::optional<uint64_t> decodeTime(const Bytes& bytes, const Box& field) {
    if (field.end - field.body < 8) return {};
    if (bytes[field.body] == 0) return read32(bytes.data() + field.body + 4);
    if (bytes[field.body] != 1 || field.end - field.body < 12) return {};
    return read64(bytes.data() + field.body + 4);
}

}

bool videoInit(Bytes& bytes, uint32_t* selectedTrack) { return mediaInit(bytes, selectedTrack, "vide"); }
bool audioInit(Bytes& bytes, uint32_t* selectedTrack) { return mediaInit(bytes, selectedTrack, "soun"); }
bool textInit(Bytes& bytes, uint32_t* selectedTrack) {
    return mediaInit(bytes, selectedTrack, "subt") || mediaInit(bytes, selectedTrack, "text") ||
           mediaInit(bytes, selectedTrack, "sbtl");
}

bool mediaSegment(const Bytes& bytes) {
    bool moof = false;
    bool mdat = false;
    size_t pos = 0;
    while (auto current = box(bytes, pos, bytes.size())) {
        if (current->type == "moof") moof = true;
        if (current->type == "mdat" && moof && current->end > current->body) mdat = true;
        pos = current->end;
    }
    return moof && mdat && pos == bytes.size();
}

std::optional<Bytes> mergeTrackInit(const Bytes& video, const Bytes& audio, uint32_t audioTrack,
                                    uint32_t& outputAudioTrack) {
    const auto vm = find(video, 0, video.size(), "moov");
    const auto am = find(audio, 0, audio.size(), "moov");
    if (!vm || !am || vm->body - vm->at != 8) return {};
    const auto amvex = child(audio, *am, "mvex");
    if (!amvex) return {};
    Bytes audioTrak;
    Bytes audioTrex;
    std::optional<size_t> audioTrackOffset;
    size_t pos = am->body;
    while (auto entry = box(audio, pos, am->end)) {
        if (entry->type == "trak") {
            const auto id = trackIdOffset(audio, *entry);
            if (id && read32(audio.data() + *id) == audioTrack) {
                append(audioTrak, audio, entry->at, entry->end);
                audioTrackOffset = *id - entry->at;
                break;
            }
        }
        pos = entry->end;
    }
    pos = amvex->body;
    while (auto entry = box(audio, pos, amvex->end)) {
        if (entry->type == "trex" && entry->end - entry->body >= 8 &&
            read32(audio.data() + entry->body + 4) == audioTrack && entry->body - entry->at == 8) {
            append(audioTrex, audio, entry->at, entry->end);
            break;
        }
        pos = entry->end;
    }
    if (!audioTrackOffset || audioTrex.empty()) return {};

    uint32_t maxTrack = 0;
    pos = vm->body;
    while (auto entry = box(video, pos, vm->end)) {
        if (entry->type == "trak") {
            const auto id = trackIdOffset(video, *entry);
            if (!id) return {};
            maxTrack = std::max(maxTrack, read32(video.data() + *id));
        }
        pos = entry->end;
    }
    if (!maxTrack || maxTrack >= UINT32_MAX - 1 || pos != vm->end) return {};
    const uint32_t audioId = maxTrack + 1;
    put32(audioTrak, *audioTrackOffset, audioId);
    put32(audioTrex, 12, audioId);

    Bytes result;
    append(result, video, 0, vm->body);
    bool added = false;
    pos = vm->body;
    while (auto entry = box(video, pos, vm->end)) {
        if (entry->type == "mvex" && !added) {
            if (entry->body - entry->at != 8) return {};
            append(result, audioTrak, 0, audioTrak.size());
            const size_t mvex = result.size();
            append(result, video, entry->at, entry->end);
            append(result, audioTrex, 0, audioTrex.size());
            put32(result, mvex, result.size() - mvex);
            added = true;
        } else {
            append(result, video, entry->at, entry->end);
            if (entry->type == "mvhd" && entry->end - entry->body >= 100) {
                put32(result, result.size() - 4, std::max(audioId + 1, read32(video.data() + entry->end - 4)));
            }
        }
        pos = entry->end;
    }
    if (!added) return {};
    put32(result, vm->at, result.size() - vm->at);
    append(result, video, vm->end, video.size());
    outputAudioTrack = audioId;
    return result;
}

std::optional<uint32_t> trackTimescale(const Bytes& init, uint32_t track) {
    const auto moov = find(init, 0, init.size(), "moov");
    if (!moov) return {};
    size_t pos = moov->body;
    while (auto entry = box(init, pos, moov->end)) {
        if (entry->type == "trak") {
            const auto id = trackIdOffset(init, *entry);
            if (id && read32(init.data() + *id) == track) {
                const auto mdia = child(init, *entry, "mdia");
                if (!mdia) return {};
                const auto mdhd = child(init, *mdia, "mdhd");
                if (!mdhd || mdhd->end - mdhd->body < 4 || init[mdhd->body] > 1) return {};
                const size_t ts = mdhd->body + (init[mdhd->body] == 1 ? 20 : 12);
                if (ts + 4 > mdhd->end) return {};
                const auto scale = read32(init.data() + ts);
                return scale ? std::optional<uint32_t>(scale) : std::nullopt;
            }
        }
        pos = entry->end;
    }
    return {};
}

bool isolateTrack(Bytes& init, uint32_t track) {
    const auto moov = find(init, 0, init.size(), "moov");
    if (!moov || moov->body - moov->at != 8) return false;
    Bytes isolated;
    append(isolated, init, 0, moov->body);
    bool found = false;
    size_t pos = moov->body;
    while (auto entry = box(init, pos, moov->end)) {
        pos = entry->end;
        if (entry->type == "trak") {
            const auto id = trackIdOffset(init, *entry);
            if (!id) return false;
            if (read32(init.data() + *id) != track) continue;
            if (found) return false;
            found = true;
        }
        if (entry->type != "mvex") {
            append(isolated, init, entry->at, entry->end);
            continue;
        }
        if (entry->body - entry->at != 8) return false;
        const auto mvex = isolated.size();
        append(isolated, init, entry->at, entry->body);
        size_t next = entry->body;
        while (auto inside = box(init, next, entry->end)) {
            next = inside->end;
            if (inside->type == "trex") {
                if (inside->end - inside->body < 24) return false;
                if (read32(init.data() + inside->body + 4) != track) continue;
            }
            append(isolated, init, inside->at, inside->end);
        }
        if (next != entry->end) return false;
        put32(isolated, mvex, isolated.size() - mvex);
    }
    if (!found || pos != moov->end) return false;
    put32(isolated, moov->at, isolated.size() - moov->at);
    append(isolated, init, moov->end, init.size());
    init = std::move(isolated);
    return true;
}

std::optional<uint64_t> routeDecodeTime(const Bytes& segment, uint32_t track) {
    const auto moof = find(segment, 0, segment.size(), "moof");
    if (!moof) return {};
    const auto traf = matchingFragmentTrack(segment, *moof, track);
    if (!traf) return {};
    const auto tfdt = child(segment, *traf, "tfdt");
    return tfdt ? decodeTime(segment, *tfdt) : std::nullopt;
}

bool prepareRouteSegment(Bytes& bytes, uint32_t track, uint32_t outputTrack, uint64_t origin) {
    Bytes stream;
    size_t pos = 0;
    while (auto entry = box(bytes, pos, bytes.size())) {
        if (entry->type == "moof") {
            size_t next = entry->body;
            bool found = false;
            while (auto inside = box(bytes, next, entry->end)) {
                if (inside->type == "traf") {
                    const auto tfhd = child(bytes, *inside, "tfhd");
                    if (!tfhd || tfhd->end - tfhd->body < 8 || found ||
                        read32(bytes.data() + tfhd->body + 4) != track || (bytes[tfhd->body + 3] & 1)) return false;
                    put32(bytes, tfhd->body + 4, outputTrack);
                    if (origin) {
                        if (const auto tfdt = child(bytes, *inside, "tfdt")) {
                            const auto time = decodeTime(bytes, *tfdt);
                            if (!time || *time < origin) return false;
                            const auto relative = *time - origin;
                            if (bytes[tfdt->body] == 1) {
                                put32(bytes, tfdt->body + 4, relative >> 32);
                                put32(bytes, tfdt->body + 8, relative);
                            } else {
                                put32(bytes, tfdt->body + 4, relative);
                            }
                        }
                    }
                    found = true;
                }
                next = inside->end;
            }
            if (!found || next != entry->end) return false;
        }
        // A segmented capture can carry a self-contained, zero-based index
        // in every object. For a sequential stream, use the moof timestamps.
        if (entry->type != "sidx" && entry->type != "ssix") append(stream, bytes, entry->at, entry->end);
        pos = entry->end;
    }
    if (pos != bytes.size()) return false;
    bytes = std::move(stream);
    return true;
}

std::optional<Fragment> mmtFragment(Bytes header, uint32_t trackId, const Bytes& init) {
    auto moof = box(header, 0, header.size());
    if (!moof || moof->type != "moof") return {};
    auto mdat = box(header, moof->end, header.size(), true);
    if (!mdat || mdat->type != "mdat" || mdat->body != header.size()) return {};

    // An MPU can carry an additional hint track in the same moof. Only the
    // selected media track has corresponding MFUs in this output stream.
    if (moof->body != 8 || !trackId) return {};
    Bytes mediaHeader(header.begin(), header.begin() + moof->body);
    size_t next = moof->body;
    bool foundTrack = false;
    while (auto item = box(header, next, moof->end)) {
        bool keep = item->type != "traf";
        if (!keep) {
            const auto tfhd = child(header, *item, "tfhd");
            if (!tfhd || tfhd->end - tfhd->body < 8) return {};
            keep = read32(header.data() + tfhd->body + 4) == trackId;
            if (keep && foundTrack) return {};
            foundTrack |= keep;
        }
        if (keep && item->type == "traf" && !child(header, *item, "tfdt")) {
            // An MPU timestamp descriptor can supply the origin even if its movie metadata omitted tfdt.
            const auto tfhd = child(header, *item, "tfhd");
            if (!tfhd || item->body - item->at != 8) return {};
            const size_t trafOffset = mediaHeader.size();
            append(mediaHeader, header, item->at, tfhd->end);
            const uint8_t tfdt[] = {0, 0, 0, 20, 't', 'f', 'd', 't', 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            mediaHeader.insert(mediaHeader.end(), std::begin(tfdt), std::end(tfdt));
            append(mediaHeader, header, tfhd->end, item->end);
            put32(mediaHeader, trafOffset, mediaHeader.size() - trafOffset);
        } else if (keep) {
            append(mediaHeader, header, item->at, item->end);
        }
        next = item->end;
    }
    if (!foundTrack || next != moof->end) return {};
    put32(mediaHeader, 0, mediaHeader.size());
    append(mediaHeader, header, mdat->at, header.size());
    header = std::move(mediaHeader);
    moof = box(header, 0, header.size());
    mdat = box(header, moof->end, header.size(), true);
    const auto mfhd = child(header, *moof, "mfhd");
    const auto traf = child(header, *moof, "traf");
    if (!mfhd || mfhd->end - mfhd->body < 8 || !traf ||
        find(header, traf->end, moof->end, "traf")) return {};
    const auto tfhd = child(header, *traf, "tfhd");
    const auto tfdt = child(header, *traf, "tfdt");
    if (!tfhd || !tfdt || tfhd->end - tfhd->body < 8 || !decodeTime(header, *tfdt)) return {};

    const auto tfhdFlags = read32(header.data() + tfhd->body) & 0x00ffffff;
    if (tfhdFlags & 1) return {}; // absolute data offsets are not usable in a new file
    const auto version = header[tfdt->body];
    if (version > 1 || (version == 1 && tfdt->end - tfdt->body < 12)) return {};

    size_t field = tfhd->body + 8 + (tfhdFlags & 2 ? 4 : 0);
    uint32_t defaultDuration = 0;
    uint32_t defaultSize = 0;
    if (const auto initMoov = find(init, 0, init.size(), "moov")) {
        if (const auto mvex = child(init, *initMoov, "mvex")) {
            const auto trex = child(init, *mvex, "trex");
            if (trex && trex->end - trex->body >= 24 && read32(init.data() + trex->body + 4) == trackId) {
                defaultDuration = read32(init.data() + trex->body + 12);
                defaultSize = read32(init.data() + trex->body + 16);
            }
        }
    }
    if (tfhdFlags & 8) {
        if (field + 4 > tfhd->end) return {};
        defaultDuration = read32(header.data() + field);
        field += 4;
    }
    if (tfhdFlags & 16) {
        if (field + 4 > tfhd->end) return {};
        defaultSize = read32(header.data() + field);
    }
    Fragment result{};
    result.sequenceOffset = mfhd->body + 4;
    result.decodeOffset = tfdt->body + 4;
    result.wideTime = version == 1;
    result.mdatOffset = mdat->at;
    result.trackOffset = tfhd->body + 4;
    uint64_t dataOffset = header.size();
    next = traf->body;
    while (auto run = box(header, next, traf->end)) {
        next = run->end;
        if (run->type != "trun") continue;
        if (run->end - run->body < 8 || header[run->body] > 1) return {};
        const auto flags = read32(header.data() + run->body) & 0x00ffffff;
        const auto count = read32(header.data() + run->body + 4);
        if (!count || count > 10000 - result.sampleSizes.size()) return {};
        size_t pos = run->body + 8;
        if (flags & 1) {
            if (pos + 4 > run->end || dataOffset > INT32_MAX) return {};
            put32(header, pos, dataOffset);
            pos += 4;
        } else if (result.sampleSizes.empty()) {
            return {}; // The first run needs a data offset to skip the new moof and mdat header.
        }
        if (flags & 4) pos += 4;
        for (unsigned i = 0; i < count; ++i) {
            const size_t fields = 4 * (bool(flags & 0x0100) + bool(flags & 0x0200) +
                                       bool(flags & 0x0400) + bool(flags & 0x0800));
            if (pos > run->end || fields > run->end - pos) return {};
            uint32_t duration = defaultDuration;
            uint32_t size = defaultSize;
            if (flags & 0x0100) {
                duration = read32(header.data() + pos);
                pos += 4;
            }
            if (flags & 0x0200) {
                size = read32(header.data() + pos);
                pos += 4;
            }
            if (flags & 0x0400) pos += 4;
            int64_t composition = result.duration;
            if (flags & 0x0800) {
                const auto offset = read32(header.data() + pos);
                composition += header[run->body] && offset > INT32_MAX ? int64_t(offset) - (int64_t(1) << 32)
                                                                     : int64_t(offset);
                pos += 4;
            }
            if (!duration || !size) return {};
            result.firstPresentationOffset = result.sampleSizes.empty() ? composition :
                std::min(result.firstPresentationOffset, composition);
            result.duration += duration;
            dataOffset += size;
            result.sampleSizes.push_back(size);
        }
    }
    if (next != traf->end || result.sampleSizes.empty()) return {};
    result.header = std::move(header);
    return result;
}

bool Fragment::setTimeline(uint32_t sequence, uint64_t decodeTime, uint32_t track) {
    uint64_t size = 8;
    for (const auto n : sampleSizes) size += n;
    if (size > UINT32_MAX || (!wideTime && decodeTime > UINT32_MAX)) return false;
    put32(header, sequenceOffset, sequence);
    put32(header, trackOffset, track);
    if (wideTime) {
        put32(header, decodeOffset, decodeTime >> 32);
        put32(header, decodeOffset + 4, decodeTime);
    } else {
        put32(header, decodeOffset, decodeTime);
    }
    put32(header, mdatOffset, size);
    return true;
}

}
