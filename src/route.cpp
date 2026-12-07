#include "playback.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <deque>
#include <iostream>
#include <map>
#include <set>
#include <tuple>

#include <libxml/parser.h>
#include <libxml/tree.h>

#include "atsc3_alc_rx.h"

namespace atsc3 {

namespace {

constexpr size_t maxObject = 16 * 1024 * 1024;
constexpr size_t maxObjects = 8;

bool named(xmlNode* node, const char* name) {
    return node && node->type == XML_ELEMENT_NODE && xmlStrEqual(node->name, BAD_CAST name);
}

std::string property(xmlNode* node, const char* name) {
    if (!node) return {};
    xmlChar* value = xmlGetProp(node, BAD_CAST name);
    std::string result = value ? reinterpret_cast<char*>(value) : "";
    xmlFree(value);
    return result;
}

std::string contents(xmlNode* node) {
    xmlChar* value = xmlNodeGetContent(node);
    std::string result = value ? reinterpret_cast<char*>(value) : "";
    xmlFree(value);
    return result;
}

void visit(xmlNode* node, const std::function<void(xmlNode*)>& parse) {
    for (; node; node = node->next) {
        if (node->type != XML_ELEMENT_NODE) continue;
        parse(node);
        visit(node->children, parse);
    }
}

std::optional<uint32_t> number(const std::string& value) {
    if (value.empty() || value.size() > 10 ||
        !std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c); })) return {};
    const auto n = std::stoull(value);
    if (n > UINT32_MAX) return {};
    return n;
}

struct Object {
    size_t order = 0;
    std::optional<size_t> length;
    Bytes bytes;
    std::map<size_t, size_t> ranges;

    bool add(const atsc3_alc_packet_t& packet) {
        const size_t offset = packet.start_offset;
        if (!packet.alc_len || offset >= maxObject || packet.alc_len > maxObject - offset ||
            packet.transfer_len > maxObject) return false;
        const size_t end = offset + packet.alc_len;
        if (packet.transfer_len) {
            if (length && *length != packet.transfer_len) return false;
            length = packet.transfer_len;
        } else if (!length && packet.close_object_flag) {
            length = end;
        }
        if (length && (end > *length || bytes.size() > *length)) return false;
        if (bytes.size() < end) bytes.resize(end);
        std::memcpy(bytes.data() + offset, packet.alc_payload, packet.alc_len);

        size_t begin = offset;
        size_t covered = end;
        auto next = ranges.lower_bound(begin);
        if (next != ranges.begin()) {
            auto prev = std::prev(next);
            if (prev->second >= begin) next = prev;
        }
        while (next != ranges.end() && next->first <= covered) {
            begin = std::min(begin, next->first);
            covered = std::max(covered, next->second);
            next = ranges.erase(next);
        }
        ranges.emplace(begin, covered);
        return ranges.size() <= 4096;
    }

    bool complete() const {
        return length && ranges.size() == 1 && ranges.begin()->first == 0 && ranges.begin()->second == *length;
    }
};

struct Flow {
    uint32_t ip;
    uint16_t port;
    uint32_t tsi;
    std::string fileTemplate;
    std::string contentId;
    std::set<unsigned> byteOffsetCodepoints;
};

struct Rendition {
    std::string id;
    std::string mediaTemplate;
    std::optional<Flow> flow;
    Bytes init;
    uint32_t inputTrack = 0;
    uint32_t outputTrack = 0;
    uint64_t origin = 0;
    std::map<uint32_t, Bytes> segments;
    std::optional<uint64_t> next;
};

struct TimescalePoint {
    uint64_t ticks;
    uint32_t scale;

    long double seconds() const { return static_cast<long double>(ticks) / scale; }

    uint64_t converted(uint32_t outputScale) const {
        const uint64_t whole = ticks / scale;
        const uint64_t part = (ticks % scale) * outputScale / scale;
        if (whole > (UINT64_MAX - part) / outputScale) return 0;
        return whole * outputScale + part;
    }
};

std::optional<TimescalePoint> firstTime(const Rendition& rendition) {
    if (rendition.segments.empty()) return {};
    const auto scale = trackTimescale(rendition.init, rendition.inputTrack);
    const auto ticks = routeDecodeTime(rendition.segments.begin()->second, rendition.inputTrack);
    if (!scale || !ticks) return {};
    return TimescalePoint{*ticks, *scale};
}

std::string normalizedTemplate(std::string path, const std::string& id) {
    for (const auto* token : {"$RepresentationID$", "$Number$", "$TOI$", "$Time$"}) {
        const std::string word(token);
        const std::string replacement = word == "$RepresentationID$" ? id : "*";
        for (size_t pos = 0; (pos = path.find(word, pos)) != std::string::npos; pos += replacement.size()) {
            path.replace(pos, word.size(), replacement);
        }
    }
    return path;
}

using Key = std::tuple<uint32_t, uint16_t, uint32_t, uint32_t>;

class Route final : public Playback {
public:
    Route(Service service, WriteMedia write) : service_(std::move(service)), write_(std::move(write)) {}

    void consume(const Datagram& packet, Signaling&) override {
        const bool bootstrap = service_.matches(packet);
        bool relevant = bootstrap;
        for (const auto& flow : flows_) {
            relevant |= flow.ip == packet.destination && flow.port == packet.destinationPort;
        }
        if (!relevant || packet.size < 20 || packet.bytes[0] != 0x12 || (packet.bytes[1] & 0xfc) != 0xa0) return;
        const size_t headerBytes = size_t(packet.bytes[2]) * 4;
        if (headerBytes < 16 || headerBytes + 4 >= packet.size) return;
        for (size_t offset = 16; offset < headerBytes;) {
            const size_t extensionSize = packet.bytes[offset] >= 128 ? 4 : size_t(packet.bytes[offset + 1]) * 4;
            if (!extensionSize || extensionSize > headerBytes - offset) return;
            offset += extensionSize;
        }
        atsc3_alc_packet_t* raw = nullptr;
        int status = alc_rx_analyze_packet_a331_compliant(
            reinterpret_cast<char*>(const_cast<uint8_t*>(packet.bytes)), packet.size, &raw);
        const auto cleanup = [](atsc3_alc_packet_t* p) { alc_packet_free(&p); };
        std::unique_ptr<atsc3_alc_packet_t, decltype(cleanup)> parsed(raw, cleanup);
        if (status || !raw || !raw->def_lct_hdr) return;
        const auto tsi = raw->def_lct_hdr->tsi;
        const auto toi = raw->def_lct_hdr->toi;
        if (tsi == 0 && !bootstrap) return;
        const auto flowMatches = [&](const Flow& flow) {
            return flow.ip == packet.destination && flow.port == packet.destinationPort && flow.tsi == tsi;
        };
        if (tsi && video_.flow && !flowMatches(*video_.flow) &&
            (!audio_.flow || !flowMatches(*audio_.flow))) return;
        if (!raw->use_start_offset) {
            const auto flow = std::find_if(flows_.begin(), flows_.end(), flowMatches);
            if (flow == flows_.end() || !flow->byteOffsetCodepoints.count(raw->def_lct_hdr->codepoint)) return;
            raw->start_offset = read32(packet.bytes + headerBytes);
        }

        const Key key{packet.destination, packet.destinationPort, tsi, toi};
        if (recent_.count(key)) return;
        if (!objects_.count(key) && objects_.size() >= maxObjects) {
            const auto oldest = std::min_element(objects_.begin(), objects_.end(),
                [](const auto& a, const auto& b) { return a.second.order < b.second.order; });
            objects_.erase(oldest);
            ++discarded_;
        }
        auto& object = objects_[key];
        if (!object.order) object.order = ++order_;
        if (!object.add(*raw)) {
            objects_.erase(key);
            ++discarded_;
            return;
        }
        if (!object.complete()) return;
        auto bytes = std::move(object.bytes);
        objects_.erase(key);
        recent_.insert(key);
        history_.push_back(key);
        if (history_.size() > 128) {
            recent_.erase(history_.front());
            history_.pop_front();
        }
        completeObject(key, std::move(bytes));
    }

    void finish() override {
        emitSegments(true);
        std::cerr << "ROUTE: discarded_objects=" << discarded_ << ", pending_objects=" << objects_.size() << '\n';
    }

private:
    void completeObject(const Key& key, Bytes bytes) {
        const auto [ip, port, tsi, toi] = key;
        if (tsi == 0) {
            parseSignaling(bytes);
            return;
        }
        Rendition* rendition = nullptr;
        for (auto* possible : {&video_, &audio_}) {
            if (possible->flow && possible->flow->ip == ip && possible->flow->port == port &&
                possible->flow->tsi == tsi) rendition = possible;
        }
        if (!rendition) {
            if (stagedInit_.size() < 4 && (videoInit(bytes) || audioInit(bytes))) {
                stagedInit_[{ip, port, tsi}] = std::move(bytes);
            }
            return;
        }
        if (rendition->init.empty() && setInit(*rendition, bytes)) {
            emitSegments(false);
            return;
        }
        if (!mediaSegment(bytes) || (rendition->next && toi < *rendition->next) ||
            (sentInit_ && !rendition->outputTrack)) return;
        if (rendition->segments.size() >= 5) rendition->segments.erase(rendition->segments.begin());
        rendition->segments.emplace(toi, std::move(bytes));
        emitSegments(false);
    }

    bool setInit(Rendition& rendition, Bytes& bytes) {
        const bool valid = &rendition == &video_ ? videoInit(bytes, &rendition.inputTrack)
                                                 : audioInit(bytes, &rendition.inputTrack);
        if (valid) rendition.init = std::move(bytes);
        return valid;
    }

    bool emitOne(Rendition& rendition, bool drain) {
        if (rendition.segments.empty() || !rendition.outputTrack) return false;
        if (!rendition.next) rendition.next = rendition.segments.begin()->first;
        auto present = *rendition.next <= UINT32_MAX ? rendition.segments.find(*rendition.next) : rendition.segments.end();
        if (present == rendition.segments.end()) {
            if (!drain && rendition.segments.size() < 4) return false;
            present = rendition.segments.begin();
            std::cerr << "ROUTE: missing objects before TOI " << present->first << '\n';
        }
        if (prepareRouteSegment(present->second, rendition.inputTrack, rendition.outputTrack, rendition.origin)) {
            write_(present->second, &rendition == &video_);
        } else {
            ++discarded_;
        }
        rendition.next = uint64_t(present->first) + 1;
        rendition.segments.erase(present);
        return true;
    }

    void emitSegments(bool drain) {
        if (!sentInit_) {
            if (video_.init.empty() || video_.segments.empty()) return;
            if (audio_.flow && (audio_.init.empty() || audio_.segments.empty()) &&
                video_.segments.size() < 3 && !drain) return;
            video_.outputTrack = video_.inputTrack;
            auto merged = audio_.segments.empty() ? std::nullopt :
                mergeTrackInit(video_.init, audio_.init, audio_.inputTrack, audio_.outputTrack);
            const auto videoStart = firstTime(video_);
            if (merged) {
                const auto audioStart = firstTime(audio_);
                if (videoStart && audioStart) {
                    const auto origin = videoStart->seconds() <= audioStart->seconds() ? *videoStart : *audioStart;
                    video_.origin = origin.converted(videoStart->scale);
                    audio_.origin = origin.converted(audioStart->scale);
                }
                std::cerr << "ROUTE: audio track muxed as track " << audio_.outputTrack << '\n';
                write_(*merged, false);
            } else {
                if (audio_.flow) std::cerr << "ROUTE: no compatible audio initialization received\n";
                audio_.segments.clear();
                if (videoStart) video_.origin = videoStart->ticks;
                write_(video_.init, false);
            }
            sentInit_ = true;
        }
        for (;;) {
            const bool video = emitOne(video_, drain);
            const bool audio = emitOne(audio_, drain);
            if (!video && !audio) break;
        }
    }

    void parseSignaling(const Bytes& bytes) {
        if (bytes.size() > 256 * 1024) return;
        const std::string_view body(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const auto boundaryTag = body.find("boundary=");
        if (boundaryTag == std::string_view::npos) {
            parseXml(body);
        } else {
            size_t start = boundaryTag + 9;
            const bool quoted = start < body.size() && body[start] == '"';
            start += quoted;
            const auto end = quoted ? body.find('"', start) : body.find_first_of(";\r\n ", start);
            if (end == std::string_view::npos || end - start > 100 || start == end) return;
            const std::string boundary = "\n--" + std::string(body.substr(start, end - start));
            auto part = body.find(boundary, end);
            while (part != std::string_view::npos) {
                const auto after = body.find(boundary, part + boundary.size());
                if (after == std::string_view::npos) break;
                const auto entry = body.substr(part + boundary.size(), after - part - boundary.size());
                auto split = entry.find("\r\n\r\n");
                size_t count = 4;
                if (split == std::string_view::npos) {
                    split = entry.find("\n\n");
                    count = 2;
                }
                if (split != std::string_view::npos) parseXml(entry.substr(split + count));
                part = after;
            }
        }
        selectRenditions();
    }

    void parseXml(std::string_view data) {
        const auto pos = data.find('<');
        if (pos == std::string_view::npos) return;
        data.remove_prefix(pos);
        while (!data.empty() && (data.back() == '\0' || std::isspace(static_cast<unsigned char>(data.back())))) {
            data.remove_suffix(1);
        }
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(data.data(), data.size(), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING), xmlFreeDoc);
        if (!doc || doc->intSubset || doc->extSubset) return;
        auto* root = xmlDocGetRootElement(doc.get());
        if (named(root, "MPD")) parseMpd(root);
        if (named(root, "S-TSID")) parseTsid(root);
    }

    void parseMpd(xmlNode* root) {
        visit(root, [&](xmlNode* entry) {
            if (!named(entry, "Representation")) return;
            auto* parent = entry->parent;
            const auto type = property(entry, "mimeType") + property(parent, "mimeType");
            auto codec = property(entry, "codecs");
            if (codec.empty()) codec = property(parent, "codecs");
            const bool audio = type.find("audio/") != std::string::npos || property(parent, "contentType") == "audio";
            if (!audio && type.find("video/") == std::string::npos && property(parent, "contentType") != "video" &&
                codec.find("hev") != 0 && codec.find("hvc") != 0 && codec.find("avc") != 0 &&
                codec.find("av01") != 0 && codec.find("vp09") != 0) return;
            auto& rendition = audio ? audio_ : video_;
            if (!rendition.id.empty()) return;
            rendition.id = property(entry, "id");
            for (auto* container : {entry, parent}) {
                for (auto* node = container->children; node; node = node->next) {
                    if (named(node, "SegmentTemplate")) rendition.mediaTemplate = property(node, "media");
                }
                if (!rendition.mediaTemplate.empty()) break;
            }
            if (audio && !codec.empty()) std::cerr << "ROUTE: audio codec " << codec << " signaled\n";
        });
    }

    void parseTsid(xmlNode* root) {
        visit(root, [&](xmlNode* entry) {
            if (!named(entry, "RS")) return;
            auto ip = address(property(entry, "dIpAddr"));
            auto port = number(property(entry, "dport"));
            if (!ip && service_.destination) ip = address(*service_.destination);
            if (!port) port = service_.port;
            if (!ip || !port || !*port || *port > 65535) return;

            for (auto* ls = entry->children; ls; ls = ls->next) {
                if (!named(ls, "LS")) continue;
                const auto tsi = number(property(ls, "tsi"));
                if (!tsi || !*tsi) continue;
                Flow flow{*ip, static_cast<uint16_t>(*port), *tsi, {}, {}, {}};
                visit(ls->children, [&](xmlNode* node) {
                    if (named(node, "FileTemplate")) flow.fileTemplate = contents(node);
                    const auto attr = property(node, "fileTemplate");
                    if (!attr.empty()) flow.fileTemplate = attr;
                    if (named(node, "ContentInfo") && node->children && node->children->type == XML_TEXT_NODE) {
                        flow.contentId = contents(node);
                        const auto first = flow.contentId.find_first_not_of(" \t\n\r");
                        if (first == std::string::npos) flow.contentId.clear();
                        else flow.contentId = flow.contentId.substr(first, flow.contentId.find_last_not_of(" \t\n\r") - first + 1);
                    }
                    if (named(node, "MediaInfo")) {
                        const auto id = property(node, "repId");
                        if (!id.empty()) flow.contentId = id;
                    }
                    if (named(node, "Payload")) {
                        const auto codepoint = number(property(node, "codePoint"));
                        const auto format = property(node, "srcFecPayloadId");
                        const auto oldFormat = property(node, "srcFecPayloadID");
                        // The 2018 file-mode sample uses the legacy spelling and value.
                        const bool legacy = format.empty() && property(node, "formatID") == "1" &&
                            oldFormat == "1";
                        if (codepoint && *codepoint >= 128 && *codepoint <= 255 &&
                            (format == "0" || (format.empty() && oldFormat.empty()) || legacy)) {
                            flow.byteOffsetCodepoints.insert(*codepoint);
                        }
                    }
                });
                const auto duplicate = std::find_if(flows_.begin(), flows_.end(), [&](const auto& old) {
                    return old.ip == flow.ip && old.port == flow.port && old.tsi == flow.tsi;
                });
                if (duplicate == flows_.end() && flows_.size() < 64) flows_.push_back(std::move(flow));
            }
        });
    }

    void selectRenditions() {
        for (auto* rendition : {&video_, &audio_}) {
            if (rendition->flow || rendition->id.empty()) continue;
            const auto mediaPath = normalizedTemplate(rendition->mediaTemplate, rendition->id);
            const auto match = std::find_if(flows_.begin(), flows_.end(), [&](const auto& flow) {
                return flow.contentId == rendition->id ||
                    (!mediaPath.empty() && normalizedTemplate(flow.fileTemplate, rendition->id) == mediaPath);
            });
            if (match != flows_.end()) rendition->flow = *match;
            else if (rendition == &video_ && audio_.id.empty() && flows_.size() == 1) rendition->flow = flows_.front();
            if (!rendition->flow) continue;
            const auto& flow = *rendition->flow;
            auto staged = stagedInit_.find({flow.ip, flow.port, flow.tsi});
            if (staged != stagedInit_.end()) {
                setInit(*rendition, staged->second);
                stagedInit_.erase(staged);
            }
            std::cerr << "ROUTE: selected " << (rendition == &video_ ? "video" : "audio")
                      << " representation " << rendition->id << " at TSI " << flow.tsi << '\n';
        }
    }

    Service service_;
    WriteMedia write_;
    std::map<Key, Object> objects_;
    std::set<Key> recent_;
    std::deque<Key> history_;
    size_t order_ = 0;
    size_t discarded_ = 0;
    std::vector<Flow> flows_;
    Rendition video_;
    Rendition audio_;
    std::map<std::tuple<uint32_t, uint16_t, uint32_t>, Bytes> stagedInit_;
    bool sentInit_ = false;
};

}

std::unique_ptr<Playback> routePlayback(const Service& service, const WriteMedia& write) {
    return std::make_unique<Route>(service, write);
}

}
