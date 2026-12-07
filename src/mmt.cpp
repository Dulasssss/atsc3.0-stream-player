#include "playback.hpp"
#include "mmt_transport.hpp"

#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <deque>
#include <iostream>
#include <stdexcept>
#include <tuple>

namespace atsc3 {
namespace {

constexpr size_t metadataLimit = 1024 * 1024;
constexpr size_t sampleLimit = 8 * 1024 * 1024;
constexpr size_t unitLimit = 16 * 1024 * 1024;
constexpr size_t startupFragments = 3;

const char* kindName(MmtKind kind) {
    switch (kind) {
    case MmtKind::video: return "video";
    case MmtKind::audio: return "audio";
    case MmtKind::captions: return "captions";
    }
    return "media";
}

struct Sample {
    MmtFragments parts{sampleLimit + 1};
    std::optional<uint32_t> declared;
    Bytes bytes;
};

struct Unit {
    MmtFragments movie{metadataLimit};
    Bytes pendingMovie;
    std::optional<Fragment> fragment;
    std::map<uint32_t, Sample> samples;
    size_t received = 0;
};

struct Ready {
    uint32_t sequence;
    Fragment fragment;
    Bytes samples;
};

struct Track {
    explicit Track(MmtKind value) : kind(value) {}
    MmtKind kind;
    std::optional<MmtAsset> asset;
    MmtFragments initialization{metadataLimit};
    std::optional<uint32_t> initSequence;
    Bytes init;
    uint32_t track = 0;
    uint32_t outputTrack = 0;
    uint32_t timescale = 0;
    std::optional<int64_t> highest;
    std::optional<int64_t> processed;
    std::map<int64_t, Unit> units;
    std::deque<Ready> ready;
    uint64_t nextDecode = 0;
    size_t dropped = 0;
};

int64_t serialOffset(uint32_t value, uint32_t reference) {
    const uint32_t delta = value - reference;
    return delta <= INT32_MAX ? int64_t(delta) : int64_t(delta) - (int64_t(1) << 32);
}

long double ntpDelta(uint64_t value, uint64_t reference) {
    const uint64_t delta = value - reference;
    const long double ticks = delta <= INT64_MAX ? static_cast<long double>(delta) :
        -static_cast<long double>(reference - value);
    return std::ldexp(ticks, -32);
}

class Mmt final : public Playback {
public:
    Mmt(Service service, WriteMedia write, const std::string& caPath)
        : service_(std::move(service)), write_(std::move(write)) {
        if (caPath.empty()) return;
        trust_.reset(X509_STORE_new());
        if (!trust_ || X509_STORE_load_locations(trust_.get(), caPath.c_str(), nullptr) != 1) {
            throw std::runtime_error("cannot load MMT trust certificates from " + caPath);
        }
    }

    void consume(const Datagram& packet, Signaling& lls) override {
        const auto mmtp = parseMmtp(packet);
        if (!mmtp) return;
        if (mmtp->type == 2 && service_.matches(packet)) {
            signaling(*mmtp, packet, lls);
        } else if (mmtp->type == 0) {
            if (auto* track = trackFor(packet, mmtp->id); track && (!started_ || track->outputTrack)) {
                media(*track, mmtp->payload);
                prepare(*track, false);
            }
        }
        emit(false);
    }

    void finish() override {
        for (auto& track : tracks_) prepare(track, true);
        emit(true);
        for (const auto& track : tracks_) {
            if (track.asset) std::cerr << "MMT: " << kindName(track.kind) << " skipped_mpus=" << track.dropped << '\n';
        }
    }

private:
    Track* trackFor(const Datagram& packet, uint16_t id) {
        for (auto& track : tracks_) {
            if (!track.asset) continue;
            for (const auto& location : track.asset->locations) {
                if (location.matches(packet, id)) return &track;
            }
        }
        return nullptr;
    }

    void table(Octets message, const Datagram& source, const Signaling& lls) {
        if (message.size() < 2) return;
        if (read16(message.data()) == 0x8101) {
            if (message.size() < 9) return;
            const auto inner = read16(message.data() + 7);
            if (inner < 0x11 || inner > 0x20) return;
            const auto verified = verifySignedMpt(message, lls, trust_.get());
            if (!verified) {
                if (!reportedInvalidSignature_) std::cerr << "MMT: rejected an unverified signed MPT\n";
                reportedInvalidSignature_ = true;
                return;
            }
            if (!verifiedMpt_) {
                std::cerr << "MMT: verified signed MPT\n";
                if (!started_) {
                    for (auto& track : tracks_) track = Track(track.kind);
                }
            }
            verifiedMpt_ = true;
            message = *verified;
        } else if (trust_ || verifiedMpt_) {
            return;
        }
        auto assets = parseMpt(message, source);
        if (!assets) return;
        for (auto& asset : *assets) {
            auto& track = tracks_[size_t(asset.kind)];
            auto& prior = track.asset;
            if (!prior || (!started_ && track.init.empty() && !prior->preferred && asset.preferred)) {
                track = Track(asset.kind);
                std::cerr << "MMT: selected " << kindName(asset.kind) << " packet_id "
                          << asset.locations.front().id << ", codec " << asset.codec << '\n';
                prior = std::move(asset);
                continue;
            }
            const auto& original = prior->locations.front();
            const auto& current = asset.locations.front();
            if (prior->codec != asset.codec || original.id != current.id ||
                original.destination != current.destination || original.port != current.port) continue;
            prior->locations = std::move(asset.locations);
            for (const auto& next : asset.presentations) {
                if (prior->presentations.size() >= 256) prior->presentations.erase(prior->presentations.begin());
                prior->presentations.insert(next);
            }
        }
    }

    void signaling(const MmtpPacket& packet, const Datagram& source, const Signaling& lls) {
        if (packet.payload.size() < 2) return;
        const auto flags = packet.payload[0];
        const unsigned indicator = flags >> 6;
        const unsigned counter = packet.payload[1];
        auto bytes = packet.payload.substr(2);
        if (flags & 1) {
            if (indicator || counter) return;
            const size_t width = flags & 2 ? 4 : 2;
            while (bytes.size() >= width) {
                const auto length = width == 4 ? read32(bytes.data()) : read16(bytes.data());
                bytes.remove_prefix(width);
                if (!length || length > bytes.size()) return;
                table(bytes.substr(0, length), source, lls);
                bytes.remove_prefix(length);
            }
        } else if (!indicator) {
            if (!counter) table(bytes, source, lls);
        } else {
            // Packet sequence plus remaining fragments identifies this signaling message, including across wrap.
            const auto key = std::make_tuple(source.source, source.sourcePort, packet.id, packet.sequence + counter);
            if (!signals_.count(key) && signals_.size() >= 32) signals_.erase(signals_.begin());
            auto it = signals_.try_emplace(key, metadataLimit).first;
            if (auto assembled = it->second.add(indicator, counter, bytes)) {
                table(Octets(assembled->data(), assembled->size()), source, lls);
                signals_.erase(it);
            }
        }
    }

    void media(Track& track, Octets bytes) {
        if (bytes.size() < 8 || !(bytes[2] & 8) || bytes[2] >> 4 > 2) return;
        const unsigned type = bytes[2] >> 4;
        const unsigned indicator = (bytes[2] >> 1) & 3;
        const unsigned counter = bytes[3];
        const uint32_t sequence = read32(bytes.data() + 4);
        const bool aggregate = bytes[2] & 1;
        const int64_t position = track.highest ? *track.highest + serialOffset(sequence, *track.highest) : sequence;
        if (track.processed && position <= *track.processed && type != 0) return;
        if (!track.highest || position > *track.highest) track.highest = position;
        bytes.remove_prefix(8);
        if (!aggregate) {
            dataUnit(track, sequence, position, type, indicator, counter, bytes);
            return;
        }
        if (indicator || counter) return;
        while (bytes.size() >= 2) {
            const auto length = read16(bytes.data());
            bytes.remove_prefix(2);
            if (!length || length > bytes.size()) return;
            dataUnit(track, sequence, position, type, 0, 0, bytes.substr(0, length));
            bytes.remove_prefix(length);
        }
    }

    void dataUnit(Track& track, uint32_t sequence, int64_t position, unsigned type,
                  unsigned indicator, unsigned counter, Octets bytes) {
        if (!type) {
            if (!track.init.empty()) return;
            if (track.initSequence != sequence) {
                if (track.initSequence && indicator != 0 && indicator != 1) return;
                track.initialization = MmtFragments(metadataLimit);
                track.initSequence = sequence;
            }
            auto init = track.initialization.add(indicator, counter, bytes);
            if (!init) return;
            bool valid = false;
            switch (track.kind) {
            case MmtKind::video: valid = videoInit(*init, &track.track); break;
            case MmtKind::audio: valid = audioInit(*init, &track.track); break;
            case MmtKind::captions: valid = textInit(*init, &track.track); break;
            }
            const auto scale = valid ? trackTimescale(*init, track.track) : std::nullopt;
            if (scale && isolateTrack(*init, track.track)) {
                track.timescale = *scale;
                track.init = std::move(*init);
            }
            return;
        }
        auto& unit = track.units[position];
        if (type == 1) {
            if (!unit.fragment && unit.pendingMovie.empty()) {
                if (auto movie = unit.movie.add(indicator, counter, bytes)) {
                    // A sender can deliver movie metadata before the initialization.
                    unit.pendingMovie = std::move(*movie);
                }
            }
            return;
        }
        sample(unit, indicator, counter, bytes);
    }

    static void sample(Unit& unit, unsigned indicator, unsigned counter, Octets bytes) {
        if (bytes.size() < 14) return;
        const auto number = read32(bytes.data() + 4);
        const auto offset = read32(bytes.data() + 8);
        if (!number || number > 10000 || offset > sampleLimit) return;
        bytes.remove_prefix(14);
        auto& sample = unit.samples[number];
        if (!sample.bytes.empty()) return;
        if (indicator <= 1) {
            // The MMTHSample followed by its multi-layer information box appears once at the head of an MFU.
            if (bytes.size() < 31 || read32(bytes.data() + 9) != number ||
                read32(bytes.data() + 27) != 0x6d756c69) return;
            uint64_t boxSize = read32(bytes.data() + 23);
            size_t boxHeader = 8;
            if (boxSize == 1 && bytes.size() >= 39) {
                boxHeader = 16;
                boxSize = (uint64_t(read32(bytes.data() + 31)) << 32) | read32(bytes.data() + 35);
            }
            if (boxSize < boxHeader || boxSize > bytes.size() - 23) return;
            sample.declared = read32(bytes.data() + 19);
            if (!*sample.declared || *sample.declared > sampleLimit) return;
            bytes.remove_prefix(23 + boxSize);
        }
        if (unit.received + bytes.size() > unitLimit) return;
        const auto buffered = sample.parts.buffered();
        auto assembled = sample.parts.add(indicator, counter, bytes, offset);
        if (assembled) unit.received += bytes.size();
        else if (sample.parts.buffered() > buffered) unit.received += sample.parts.buffered() - buffered;
        if (!assembled || !sample.declared) return;
        if (assembled->size() == *sample.declared + 1 && !assembled->back()) assembled->pop_back();
        if (assembled->size() == *sample.declared) sample.bytes = std::move(*assembled);
    }

    static bool ready(const Unit& unit) {
        if (!unit.fragment || unit.samples.size() < unit.fragment->sampleSizes.size()) return false;
        for (size_t i = 0; i < unit.fragment->sampleSizes.size(); ++i) {
            const auto sample = unit.samples.find(i + 1);
            if (sample == unit.samples.end() || sample->second.bytes.size() != unit.fragment->sampleSizes[i]) {
                return false;
            }
        }
        return true;
    }

    void prepare(Track& track, bool drain) {
        while (!track.units.empty()) {
            auto it = track.units.begin();
            auto& unit = it->second;
            if (!track.init.empty() && !unit.pendingMovie.empty() && !unit.fragment) {
                unit.fragment = mmtFragment(std::move(unit.pendingMovie), track.track, track.init);
            }
            if (!ready(unit)) {
                if (!drain && track.units.size() <= 3) break;
                ++track.dropped;
            } else if (track.ready.size() >= startupFragments && !started_) {
                if (!drain && track.units.size() <= 3) break;
                if (drain) break;
                ++track.dropped;
            } else {
                Ready usable{static_cast<uint32_t>(it->first), std::move(*unit.fragment), {}};
                usable.samples.reserve(unit.received);
                for (size_t i = 0; i < usable.fragment.sampleSizes.size(); ++i) {
                    const auto& bytes = unit.samples.at(i + 1).bytes;
                    usable.samples.insert(usable.samples.end(), bytes.begin(), bytes.end());
                }
                track.ready.push_back(std::move(usable));
            }
            track.processed = it->first;
            track.units.erase(it);
        }
    }

    static std::optional<uint64_t> presentation(const Track& track, const Ready& unit) {
        const auto found = track.asset->presentations.find(unit.sequence);
        return found == track.asset->presentations.end() ? std::nullopt : std::optional<uint64_t>(found->second);
    }

    long double decodeSeconds(const Track& track, const Ready& unit, uint64_t pts) const {
        return ntpDelta(pts, *clock_) -
            static_cast<long double>(unit.fragment.firstPresentationOffset) / track.timescale;
    }

    bool start(bool drain) {
        primary_ = service_.category == 2 ? &tracks_[1] : &tracks_[0];
        if (primary_->ready.empty()) {
            if (!drain || tracks_[1].ready.empty()) return false;
            primary_ = &tracks_[1];
        }
        const auto primaryTime = presentation(*primary_, primary_->ready.front());
        for (const auto& track : tracks_) {
            if (&track == primary_ || !track.asset) continue;
            if ((!primaryTime || track.ready.empty() || !presentation(track, track.ready.front())) &&
                !drain && primary_->ready.size() < startupFragments) return false;
        }

        clock_ = primaryTime;
        origin_ = clock_ ? decodeSeconds(*primary_, primary_->ready.front(), *clock_) : 0.L;
        primary_->outputTrack = primary_->track;
        auto init = primary_->init;
        for (auto& track : tracks_) {
            if (&track == primary_ || !track.asset) continue;
            const auto pts = track.ready.empty() ? std::nullopt : presentation(track, track.ready.front());
            if (clock_ && pts) {
                if (auto merged = mergeTrackInit(init, track.init, track.track, track.outputTrack)) {
                    init = std::move(*merged);
                    origin_ = std::min(origin_, decodeSeconds(track, track.ready.front(), *pts));
                    std::cerr << "MMT: muxed " << kindName(track.kind) << " track " << track.outputTrack << '\n';
                    continue;
                }
            }
            std::cerr << "MMT: no synchronized " << kindName(track.kind) << " MPU at startup\n";
            track.ready.clear();
        }
        write_(init, false);
        return true;
    }

    uint64_t decodeTicks(const Track& track) const {
        if (clock_) {
            if (const auto pts = presentation(track, track.ready.front())) {
                const auto ticks = (decodeSeconds(track, track.ready.front(), *pts) - origin_) * track.timescale;
                if (ticks > static_cast<long double>(INT64_MAX)) throw std::runtime_error("MMT timeline overflow");
                if (ticks >= 0) return std::max(track.nextDecode, static_cast<uint64_t>(std::llround(ticks)));
            }
        }
        return track.nextDecode;
    }

    void emit(bool drain) {
        if (!started_) {
            started_ = start(drain);
            if (!started_) return;
        }
        for (;;) {
            if (drain) {
                for (auto& track : tracks_) prepare(track, true);
            }
            Track* earliest = nullptr;
            uint64_t earliestTicks = 0;
            for (auto& track : tracks_) {
                if (!track.outputTrack) {
                    track.ready.clear();
                    continue;
                }
                if (track.ready.empty()) continue;
                const auto ticks = decodeTicks(track);
                if (!earliest || static_cast<long double>(ticks) / track.timescale <
                                 static_cast<long double>(earliestTicks) / earliest->timescale) {
                    earliest = &track;
                    earliestTicks = ticks;
                }
            }
            if (!earliest) return;
            auto& unit = earliest->ready.front();
            if (!unit.fragment.setTimeline(++outputSequence_, earliestTicks, earliest->outputTrack)) {
                throw std::runtime_error("MMT fragment timeline overflow");
            }
            auto& output = unit.fragment.header;
            output.insert(output.end(), unit.samples.begin(), unit.samples.end());
            write_(output, earliest == primary_);
            earliest->nextDecode = earliestTicks + unit.fragment.duration;
            earliest->ready.pop_front();
        }
    }

    Service service_;
    WriteMedia write_;
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> trust_{nullptr, X509_STORE_free};
    std::array<Track, 3> tracks_{Track(MmtKind::video), Track(MmtKind::audio), Track(MmtKind::captions)};
    std::map<std::tuple<uint32_t, uint16_t, uint16_t, uint32_t>, MmtFragments> signals_;
    Track* primary_ = nullptr;
    bool started_ = false;
    bool verifiedMpt_ = false;
    bool reportedInvalidSignature_ = false;
    std::optional<uint64_t> clock_;
    long double origin_ = 0;
    uint32_t outputSequence_ = 0;
};

}

std::unique_ptr<Playback> mmtPlayback(const Service& service, const WriteMedia& write, const std::string& caPath) {
    return std::make_unique<Mmt>(service, write, caPath);
}

}
