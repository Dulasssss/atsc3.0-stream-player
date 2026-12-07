#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace atsc3 {

using Bytes = std::vector<uint8_t>;

bool videoInit(Bytes& bytes, uint32_t* trackId = nullptr);
bool audioInit(Bytes& bytes, uint32_t* trackId = nullptr);
bool textInit(Bytes& bytes, uint32_t* trackId);
bool mediaSegment(const Bytes& bytes);
std::optional<Bytes> mergeTrackInit(const Bytes& primary, const Bytes& additional, uint32_t track,
                                    uint32_t& outputTrack);
std::optional<uint32_t> trackTimescale(const Bytes& init, uint32_t track);
bool isolateTrack(Bytes& init, uint32_t track);
std::optional<uint64_t> routeDecodeTime(const Bytes& segment, uint32_t track);
bool prepareRouteSegment(Bytes& bytes, uint32_t track, uint32_t outputTrack, uint64_t origin);

struct Fragment {
    Bytes header;
    std::vector<uint32_t> sampleSizes;
    uint64_t duration = 0;
    int64_t firstPresentationOffset = 0;
    size_t sequenceOffset = 0;
    size_t decodeOffset = 0;
    size_t mdatOffset = 0;
    size_t trackOffset = 0;
    bool wideTime = false;

    bool setTimeline(uint32_t sequence, uint64_t decodeTime, uint32_t track);
};
std::optional<Fragment> mmtFragment(Bytes header, uint32_t track, const Bytes& init);

}
