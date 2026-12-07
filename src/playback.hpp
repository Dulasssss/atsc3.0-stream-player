#pragma once

#include "bmff.hpp"
#include "capture.hpp"

#include <functional>
#include <memory>

namespace atsc3 {

using WriteMedia = std::function<void(const Bytes&, bool media)>;

class Playback {
public:
    virtual ~Playback() = default;
    virtual void consume(const Datagram& packet, Signaling& signaling) = 0;
    virtual void finish() {}
};

std::unique_ptr<Playback> routePlayback(const Service& service, const WriteMedia& write);
std::unique_ptr<Playback> mmtPlayback(const Service& service, const WriteMedia& write, const std::string& caPath);

}
