#pragma once

#include "capture.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <optional>
#include <tuple>
#include <vector>

struct atsc3_stltp_depacketizer_context;
struct atsc3_alp_packet_collection;

namespace atsc3 {

class StltpDecoder {
public:
    using Output = std::function<void(const uint8_t*, size_t, unsigned)>;
    StltpDecoder(Output output, std::optional<StltpDestination> destination);
    ~StltpDecoder();
    bool consume(const uint8_t* ip, const Datagram& udp);

private:
    static void collect(atsc3_alp_packet_collection* collection, void* opaque) noexcept;
    atsc3_stltp_depacketizer_context* context_ = nullptr;
    Output output_;
    std::optional<StltpDestination> destination_;
    std::optional<std::tuple<uint32_t, uint32_t, uint16_t, uint16_t>> flow_;
    std::vector<uint8_t> frame_;
    std::exception_ptr error_;
};

}
