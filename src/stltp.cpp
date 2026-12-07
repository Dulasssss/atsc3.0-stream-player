#include "stltp.hpp"

#include "atsc3_stltp_depacketizer.h"

#include <cstdlib>
#include <exception>
#include <memory>
#include <utility>

namespace atsc3 {

StltpDecoder::StltpDecoder(Output output, std::optional<StltpDestination> destination)
    : output_(std::move(output)), destination_(destination) {
    context_ = atsc3_stltp_depacketizer_context_new();
    if (!context_) throw std::bad_alloc();
    atsc3_stltp_depacketizer_context_set_all_plps(context_);
    context_->atsc3_stltp_baseband_alp_packet_collection_callback_with_context = collect;
    context_->atsc3_stltp_baseband_alp_packet_collection_callback_context = this;
}

StltpDecoder::~StltpDecoder() {
    auto* collection = context_->atsc3_alp_packet_collection;
    atsc3_stltp_depacketizer_context_free(&context_);
    // The pinned version clears the collection vectors but leaves the collection allocated.
    std::free(collection);
}

void StltpDecoder::collect(atsc3_alp_packet_collection* collection, void* opaque) noexcept {
    auto& self = *static_cast<StltpDecoder*>(opaque);
    try {
        const auto& packets = collection->atsc3_alp_packet_v;
        for (unsigned i = 0; i < packets.count; ++i) {
            const auto* packet = packets.data[i];
            const auto* header = packet->alp_packet_header.alp_header_payload;
            const auto* payload = packet->alp_payload;
            if (!header || !payload || !packet->is_alp_payload_complete) continue;
            self.frame_.assign(header->p_buffer, header->p_buffer + header->p_size);
            self.frame_.insert(self.frame_.end(), payload->p_buffer, payload->p_buffer + payload->p_size);
            self.output_(self.frame_.data(), self.frame_.size(), packet->plp_num);
        }
    } catch (...) {
        self.error_ = std::current_exception();
    }
}

bool StltpDecoder::consume(const uint8_t* ip, const Datagram& udp) {
    if (destination_ && (udp.destination != destination_->ip || udp.destinationPort != destination_->port)) {
        return false;
    }
    // The upstream CTP parser expects fixed-size IPv4 and RTP headers.
    if (ip[0] != 0x45 || udp.destination >> 24 != 239 || udp.size <= RTP_HEADER_LENGTH ||
        udp.size - RTP_HEADER_LENGTH > MAX_ATSC3_PHY_ALP_DATA_PAYLOAD_SIZE ||
        udp.bytes[0] != 0x80 || (udp.bytes[1] & 0x7f) != ATSC3_STLTP_PAYLOAD_TYPE_TUNNEL) return false;
    const auto marker = udp.bytes[1] & 0x80;
    if (marker && read16(udp.bytes + 10) >= udp.size - RTP_HEADER_LENGTH) return false;

    const auto flow = std::make_tuple(udp.source, udp.destination, udp.sourcePort, udp.destinationPort);
    if (!flow_) {
        if (!marker) return false; // Begin at a known inner IP packet boundary.
        flow_ = flow;
        context_->destination_flow_filter.dst_ip_addr = udp.destination;
        context_->destination_flow_filter.dst_port = udp.destinationPort;
        context_->context_configured = true;
    }
    if (*flow_ != flow) return false;

    auto* input = block_Alloc(28 + udp.size);
    if (!input) throw std::bad_alloc();
    block_Write(input, ip, 28 + udp.size);
    block_Rewind(input);
    const bool processed = atsc3_stltp_depacketizer_from_blockt(&input, context_);
    if (input) block_Destroy(&input);
    if (error_) std::rethrow_exception(error_);
    return processed;
}

}
