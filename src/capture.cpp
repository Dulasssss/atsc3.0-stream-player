#include "capture.hpp"

#include "alp.hpp"
#include "stltp.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <system_error>

#include "atsc3_lls.h"
#include "atsc3_lls_slt_parser.h"

namespace atsc3 {

uint16_t read16(const uint8_t* bytes) {
    return (uint16_t(bytes[0]) << 8) | bytes[1];
}

uint32_t read32(const uint8_t* bytes) {
    return (uint32_t(read16(bytes)) << 16) | read16(bytes + 2);
}

std::optional<uint32_t> address(const std::string& text) {
    in_addr value{};
    if (inet_pton(AF_INET, text.c_str(), &value) != 1) return {};
    return ntohl(value.s_addr);
}

Capture::Capture(const std::string& path, const CaptureOptions& options) {
    if (options.format == CaptureFormat::alp) {
        rawAlp_.reset(std::fopen(path.c_str(), "rb"));
        if (!rawAlp_) throw std::system_error(errno, std::generic_category(), "cannot open raw ALP file " + path);
        alp_ = std::make_unique<AlpDecoder>();
        return;
    }
    char error[PCAP_ERRBUF_SIZE]{};
    std::unique_ptr<pcap_t, decltype(&pcap_close)> input(pcap_open_offline(path.c_str(), error), pcap_close);
    if (!input) throw std::runtime_error(std::string("cannot open PCAP: ") + error);
    link_ = pcap_datalink(input.get());
    switch (link_) {
    case DLT_EN10MB:
    case DLT_RAW:
    case DLT_IPV4:
        break;
    case DLT_ATSC_ALP:
        if (options.format == CaptureFormat::stltp) {
            throw std::runtime_error("STLTP requires an Ethernet or raw IPv4 capture");
        }
        break;
    default:
        throw std::runtime_error("unsupported PCAP link type " + std::to_string(link_) +
                                 " (expected Ethernet, raw IP, or ATSC ALP)");
    }
    if (link_ == DLT_ATSC_ALP || options.format == CaptureFormat::stltp) {
        alp_ = std::make_unique<AlpDecoder>();
    }
    if (options.format == CaptureFormat::stltp) {
        stltp_ = std::make_unique<StltpDecoder>(
            [this](const uint8_t* bytes, size_t size, unsigned plp) { collectAlp(bytes, size, plp); },
            options.stltpDestination);
    }
    handle_ = input.release();
    seconds = 0.0;
}

Capture::~Capture() {
    if (handle_) pcap_close(handle_);
}

bool Capture::next() {
    if (rawAlp_) {
        rawPacketSize_ = readAlpPacket(rawAlp_.get(), rawPacket_);
        complete = rawPacketSize_ == 0;
        return !complete;
    }
    pcap_pkthdr* record = nullptr;
    int code = pcap_next_ex(handle_, &record, &bytes_);
    if (code == PCAP_ERROR_BREAK) {
        complete = true;
        return false;
    }
    if (code != 1) throw std::runtime_error(std::string("PCAP read failed: ") + pcap_geterr(handle_));
    header_ = record;
    const double time = record->ts.tv_sec + record->ts.tv_usec / 1000000.0;
    if (!start_) start_ = time;
    seconds = std::max(*seconds, time - *start_);
    return true;
}

uint64_t Capture::offset() const {
    const auto pos = ftello(rawAlp_ ? rawAlp_.get() : pcap_file(handle_));
    return pos < 0 ? 0 : static_cast<uint64_t>(pos);
}

static std::optional<Datagram> ipv4Udp(const uint8_t* ip, size_t size, CaptureStats& stats) {
    if (size < 20) {
        ++stats.truncated;
        return {};
    }
    if (ip[0] >> 4 != 4 || ip[9] != 17 || (read16(ip + 6) & 0x3fff)) {
        ++stats.unsupported;
        return {};
    }
    const auto headerSize = size_t(ip[0] & 15) * 4;
    const auto total = size_t(read16(ip + 2));
    if (headerSize < 20 || total < headerSize + 8 || size < total) {
        ++stats.truncated;
        return {};
    }
    const auto* udp = ip + headerSize;
    const auto length = size_t(read16(udp + 4));
    if (length < 8 || length > total - headerSize) {
        ++stats.truncated;
        return {};
    }
    return Datagram{read32(ip + 12), read32(ip + 16), read16(udp), read16(udp + 2), udp + 8, length - 8};
}

void Capture::collectAlp(const uint8_t* bytes, size_t size, std::optional<unsigned> plp) {
    const auto result = alp_->consume(bytes, size, plp, [this](const uint8_t* ip, size_t length) {
        if (length < 20 || read16(ip + 2) != length) {
            ++stats.truncated;
            return;
        }
        if (auto udp = ipv4Udp(ip, length, stats)) {
            payloads_.emplace_back(udp->bytes, udp->bytes + udp->size);
            udp->bytes = payloads_.back().data();
            datagrams_.push_back(*udp);
        }
    });
    if (result == AlpDecoder::Result::malformed) ++stats.truncated;
    if (result == AlpDecoder::Result::unsupported) ++stats.unsupported;
}

static std::optional<size_t> ipv4Offset(const uint8_t* frame, size_t size, int link, CaptureStats& stats) {
    if (link != DLT_EN10MB) return 0;
    if (size < 14) {
        ++stats.truncated;
        return {};
    }
    auto type = read16(frame + 12);
    size_t offset = 14;
    while (type == 0x8100 || type == 0x88a8) {
        if (size - offset < 4) {
            ++stats.truncated;
            return {};
        }
        type = read16(frame + offset + 2);
        offset += 4;
    }
    if (type != 0x0800) {
        ++stats.unsupported;
        return {};
    }
    return offset;
}

const std::vector<Datagram>& Capture::datagrams() {
    datagrams_.clear();
    payloads_.clear();
    ++stats.records;
    const auto size = rawAlp_ ? rawPacketSize_ : header_->caplen;
    if (rawAlp_) {
        collectAlp(rawPacket_.data(), size, std::nullopt);
    } else if (size < header_->len) {
        ++stats.truncated;
    } else if (link_ == DLT_ATSC_ALP) {
        collectAlp(bytes_, size, std::nullopt);
    } else if (const auto offset = ipv4Offset(bytes_, size, link_, stats)) {
        const auto* ip = bytes_ + *offset;
        if (const auto udp = ipv4Udp(ip, size - *offset, stats)) {
            if (!stltp_) datagrams_.push_back(*udp);
            else if (!stltp_->consume(ip, *udp)) ++stats.unsupported;
        }
    }
    stats.udpPackets += datagrams_.size();
    return datagrams_;
}

static std::optional<std::string> text(const char* value) {
    return value && *value ? std::optional<std::string>(value) : std::nullopt;
}

static std::optional<unsigned> portNumber(const char* value) {
    if (!value || !*value) return {};
    char* end = nullptr;
    const auto n = std::strtoul(value, &end, 10);
    if (*end || !n || n > 65535) return {};
    return n;
}

bool Service::matches(const Datagram& packet) const {
    return port && *port == packet.destinationPort && destination &&
        address(*destination) == packet.destination &&
        (!source || *source == "0.0.0.0" || address(*source) == packet.source);
}

Signaling::Signaling() : monitor_(lls_slt_monitor_create()) {
    if (!monitor_) throw std::bad_alloc();
}

Signaling::~Signaling() {
    atsc3_lls_slt_monitor_free(&monitor_);
}

bool Signaling::consume(const Datagram& packet) {
    if (packet.destination != 0xe000173c || packet.destinationPort != 4937) return false;
    if (packet.size < 5 || (packet.bytes[0] != SLT && packet.bytes[0] != CertificationData &&
                            packet.bytes[0] != SignedMultiTable)) return true;

    auto& prior = lastTables_[{packet.bytes[0], packet.bytes[1]}];
    if (prior.size() == packet.size && std::memcmp(prior.data(), packet.bytes, packet.size) == 0) {
        return true;
    }
    prior.assign(packet.bytes, packet.bytes + packet.size);
    block_t* data = block_Alloc(packet.size);
    if (!data) throw std::bad_alloc();
    block_Write(data, packet.bytes, packet.size);
    block_Rewind(data);
    if (packet.bytes[0] == CertificationData) {
        if (auto* cdt = __lls_table_create(data)) {
            // The fixed upstream revision frees a replacement CDT twice in its update dispatcher.
            atsc3_lls_slt_monitor_update_latest_certification_data_table_from_lls_table(monitor_, cdt);
        }
        block_Destroy(&data);
        return true;
    }
    auto* table = lls_table_create_or_update_from_lls_slt_monitor(monitor_, data);
    block_Destroy(&data);
    auto* slt = atsc3_lls_table_find_slt_if_signedMultiTable(table);
    if (!slt) return true;

    const auto& description = slt->slt_table;
    std::optional<int> bsid;
    if (description.bsid && description.bsid_n > 0) bsid = description.bsid[0];
    const auto& vector = description.atsc3_lls_slt_service_v;
    for (unsigned i = 0; i < vector.count; ++i) {
        const auto* entry = vector.data[i];
        Service service{};
        service.bsid = bsid;
        service.id = entry->service_id;
        if (entry->major_channel_no) service.major = entry->major_channel_no;
        if (entry->minor_channel_no) service.minor = entry->minor_channel_no;
        service.name = text(entry->short_service_name);
        service.category = entry->service_category;
        service.protectedComponents = entry->protected_flag;
        if (entry->atsc3_slt_broadcast_svc_signalling_v.count) {
            const auto* bootstrap = entry->atsc3_slt_broadcast_svc_signalling_v.data[0];
            service.protocol = bootstrap->sls_protocol;
            service.destination = text(bootstrap->sls_destination_ip_address);
            service.port = portNumber(bootstrap->sls_destination_udp_port);
            service.source = text(bootstrap->sls_source_ip_address);
        }
        services_[{bsid, service.id}] = std::move(service);
    }
    return true;
}

std::vector<Service> Signaling::services() const {
    std::vector<Service> result;
    for (const auto& entry : services_) result.push_back(entry.second);
    return result;
}

Scan scan(const std::string& path, const CaptureOptions& options, ScanLimit limit, bool (*cancelled)()) {
    Capture capture(path, options);
    Signaling signaling;
    while ((!cancelled || !cancelled()) && (!limit.records || capture.stats.records < *limit.records) &&
           capture.next()) {
        if (limit.seconds && capture.seconds && *capture.seconds > *limit.seconds) break;
        for (const auto& packet : capture.datagrams()) signaling.consume(packet);
    }
    auto seconds = capture.seconds;
    if (limit.seconds && seconds) seconds = std::min(*limit.seconds, *seconds);
    return {signaling.services(), capture.stats, seconds, capture.complete};
}

static std::string quote(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (const unsigned char c : value) {
        if (c == '"' || c == '\\') out << '\\' << c;
        else if (c < 32) out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << unsigned(c) << std::dec;
        else out << c;
    }
    out << '"';
    return out.str();
}

template<class T>
static std::string jsonValue(std::optional<T> value) {
    return value ? std::to_string(*value) : "null";
}

static std::string jsonValue(const std::optional<std::string>& value) {
    return value ? quote(*value) : "null";
}

std::string json(const Scan& result) {
    std::ostringstream out;
    out << "{\"services\":[";
    for (size_t i = 0; i < result.services.size(); ++i) {
        const auto& s = result.services[i];
        if (i) out << ',';
        out << "{\"bsid\":" << jsonValue(s.bsid) << ",\"serviceId\":" << s.id
            << ",\"major\":" << jsonValue(s.major) << ",\"minor\":" << jsonValue(s.minor)
            << ",\"name\":" << jsonValue(s.name)
            << ",\"serviceCategory\":" << s.category
            << ",\"protectedComponents\":" << (s.protectedComponents ? "true" : "false")
            << ",\"slsProtocol\":" << (s.protocol == 1 ? "\"ROUTE\"" : s.protocol == 2 ? "\"MMT\"" : "null")
            << ",\"destinationIp\":" << jsonValue(s.destination)
            << ",\"destinationPort\":" << jsonValue(s.port)
            << ",\"sourceIp\":" << jsonValue(s.source) << '}';
    }
    out << "],\"scanComplete\":" << (result.complete ? "true" : "false")
        << ",\"scanSeconds\":" << jsonValue(result.seconds)
        << ",\"packets\":{\"records\":" << result.stats.records
        << ",\"udp\":" << result.stats.udpPackets << ",\"unsupported\":" << result.stats.unsupported
        << ",\"truncated\":" << result.stats.truncated << "}}\n";
    return out.str();
}

}
