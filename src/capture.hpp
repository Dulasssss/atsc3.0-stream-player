#pragma once

#include <cstdio>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <pcap/pcap.h>

struct lls_slt_monitor;

namespace atsc3 {

struct Datagram {
    uint32_t source;
    uint32_t destination;
    uint16_t sourcePort;
    uint16_t destinationPort;
    const uint8_t* bytes;
    size_t size;
};

struct CaptureStats {
    uint64_t records = 0;
    uint64_t unsupported = 0;
    uint64_t truncated = 0;
    uint64_t udpPackets = 0;
};

enum class CaptureFormat { automatic, alp, stltp };
struct StltpDestination {
    uint32_t ip;
    uint16_t port;
};
struct CaptureOptions {
    CaptureFormat format = CaptureFormat::automatic;
    std::optional<StltpDestination> stltpDestination;
};
class AlpDecoder;
class StltpDecoder;

class Capture {
public:
    explicit Capture(const std::string& path, const CaptureOptions& options);
    ~Capture();
    Capture(const Capture&) = delete;
    Capture& operator=(const Capture&) = delete;
    bool next();
    const std::vector<Datagram>& datagrams();
    uint64_t offset() const;

    CaptureStats stats;
    std::optional<double> seconds;
    bool complete = false;

private:
    void collectAlp(const uint8_t* bytes, size_t size, std::optional<unsigned> plp);

    pcap_t* handle_ = nullptr;
    const pcap_pkthdr* header_ = nullptr;
    const uint8_t* bytes_ = nullptr;
    std::optional<double> start_;
    int link_ = 0;
    std::unique_ptr<std::FILE, decltype(&std::fclose)> rawAlp_{nullptr, std::fclose};
    std::vector<uint8_t> rawPacket_;
    size_t rawPacketSize_ = 0;
    std::unique_ptr<AlpDecoder> alp_;
    std::unique_ptr<StltpDecoder> stltp_;
    std::vector<Datagram> datagrams_;
    std::deque<std::vector<uint8_t>> payloads_;
};

struct Service {
    std::optional<int> bsid;
    unsigned id = 0;
    std::optional<unsigned> major;
    std::optional<unsigned> minor;
    std::optional<std::string> name;
    unsigned category = 0;
    bool protectedComponents = false;
    int protocol = 0;
    std::optional<std::string> destination;
    std::optional<unsigned> port;
    std::optional<std::string> source;
    bool matches(const Datagram& packet) const;
};

class Signaling {
public:
    Signaling();
    ~Signaling();
    Signaling(const Signaling&) = delete;
    Signaling& operator=(const Signaling&) = delete;
    bool consume(const Datagram& packet);
    std::vector<Service> services() const;
    lls_slt_monitor* native() const { return monitor_; }

private:
    lls_slt_monitor* monitor_ = nullptr;
    std::map<std::pair<std::optional<int>, unsigned>, Service> services_;
    std::map<std::pair<unsigned, unsigned>, std::vector<uint8_t>> lastTables_;
};

struct Scan {
    std::vector<Service> services;
    CaptureStats stats;
    std::optional<double> seconds;
    bool complete;
};
struct ScanLimit {
    std::optional<double> seconds;
    std::optional<uint64_t> records;
};
Scan scan(const std::string& path, const CaptureOptions& options, ScanLimit limit, bool (*cancelled)() = nullptr);
std::string json(const Scan& result);
std::optional<uint32_t> address(const std::string& text);
uint16_t read16(const uint8_t* bytes);
uint32_t read32(const uint8_t* bytes);

}
