#include "playback.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>

#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

namespace {

using namespace atsc3;
using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;

volatile sig_atomic_t interrupted = 0;
void signalHandler(int) { interrupted = 1; }
bool cancelled() { return interrupted != 0; }

class Stop {};

void writeAll(int fd, const void* bytes, size_t size) {
    auto* data = static_cast<const uint8_t*>(bytes);
    while (size) {
        if (interrupted) throw Stop{};
        const auto n = ::write(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EPIPE) throw Stop{};
        if (n <= 0) throw std::system_error(errno, std::generic_category(), "write media");
        data += n;
        size -= n;
    }
}

class OutputFile {
public:
    explicit OutputFile(fs::path destination) : destination_(std::move(destination)) {
        if (fs::exists(destination_)) throw std::runtime_error("output already exists: " + destination_.string());
        if (destination_.has_parent_path()) fs::create_directories(destination_.parent_path());
        std::string name = destination_.string() + ".partial.XXXXXX";
        fd_ = mkstemp(name.data());
        if (fd_ < 0) throw std::system_error(errno, std::generic_category(), "open output file");
        temporary_ = name;
    }

    ~OutputFile() {
        if (fd_ >= 0) close(fd_);
        if (!temporary_.empty()) unlink(temporary_.c_str());
    }

    int fd() const { return fd_; }
    void finish() {
        if (fsync(fd_) < 0) throw std::system_error(errno, std::generic_category(), "sync output file");
        if (link(temporary_.c_str(), destination_.c_str()) < 0) {
            throw std::system_error(errno, std::generic_category(), "publish output file");
        }
        std::cerr << "Wrote " << destination_.string() << '\n';
    }

private:
    fs::path destination_;
    std::string temporary_;
    int fd_ = -1;
};

struct Options {
    std::string command;
    std::string input;
    std::string output;
    std::string mmtCa;
    CaptureOptions capture;
    std::optional<double> scanLimit;
    std::optional<double> maxSeconds;
    std::optional<unsigned> service;
    std::optional<unsigned> bsid;
    bool fast = false;
};

void usage() {
    std::cerr << "atsc3-cli list FILE [--json] [--scan-seconds N | --full-scan]\n"
              << "atsc3-cli play FILE --service ID [--bsid ID] [--stdout] [--fast] [--max-seconds N]\n"
              << "atsc3-cli extract FILE --service ID [--bsid ID] --out DIRECTORY_OR_MP4 [--max-seconds N]\n"
              << "play writes fragmented MP4 to stdout. Pipe or redirect the output.\n"
              << "All commands accept --input-format alp for raw ALP, or stltp for STLTP PCAP/PCAPNG.\n"
              << "Use --stltp-destination IP:PORT to select a specific STLTP tunnel.\n";
    std::cerr << "Use --mmt-ca FILE with play or extract to require signed MPTs under a trusted PEM certificate.\n";
}

unsigned idValue(const std::string& value, const char* field = "service or BSID") {
    if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos || value.size() > 5) {
        throw std::runtime_error(std::string("invalid ") + field + ": " + value);
    }
    const auto n = std::stoul(value);
    if (n > 65535) throw std::runtime_error("ID is outside the 16-bit range");
    return n;
}

StltpDestination stltpDestination(const std::string& value) {
    const auto split = value.find(':');
    const auto ip = address(value.substr(0, split));
    if (split == std::string::npos || !ip || *ip >> 24 != 239) {
        throw std::runtime_error("STLTP destination must be a 239.x.x.x multicast address followed by :PORT");
    }
    const auto port = idValue(value.substr(split + 1), "STLTP destination port");
    if (!port) throw std::runtime_error("STLTP destination port must be nonzero");
    return {*ip, static_cast<uint16_t>(port)};
}

double secondsValue(const std::string& value) {
    size_t used = 0;
    const auto n = std::stod(value, &used);
    if (used != value.size() || !std::isfinite(n) || n <= 0 || n > 86400) {
        throw std::runtime_error("seconds must be in (0, 86400]");
    }
    return n;
}

Options parse(int argc, char** argv) {
    if (argc < 3) throw std::runtime_error("missing command or input file");
    Options result;
    result.command = argv[1];
    result.input = argv[2];
    const bool list = result.command == "list";
    const bool play = result.command == "play";
    const bool extract = result.command == "extract";
    bool fullScan = false;
    if (!list && !play && !extract) throw std::runtime_error("unknown command: " + result.command);
    for (int i = 3; i < argc; ++i) {
        const std::string flag = argv[i];
        auto value = [&]() -> std::string {
            if (++i >= argc) throw std::runtime_error("missing value for " + flag);
            return argv[i];
        };
        if ((list && flag == "--json") || (play && flag == "--stdout")) continue;
        if (flag == "--input-format") {
            const auto format = value();
            if (format == "stltp") result.capture.format = CaptureFormat::stltp;
            else if (format == "alp") result.capture.format = CaptureFormat::alp;
            else if (format == "auto") result.capture.format = CaptureFormat::automatic;
            else throw std::runtime_error("input format must be auto, alp, or stltp");
        } else if (flag == "--stltp-destination") {
            result.capture.stltpDestination = stltpDestination(value());
        } else if (list && flag == "--full-scan") {
            result.scanLimit.reset();
            fullScan = true;
        } else if (list && flag == "--scan-seconds") result.scanLimit = secondsValue(value());
        else if (!list && flag == "--service") result.service = idValue(value());
        else if (!list && flag == "--bsid") result.bsid = idValue(value());
        else if (!list && flag == "--max-seconds") result.maxSeconds = secondsValue(value());
        else if (!list && flag == "--mmt-ca") {
            result.mmtCa = value();
            if (result.mmtCa.empty()) throw std::runtime_error("--mmt-ca requires a PEM file path");
        }
        else if (play && flag == "--fast") result.fast = true;
        else if (extract && flag == "--out") result.output = value();
        else throw std::runtime_error("unsupported option for " + result.command + ": " + flag);
    }
    if (result.capture.stltpDestination) {
        if (result.capture.format == CaptureFormat::alp) {
            throw std::runtime_error("--stltp-destination cannot be used with raw ALP");
        }
        result.capture.format = CaptureFormat::stltp;
    }
    if (result.capture.format == CaptureFormat::alp) {
        if (result.scanLimit || result.maxSeconds) {
            throw std::runtime_error("raw ALP has no capture timestamps for --scan-seconds or --max-seconds");
        }
    } else if (!fullScan && !result.scanLimit) {
        result.scanLimit = 10;
    }
    if (!list && !result.service) throw std::runtime_error("--service is required");
    if (extract && result.output.empty()) throw std::runtime_error("--out is required");
    return result;
}

Service selected(const Options& options) {
    const auto probe = options.capture.format == CaptureFormat::alp ? ScanLimit{{}, 4096} : ScanLimit{10, {}};
    auto result = scan(options.input, options.capture, probe, cancelled);
    if (cancelled()) throw Stop{};
    auto matching = [&](const Scan& scanResult) {
        std::vector<Service> hits;
        for (const auto& service : scanResult.services) {
            if (service.id == *options.service && (!options.bsid || service.bsid == int(*options.bsid))) {
                hits.push_back(service);
            }
        }
        return hits;
    };
    auto matches = matching(result);
    if (matches.empty() && !result.complete) {
        matches = matching(scan(options.input, options.capture, {}, cancelled));
    }
    if (cancelled()) throw Stop{};
    if (matches.empty()) throw std::runtime_error("service " + std::to_string(*options.service) + " was not found");
    if (matches.size() != 1) throw std::runtime_error("service ID occurs on multiple broadcast streams, specify --bsid");
    return matches.front();
}

void stream(const Options& options, int stdoutFd) {
    if (options.command == "play" && isatty(stdoutFd)) {
        throw std::runtime_error("play writes binary fMP4 to stdout. Pipe it to a media consumer or redirect it to a file");
    }
    const auto service = selected(options);
    const char* dataService = service.category == 4 ? "program guide" :
        service.category == 5 ? "emergency alert" : service.category == 6 ? "DRM" : nullptr;
    if (dataService) {
        throw std::runtime_error("service " + std::to_string(service.id) + " carries " + dataService +
                                 " data and has no playable video");
    }
    if (!service.destination || !service.port || (service.protocol != 1 && service.protocol != 2)) {
        throw std::runtime_error("service does not provide supported ROUTE or MMT signaling");
    }
    if (!options.mmtCa.empty() && service.protocol != 2) {
        throw std::runtime_error("--mmt-ca requires an MMT service");
    }
    std::unique_ptr<OutputFile> file;
    int fd = stdoutFd;
    if (options.command == "extract") {
        auto path = fs::path(options.output);
        if (path.extension() != ".mp4") path /= "service-" + std::to_string(service.id) + ".mp4";
        file = std::make_unique<OutputFile>(path);
        fd = file->fd();
    }
    Capture capture(options.input, options.capture);
    Signaling signaling;
    const auto wall = Clock::now();
    size_t segments = 0;
    WriteMedia write = [&](const Bytes& data, bool media) {
        writeAll(fd, data.data(), data.size());
        if (media && ++segments == 1) {
            std::cerr << "first_media capture_seconds=";
            if (capture.seconds) std::cerr << *capture.seconds;
            else std::cerr << "n/a";
            std::cerr << " offset=" << capture.offset() << " eof=" << capture.complete << " elapsed_seconds="
                      << std::chrono::duration<double>(Clock::now() - wall).count() << '\n';
        }
    };
    auto playback = service.protocol == 1 ? routePlayback(service, write) : mmtPlayback(service, write, options.mmtCa);
    const bool paced = options.command == "play" && !options.fast && capture.seconds.has_value();
    while (!interrupted && capture.next()) {
        if (options.maxSeconds && capture.seconds && *capture.seconds > *options.maxSeconds) break;
        if (paced) {
            const auto due = wall + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(*capture.seconds));
            while (!interrupted && Clock::now() < due) {
                std::this_thread::sleep_until(std::min(due, Clock::now() + std::chrono::milliseconds(40)));
            }
        }
        if (interrupted) break;
        for (const auto& packet : capture.datagrams()) {
            if (!signaling.consume(packet)) playback->consume(packet, signaling);
        }
    }
    if (interrupted) throw Stop{};
    playback->finish();
    if (!segments) throw std::runtime_error("no complete media fragments found for service " + std::to_string(service.id));
    rusage resource{};
    getrusage(RUSAGE_SELF, &resource);
    std::cerr << "stream_end fragments=" << segments << " offset=" << capture.offset() << " eof=" << capture.complete
              << " peak_rss_kib=" << resource.ru_maxrss << '\n';
    if (file) file->finish();
}

}

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--help") {
        usage();
        return 0;
    }
    struct sigaction action{};
    action.sa_handler = signalHandler;
    sigaction(SIGTERM, &action, nullptr);
    sigaction(SIGINT, &action, nullptr);
    std::signal(SIGPIPE, SIG_IGN);
    const int output = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (output < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        perror("configure stdout");
        return 1;
    }
    try {
        const auto options = parse(argc, argv);
        if (options.command == "list") {
            const auto result = json(scan(options.input, options.capture, {options.scanLimit, {}}, cancelled));
            if (cancelled()) throw Stop{};
            writeAll(output, result.data(), result.size());
        } else {
            stream(options, output);
        }
    } catch (const Stop&) {
        if (interrupted) return 130;
    } catch (const std::exception& error) {
        std::cerr << "atsc3-cli: " << error.what() << '\n';
        return 1;
    }
    close(output);
    return 0;
}
