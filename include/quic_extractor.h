#ifndef QUIC_EXTRACTOR_H
#define QUIC_EXTRACTOR_H
#include <cstdint>
#include <string>
#include <optional>
#include <vector>

namespace PacketAnalyzer {
struct QuicInfo {
    bool isQuic = false;
    bool isLongHeader = false;
    uint32_t version = 0;
    std::string packetType; // Initial/0-RTT/Handshake/Retry/Short/VersionNeg
    std::string dcid; // hex
    std::string scid; // hex
    bool versionNegotiation = false;
};
class QuicExtractor {
public:
    static bool parse(const uint8_t* data, size_t len, QuicInfo& out);
    static std::string versionToString(uint32_t v);
};
}
#endif