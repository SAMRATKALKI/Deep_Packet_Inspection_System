#include "quic_extractor.h"
#include <sstream>
#include <iomanip>

namespace PacketAnalyzer {

static std::string hexBytes(const uint8_t* p, size_t n) {
    std::ostringstream o;
    for (size_t i=0;i<n;i++){ if(i) o<<":"; o<<std::hex<<std::setw(2)<<std::setfill('0')<<(int)p[i]; }
    return o.str();
}

bool QuicExtractor::parse(const uint8_t* data, size_t len, QuicInfo& out) {
    out = QuicInfo{};
    if (!data || len < 5) return false;
    uint8_t first = data[0];
    // Long header: high bit set
    if (first & 0x80) {
        out.isLongHeader = true;
        // version at offset 1 (4 bytes)
        if (len < 5) return false;
        out.version = (data[1]<<24)|(data[2]<<16)|(data[3]<<8)|data[4];
        if (out.version == 0) {
            out.versionNegotiation = true;
            out.packetType = "VersionNegotiation";
            out.isQuic = true;
            return true;
        }
        uint8_t typeBits = (first & 0x30) >> 4;
        switch (typeBits) {
            case 0: out.packetType = "Initial"; break;
            case 1: out.packetType = "0-RTT"; break;
            case 2: out.packetType = "Handshake"; break;
            case 3: out.packetType = "Retry"; break;
        }
        // DCID
        size_t pos = 5;
        if (pos >= len) return false;
        uint8_t dcidLen = data[pos++];
        if (pos + dcidLen > len) return false;
        out.dcid = hexBytes(data+pos, dcidLen);
        pos += dcidLen;
        if (pos >= len) return false;
        uint8_t scidLen = data[pos++];
        if (pos + scidLen > len) return false;
        out.scid = hexBytes(data+pos, scidLen);
        pos += scidLen;
        out.isQuic = true;
        return true;
    } else {
        // Short header
        out.isLongHeader = false;
        out.packetType = "Short/Protected";
        out.isQuic = true;
        // try to read version? short header has no version field
        return true;
    }
}

std::string QuicExtractor::versionToString(uint32_t v) {
    switch(v) {
        case 0x00000001: return "v1 (RFC9000)";
        case 0x6b3343cf: return "v2 (RFC9369)";
        case 0x51303530: return "Q050 (Google)";
        default: { char b[16]; snprintf(b, sizeof(b), "0x%08x", v); return b; }
    }
}
}