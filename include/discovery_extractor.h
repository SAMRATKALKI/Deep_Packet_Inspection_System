#ifndef DISCOVERY_EXTRACTOR_H
#define DISCOVERY_EXTRACTOR_H
#include <cstdint>
#include <string>
#include <vector>
#include <map>

namespace PacketAnalyzer {
struct ArpInfo { std::string src_mac, src_ip, dst_mac, dst_ip; uint16_t op=0; };
struct MdnsInfo { std::vector<std::string> queries; std::vector<std::string> services; };
struct SsdpInfo { std::string method; std::map<std::string,std::string> headers; };

class DiscoveryExtractor {
public:
    static bool parseArp(const uint8_t* data, size_t len, ArpInfo& out);
    static bool parseMdns(const uint8_t* data, size_t len, MdnsInfo& out);
    static bool parseSsdp(const uint8_t* data, size_t len, SsdpInfo& out);
};
}
#endif