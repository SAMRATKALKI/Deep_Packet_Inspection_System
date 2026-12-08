#ifndef DNS_EXTRACTOR_H
#define DNS_EXTRACTOR_H
#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace PacketAnalyzer {
struct DnsRecord {
    std::string name;
    uint16_t type = 0;
    uint16_t cls = 0;
    uint32_t ttl = 0;
    std::string rdata;
};
struct DnsMessage {
    uint16_t id = 0;
    uint16_t flags = 0;
    bool qr = false;       // true = response
    uint8_t opcode = 0;
    uint8_t rcode = 0;
    uint16_t qdcount = 0, ancount = 0, nscount = 0, arcount = 0;
    std::vector<std::string> questions;
    std::vector<uint16_t> qtypes;
    std::vector<DnsRecord> answers, authority, additional;
    bool valid = false;
};
class DnsExtractor {
public:
    static bool parse(const uint8_t* data, size_t len, DnsMessage& out);
    static std::string typeToString(uint16_t t);
    static std::string rcodeToString(uint8_t r);
private:
    static bool parseName(const uint8_t* data, size_t len, size_t& pos, std::string& out, int depth);
    static bool parseRecord(const uint8_t* data, size_t len, size_t& pos, DnsRecord& rec);
};
}
#endif