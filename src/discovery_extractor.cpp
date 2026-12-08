#include "discovery_extractor.h"
#include <sstream>
#include <algorithm>

namespace PacketAnalyzer {

static std::string macStr(const uint8_t* p) {
    char b[32]; snprintf(b, sizeof(b), "%02x:%02x:%02x:%02x:%02x:%02x", p[0],p[1],p[2],p[3],p[4],p[5]);
    return b;
}
static std::string ipStr(const uint8_t* p) {
    char b[32]; snprintf(b, sizeof(b), "%u.%u.%u.%u", p[0],p[1],p[2],p[3]);
    return b;
}

bool DiscoveryExtractor::parseArp(const uint8_t* data, size_t len, ArpInfo& out) {
    if (len < 42) return false;
    // Ethernet type at 12-13 should be 0x0806
    if (data[12] != 0x08 || data[13] != 0x06) return false;
    const uint8_t* a = data + 14;
    uint16_t op = (a[6]<<8)|a[7];
    out.op = op;
    out.src_mac = macStr(a+8);
    out.src_ip = ipStr(a+14);
    out.dst_mac = macStr(a+18);
    out.dst_ip = ipStr(a+24);
    return true;
}

bool DiscoveryExtractor::parseMdns(const uint8_t* data, size_t len, MdnsInfo& out) {
    // mDNS uses DNS format; reuse simple query-name extraction
    if (len < 12) return false;
    uint16_t qd = (data[4]<<8)|data[5];
    size_t pos = 12;
    for (int i=0;i<qd && pos < len;i++) {
        std::string name;
        size_t cur = pos; int loops=0;
        while (cur < len && data[cur] != 0 && loops++ < 256) {
            uint8_t l = data[cur];
            if ((l & 0xC0)==0xC0) { cur += 2; break; }
            if (cur + 1 + l > len) return false;
            if (!name.empty()) name += ".";
            name.append(reinterpret_cast<const char*>(data+cur+1), l);
            cur += 1 + l;
        }
        if (cur < len && data[cur]==0) cur++;
        // skip qtype/qclass
        if (cur + 4 > len) return false;
        uint16_t qt = (data[cur]<<8)|data[cur+1];
        cur += 4;
        pos = cur;
        if (!name.empty()) {
            out.queries.push_back(name);
            // service type heuristic: if contains _tcp or _udp
            if (name.find("._") != std::string::npos) out.services.push_back(name);
        }
        (void)qt;
    }
    return true;
}

bool DiscoveryExtractor::parseSsdp(const uint8_t* data, size_t len, SsdpInfo& out) {
    std::string s(reinterpret_cast<const char*>(data), len);
    // first line method
    size_t nl = s.find("\r\n");
    if (nl == std::string::npos) nl = s.find("\n");
    if (nl == std::string::npos) return false;
    std::string first = s.substr(0, nl);
    // method is first token
    size_t sp = first.find(' ');
    out.method = (sp == std::string::npos) ? first : first.substr(0, sp);
    // parse headers
    size_t pos = nl + (s[nl]=='\r'?2:1);
    while (pos < s.size()) {
        size_t lineEnd = s.find("\r\n", pos);
        if (lineEnd == std::string::npos) lineEnd = s.find("\n", pos);
        if (lineEnd == std::string::npos) break;
        std::string line = s.substr(pos, lineEnd - pos);
        pos = lineEnd + (lineEnd < s.size() && s[lineEnd]=='\r'?2:1);
        if (line.empty()) break;
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            std::string val = line.substr(colon+1);
            // trim
            auto trim = [](std::string& x){ while(!x.empty() && (x.front()==' '||x.front()=='\t')) x.erase(x.begin()); while(!x.empty() && (x.back()==' '||x.back()=='\t'||x.back()=='\r')) x.pop_back(); };
            trim(key); trim(val);
            // uppercase key
            std::string uk = key; for (auto& c: uk) c = (char)toupper((unsigned char)c);
            out.headers[uk] = val;
        }
    }
    return !out.method.empty();
}
}