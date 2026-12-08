#include "dns_extractor.h"
#include <cstring>

namespace PacketAnalyzer {

static bool readU16(const uint8_t* d, size_t len, size_t pos, uint16_t& v) {
    if (pos + 2 > len) return false;
    v = (d[pos] << 8) | d[pos+1];
    return true;
}
static bool readU32(const uint8_t* d, size_t len, size_t pos, uint32_t& v) {
    if (pos + 4 > len) return false;
    v = (d[pos]<<24)|(d[pos+1]<<16)|(d[pos+2]<<8)|d[pos+3];
    return true;
}

bool DnsExtractor::parseName(const uint8_t* data, size_t len, size_t& pos, std::string& out, int depth) {
    if (depth > 16) return false;
    std::string name;
    size_t cur = pos;
    bool jumped = false;
    size_t jumpedPos = 0;
    int loops = 0;
    while (true) {
        if (cur >= len) return false;
        if (loops++ > 256) return false;
        uint8_t l = data[cur];
        if (l == 0) { cur++; break; }
        if ((l & 0xC0) == 0xC0) {
            if (cur + 2 > len) return false;
            uint16_t ptr = ((l & 0x3F) << 8) | data[cur+1];
            if (ptr >= len) return false;
            if (!jumped) { pos = cur + 2; jumped = true; }
            cur = ptr;
            continue;
        }
        if ((l & 0xC0) != 0) return false;
        if (cur + 1 + l > len) return false;
        if (!name.empty()) name += ".";
        name.append(reinterpret_cast<const char*>(data + cur + 1), l);
        cur += 1 + l;
    }
    if (!jumped) pos = cur;
    out = name;
    return true;
}

bool DnsExtractor::parseRecord(const uint8_t* data, size_t len, size_t& pos, DnsRecord& rec) {
    std::string nm;
    if (!parseName(data, len, pos, nm, 0)) return false;
    rec.name = nm;
    uint16_t t, c; uint32_t ttl; uint16_t rdlen;
    if (!readU16(data, len, pos, t)) return false; pos += 2;
    if (!readU16(data, len, pos, c)) return false; pos += 2;
    if (!readU32(data, len, pos, ttl)) return false; pos += 4;
    if (!readU16(data, len, pos, rdlen)) return false; pos += 2;
    if (pos + rdlen > len) return false;
    rec.type = t; rec.cls = c; rec.ttl = ttl;
    // rdata summary
    if (t == 1 && rdlen == 4) { // A
        char buf[32]; snprintf(buf, sizeof(buf), "%u.%u.%u.%u", data[pos], data[pos+1], data[pos+2], data[pos+3]);
        rec.rdata = buf;
    } else if (t == 28 && rdlen == 16) { // AAAA
        char buf[64]; 
        snprintf(buf, sizeof(buf), "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
            data[pos],data[pos+1],data[pos+2],data[pos+3],data[pos+4],data[pos+5],data[pos+6],data[pos+7],
            data[pos+8],data[pos+9],data[pos+10],data[pos+11],data[pos+12],data[pos+13],data[pos+14],data[pos+15]);
        rec.rdata = buf;
    } else if (t == 5) { // CNAME
        size_t p = pos; std::string cn;
        if (parseName(data, len, p, cn, 0)) rec.rdata = cn;
    } else {
        rec.rdata = std::to_string(rdlen) + " bytes";
    }
    pos += rdlen;
    return true;
}

bool DnsExtractor::parse(const uint8_t* data, size_t len, DnsMessage& out) {
    out = DnsMessage{};
    if (len < 12) return false;
    out.id = (data[0]<<8)|data[1];
    out.flags = (data[2]<<8)|data[3];
    out.qr = (out.flags & 0x8000) != 0;
    out.opcode = (out.flags >> 11) & 0x0F;
    out.rcode = out.flags & 0x0F;
    out.qdcount = (data[4]<<8)|data[5];
    out.ancount = (data[6]<<8)|data[7];
    out.nscount = (data[8]<<8)|data[9];
    out.arcount = (data[10]<<8)|data[11];
    size_t pos = 12;
    for (int i = 0; i < out.qdcount; i++) {
        std::string qn;
        if (!parseName(data, len, pos, qn, 0)) return false;
        uint16_t qt, qc;
        if (!readU16(data,len,pos,qt)) return false; pos+=2;
        if (!readU16(data,len,pos,qc)) return false; pos+=2;
        out.questions.push_back(qn);
        out.qtypes.push_back(qt);
    }
    auto parseSection = [&](int count, std::vector<DnsRecord>& sec) {
        for (int i=0;i<count;i++) {
            DnsRecord r;
            if (!parseRecord(data,len,pos,r)) return false;
            sec.push_back(r);
        }
        return true;
    };
    if (!parseSection(out.ancount, out.answers)) return false;
    if (!parseSection(out.nscount, out.authority)) return false;
    if (!parseSection(out.arcount, out.additional)) return false;
    out.valid = true;
    return true;
}

std::string DnsExtractor::typeToString(uint16_t t) {
    switch(t){case 1:return "A";case 2:return "NS";case 5:return "CNAME";case 6:return "SOA";case 12:return "PTR";case 15:return "MX";case 16:return "TXT";case 28:return "AAAA";case 33:return "SRV";case 255:return "ANY";default:return "TYPE"+std::to_string(t);}
}
std::string DnsExtractor::rcodeToString(uint8_t r) {
    switch(r){case 0:return "NOERROR";case 1:return "FORMERR";case 2:return "SERVFAIL";case 3:return "NXDOMAIN";case 5:return "REFUSED";default:return "RCODE"+std::to_string(r);}
}
}