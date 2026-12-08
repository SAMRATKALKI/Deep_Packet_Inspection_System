#ifndef OFFLINE_ANALYZER_H
#define OFFLINE_ANALYZER_H
#include "pcap_reader.h"
#include "packet_parser.h"
#include <string>
#include <cstdint>
#include <unordered_map>
#include <vector>
#include <fstream>
#include <set>
#include <map>

namespace PacketAnalyzer {

struct AnalyzerConfig {
    std::string input;
    std::string outdir = "reports";
    bool md = true;
    bool json = true;
};

struct FlowKey {
    std::string src_ip, dst_ip; uint16_t src_port=0, dst_port=0; uint8_t proto=0;
    bool operator==(const FlowKey& o) const { return src_ip==o.src_ip && dst_ip==o.dst_ip && src_port==o.src_port && dst_port==o.dst_port && proto==o.proto; }
};

struct FlowKeyHash { size_t operator()(const FlowKey& k) const; };

struct FlowStats { uint64_t fwd_pkts=0, rev_pkts=0, fwd_bytes=0, rev_bytes=0; std::string app; std::string sni; std::string dns; std::string unknown_reason; };

struct Device {
    std::string id;
    std::set<std::string> macs, ips, hostnames, services;
    uint32_t first_ts = 0, last_ts = 0;
    int confidence = 0;
};

struct TimeBucket {
    uint64_t pkts=0, bytes=0, tcp_pkts=0, udp_pkts=0, tcp_bytes=0, udp_bytes=0;
    uint64_t dns=0, known=0, unknown=0, newFlows=0;
};

class OfflineAnalyzer {
public:
    explicit OfflineAnalyzer(const AnalyzerConfig& cfg);
    bool run();
private:
    AnalyzerConfig cfg_;
    struct Stats {
        uint64_t packets=0, capturedBytes=0, origBytes=0;
        uint64_t tcp=0, udp=0, dns=0, tls=0, quic=0;
        std::unordered_map<std::string,uint64_t> ipPackets;
        std::unordered_map<std::string,uint64_t> sniCount;
        std::unordered_map<std::string,uint64_t> dnsCount;
        std::unordered_map<std::string,uint64_t> appCount;
        std::unordered_map<std::string,uint64_t> devicePkts;
        std::unordered_map<std::string,uint64_t> dnsRcodes;
        std::unordered_map<std::string,uint64_t> dnsQtypes;
        std::unordered_map<std::string,uint64_t> dnsResolved;
        std::unordered_map<std::string,uint64_t> unknownReasons;
        std::unordered_map<std::string,uint64_t> quicVersions;
        std::unordered_map<std::string,uint64_t> quicTypes;
        std::unordered_map<std::string,uint64_t> arpEntries;
        std::unordered_map<std::string,uint64_t> mdnsServices;
        std::unordered_map<std::string,uint64_t> ssdpMethods;
        std::map<std::string, Device> devices;
        std::map<uint32_t, TimeBucket> timeBuckets;
        uint64_t unknownPkts=0, unknownBytes=0;
        std::unordered_map<FlowKey, FlowStats, FlowKeyHash> flows;
    } stats_;
    bool writeMarkdown(const std::string& path);
    bool writeJson(const std::string& path);
};

}
#endif