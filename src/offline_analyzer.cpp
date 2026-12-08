#include "offline_analyzer.h"
#include "dns_extractor.h"
#include "quic_extractor.h"
#include "discovery_extractor.h"
#include "sni_extractor.h"
#include <algorithm>
#include <iostream>
#include <filesystem>
#include <sstream>
#include <cstring>

namespace fs = std::filesystem;
using namespace PacketAnalyzer;

size_t FlowKeyHash::operator()(const FlowKey& k) const {
    size_t h = std::hash<std::string>{}(k.src_ip);
    h ^= std::hash<std::string>{}(k.dst_ip) + 0x9e3779b9 + (h<<6) + (h>>2);
    h ^= (k.src_port * 31 + k.dst_port) + 0x9e3779b9 + (h<<6) + (h>>2);
    h ^= k.proto;
    return h;
}

OfflineAnalyzer::OfflineAnalyzer(const AnalyzerConfig& cfg) : cfg_(cfg) {}

static FlowKey makeKey(const ParsedPacket& p) {
    FlowKey a{p.src_ip, p.dest_ip, p.src_port, p.dest_port, p.protocol};
    FlowKey b{p.dest_ip, p.src_ip, p.dest_port, p.src_port, p.protocol};
    if (b.src_ip < a.src_ip || (b.src_ip == a.src_ip && b.src_port < a.src_port)) return b;
    return a;
}

static std::string extractDnsName(const RawPacket& raw, const ParsedPacket& p) {
    if (!p.has_udp) return {};
    size_t off = 42;
    if (raw.data.size() < off + 12) return {};
    uint16_t qd = (raw.data[off+4]<<8) | raw.data[off+5];
    if (qd == 0) return {};
    size_t pos = off + 12;
    std::string name;
    while (pos < raw.data.size() && raw.data[pos] != 0) {
        uint8_t len = raw.data[pos++];
        if (len == 0 || pos + len > raw.data.size()) return {};
        if (!name.empty()) name += ".";
        name.append(reinterpret_cast<const char*>(&raw.data[pos]), len);
        pos += len;
    }
    return name;
}

bool OfflineAnalyzer::run() {
    PcapReader reader;
    if (!reader.open(cfg_.input)) { std::cerr << "Cannot open " << cfg_.input << "\n"; return false; }
    RawPacket raw; ParsedPacket parsed;
    uint64_t idx = 0;
    while (reader.readNextPacket(raw)) {
        stats_.packets++;
        stats_.capturedBytes += raw.data.size();
        stats_.origBytes += raw.header.orig_len;
        PacketParser::parse(raw, parsed);
        if (parsed.has_tcp) stats_.tcp++;
        if (parsed.has_udp) stats_.udp++;

        std::string app = "Unknown";
        std::string reason = "UNCLASSIFIED_OTHER";

        if (parsed.has_udp && (parsed.dest_port == 443 || parsed.src_port == 443) && parsed.payload_data && parsed.payload_length > 0) {
            QuicInfo qi;
            if (QuicExtractor::parse(parsed.payload_data, parsed.payload_length, qi) && qi.isQuic) {
                stats_.quic++;
                stats_.quicTypes[qi.packetType]++;
                if (qi.isLongHeader) stats_.quicVersions[QuicExtractor::versionToString(qi.version)]++;
                else stats_.quicVersions["Short header (no version)"]++;
            }
        }

        if (parsed.dest_port == 53 || parsed.src_port == 53) {
            stats_.dns++;
            std::string q = extractDnsName(raw, parsed);
            if (!q.empty()) stats_.dnsCount[q]++;
            if (parsed.payload_data && parsed.payload_length > 0) {
                DnsMessage dm;
                if (DnsExtractor::parse(parsed.payload_data, parsed.payload_length, dm) && dm.valid) {
                    stats_.dnsRcodes[DnsExtractor::rcodeToString(dm.rcode)]++;
                    for (auto qt : dm.qtypes) stats_.dnsQtypes[DnsExtractor::typeToString(qt)]++;
                    for (auto& r : dm.answers) if (!r.rdata.empty() && r.rdata.find("bytes")==std::string::npos) stats_.dnsResolved[r.rdata]++;
                }
            }
            app = "DNS";
            reason = "";
        }

        if (parsed.has_tcp && parsed.payload_data && parsed.payload_length > 0 &&
            DPI::SNIExtractor::isTLSClientHello(parsed.payload_data, parsed.payload_length)) {
            stats_.tls++;
            auto sni = DPI::SNIExtractor::extract(parsed.payload_data, parsed.payload_length);
            if (sni) {
                stats_.sniCount[*sni]++;
                std::string d = *sni;
                if (d.find("youtube") != std::string::npos) app = "YouTube";
                else if (d.find("google") != std::string::npos) app = "Google";
                else if (d.find("facebook") != std::string::npos || d.find("instagram") != std::string::npos) app = "Meta";
                else if (d.find("github") != std::string::npos) app = "GitHub";
                else if (d.find("netflix") != std::string::npos) app = "Netflix";
                else if (d.find("tiktok") != std::string::npos) app = "TikTok";
                else if (d.find("whatsapp") != std::string::npos) app = "WhatsApp";
                else if (d.find("telegram") != std::string::npos) app = "Telegram";
                else if (d.find("spotify") != std::string::npos) app = "Spotify";
                else if (d.find("discord") != std::string::npos) app = "Discord";
                else if (d.find("twitter") != std::string::npos || d.find("x.com") != std::string::npos) app = "X/Twitter";
                else if (d.find("amazon") != std::string::npos) app = "Amazon";
                else if (d.find("microsoft") != std::string::npos) app = "Microsoft";
                else if (d.find("apple") != std::string::npos) app = "Apple";
                else app = "TLS Service";
                reason = "";
            } else {
                reason = "EXTRACTION_FAILED";
            }
        }

        if (app == "Unknown") {
            if (parsed.has_udp && (parsed.dest_port == 443 || parsed.src_port == 443)) reason = "ENCRYPTED_METADATA_LIMITED";
            else if (!parsed.payload_data || parsed.payload_length == 0) {
                if (parsed.has_tcp || parsed.has_udp) reason = "INSUFFICIENT_PACKET_DATA";
                else reason = "UNSUPPORTED_PROTOCOL";
            } else {
                reason = "NO_CLASSIFICATION_RULE";
            }
            stats_.unknownPkts++;
            stats_.unknownBytes += raw.data.size();
            stats_.unknownReasons[reason]++;
        } else {
            stats_.appCount[app]++;
        }

        // Device tracking from passive observations
        auto touchDev = [&](const std::string& key, const std::string& ip,
                            const std::string& mac, const std::string& host,
                            const std::string& svc, uint32_t ts, int conf) {
            Device& d = stats_.devices[key];
            if (d.id.empty()) d.id = key;
            if (!ip.empty()) d.ips.insert(ip);
            if (!mac.empty()) d.macs.insert(mac);
            if (!host.empty()) d.hostnames.insert(host);
            if (!svc.empty()) d.services.insert(svc);
            if (d.first_ts == 0 || ts < d.first_ts) d.first_ts = ts;
            if (ts > d.last_ts) d.last_ts = ts;
            if (conf > d.confidence) d.confidence = conf;
        };
        if (raw.data.size() >= 14 && raw.data[12] == 0x08 && raw.data[13] == 0x06) {
            ArpInfo ai;
            if (DiscoveryExtractor::parseArp(raw.data.data(), raw.data.size(), ai)) {
                std::string key = ai.src_mac.empty() ? ai.src_ip : ai.src_mac;
                touchDev(key, ai.src_ip, ai.src_mac, "", "ARP", raw.header.ts_sec, 2);
                std::string key2 = ai.dst_mac.empty() ? ai.dst_ip : ai.dst_mac;
                touchDev(key2, ai.dst_ip, ai.dst_mac, "", "ARP", raw.header.ts_sec, 1);
                std::string ekey = ai.src_ip + " -> " + ai.dst_ip;
                stats_.arpEntries[ekey]++;
            }
        }
        if (parsed.has_udp && (parsed.dest_port == 5353 || parsed.src_port == 5353) && parsed.payload_data) {
            MdnsInfo mi;
            if (DiscoveryExtractor::parseMdns(parsed.payload_data, parsed.payload_length, mi)) {
                for (auto& s : mi.services) stats_.mdnsServices[s]++;
                for (auto& q : mi.queries) stats_.mdnsServices[q]++;
                std::string host;
                for (auto& q : mi.queries) if (q.find(".local") != std::string::npos) { host = q; break; }
                touchDev(parsed.src_ip, parsed.src_ip, "", host, "mDNS", raw.header.ts_sec, host.empty()?1:2);
            }
        }
        if (parsed.has_udp && (parsed.dest_port == 1900 || parsed.src_port == 1900) && parsed.payload_data) {
            SsdpInfo si;
            if (DiscoveryExtractor::parseSsdp(parsed.payload_data, parsed.payload_length, si)) {
                stats_.ssdpMethods[si.method]++;
                std::string svc = si.headers.count("ST") ? si.headers["ST"] : (si.headers.count("NT") ? si.headers["NT"] : "");
                std::string host = si.headers.count("SERVER") ? si.headers["SERVER"] : "";
                touchDev(parsed.src_ip, parsed.src_ip, "", host, svc.empty()?"SSDP":svc, raw.header.ts_sec, svc.empty()?1:2);
            }
        }
        // track private src IPs as low-confidence devices
        if (parsed.has_ip) {
            const std::string& ip = parsed.src_ip;
            bool priv = (ip.rfind("192.168.",0)==0 || ip.rfind("10.",0)==0 || ip.rfind("172.",0)==0);
            if (priv) touchDev(ip, ip, "", "", "", raw.header.ts_sec, 0);
        }

        if (parsed.has_ip) {
            stats_.ipPackets[parsed.src_ip]++;
            stats_.ipPackets[parsed.dest_ip]++;
            stats_.devicePkts[parsed.src_ip]++;
            // time bucket
            uint32_t b = raw.header.ts_sec;
            TimeBucket& tb = stats_.timeBuckets[b];
            tb.pkts++; tb.bytes += raw.data.size();
            if (parsed.has_tcp) { tb.tcp_pkts++; tb.tcp_bytes += raw.data.size(); }
            if (parsed.has_udp) { tb.udp_pkts++; tb.udp_bytes += raw.data.size(); }
            if (parsed.dest_port==53 || parsed.src_port==53) tb.dns++;
            if (app == "Unknown") tb.unknown++; else tb.known++;
            if (parsed.has_tcp || parsed.has_udp) {
                FlowKey k = makeKey(parsed);
                bool isNew = (stats_.flows.find(k) == stats_.flows.end());
                FlowStats& fs = stats_.flows[k];
                bool fwd = (parsed.src_ip == k.src_ip && parsed.src_port == k.src_port);
                if (fwd) { fs.fwd_pkts++; fs.fwd_bytes += raw.data.size(); }
                else { fs.rev_pkts++; fs.rev_bytes += raw.data.size(); }
                if (fs.app.empty()) fs.app = app;
                if (app == "Unknown" && fs.unknown_reason.empty()) fs.unknown_reason = reason;
                if (isNew) tb.newFlows++;
            }
        }
        idx++;
        if (idx % 10000 == 0) std::cout << "\rProcessed " << idx << " packets..." << std::flush;
    }
    std::cout << "\nProcessed " << stats_.packets << " packets.\n";
    fs::create_directories(cfg_.outdir);
    std::string base = fs::path(cfg_.input).stem().string();
    if (cfg_.md) writeMarkdown(cfg_.outdir + "/" + base + "_report.md");
    if (cfg_.json) writeJson(cfg_.outdir + "/" + base + "_report.json");
    return true;
}

bool OfflineAnalyzer::writeMarkdown(const std::string& path) {
    std::ofstream f(path);
    f << "# Network Intelligence Report\n\n## Network Overview\n";
    f << "| Metric | Value |\n|---|---:|\n";
    f << "| Packets | " << stats_.packets << " |\n";
    f << "| Captured bytes | " << stats_.capturedBytes << " |\n";
    f << "| Original bytes | " << stats_.origBytes << " |\n";
    f << "| TCP packets | " << stats_.tcp << " |\n";
    f << "| UDP packets | " << stats_.udp << " |\n";
    f << "| DNS packets | " << stats_.dns << " |\n";
    f << "| TLS packets | " << stats_.tls << " |\n";
    f << "| QUIC-ish (UDP/443) | " << stats_.quic << " |\n";
    f << "| Unique IPs | " << stats_.ipPackets.size() << " |\n";
    f << "| Bidirectional flows | " << stats_.flows.size() << " |\n";
    f << "| Unknown packets | " << stats_.unknownPkts << " |\n";
    f << "| Unknown bytes | " << stats_.unknownBytes << " |\n";
    f << "\n## Top IPs\n| IP | Packets |\n|---|---:|\n";
    std::vector<std::pair<std::string,uint64_t>> ips(stats_.ipPackets.begin(), stats_.ipPackets.end());
    std::sort(ips.begin(), ips.end(), [](auto&a, auto&b){return a.second>b.second;});
    for (size_t i=0;i<ips.size() && i<20;i++) f << "| " << ips[i].first << " | " << ips[i].second << " |\n";
    f << "\n## Application Intelligence (by SNI)\n| Application | Count |\n|---|---:|\n";
    std::vector<std::pair<std::string,uint64_t>> apps(stats_.appCount.begin(), stats_.appCount.end());
    std::sort(apps.begin(), apps.end(), [](auto&a, auto&b){return a.second>b.second;});
    for (auto&[k,v]: apps) f << "| " << k << " | " << v << " |\n";
    f << "\n## SNI Hostnames (top)\n| Hostname | Count |\n|---|---:|\n";
    std::vector<std::pair<std::string,uint64_t>> sni(stats_.sniCount.begin(), stats_.sniCount.end());
    std::sort(sni.begin(), sni.end(), [](auto&a, auto&b){return a.second>b.second;});
    for (size_t i=0;i<sni.size() && i<40;i++) f << "| " << sni[i].first << " | " << sni[i].second << " |\n";
    f << "\n## DNS Queries (top)\n| Domain | Count |\n|---|---:|\n";
    std::vector<std::pair<std::string,uint64_t>> dns(stats_.dnsCount.begin(), stats_.dnsCount.end());
    std::sort(dns.begin(), dns.end(), [](auto&a, auto&b){return a.second>b.second;});
    for (size_t i=0;i<dns.size() && i<30;i++) f << "| " << dns[i].first << " | " << dns[i].second << " |\n";
    f << "\n## DNS Response Codes\n| RCode | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.dnsRcodes) f << "| " << k << " | " << v << " |\n";
    f << "\n## DNS Query Types\n| Type | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.dnsQtypes) f << "| " << k << " | " << v << " |\n";
    f << "\n## Unknown Traffic by Reason\n| Reason | Packets |\n|---|---:|\n";
    for (auto&[k,v]: stats_.unknownReasons) f << "| " << k << " | " << v << " |\n";
    f << "\n## QUIC Versions\n| Version | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.quicVersions) f << "| " << k << " | " << v << " |\n";
    f << "\n## QUIC Packet Types\n| Type | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.quicTypes) f << "| " << k << " | " << v << " |\n";
    f << "\n## Local Discovery — ARP\n| Entry | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.arpEntries) f << "| " << k << " | " << v << " |\n";
    f << "\n## Local Discovery — mDNS\n| Service/Query | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.mdnsServices) f << "| " << k << " | " << v << " |\n";
    f << "\n## Local Discovery — SSDP\n| Method | Count |\n|---|---:|\n";
    for (auto&[k,v]: stats_.ssdpMethods) f << "| " << k << " | " << v << " |\n";
    f << "\n## Device Inventory\n| ID | MACs | IPs | Hostnames | Services | FirstTS | LastTS | Confidence |\n|---|---|---|---|---|---:|---:|---:|\n";
    for (auto&[k,d]: stats_.devices) {
        std::string macs, ips, hosts, svcs;
        for (auto&m: d.macs) { if(!macs.empty()) macs+=","; macs+=m; }
        for (auto&i: d.ips) { if(!ips.empty()) ips+=","; ips+=i; }
        for (auto&h: d.hostnames) { if(!hosts.empty()) hosts+=","; hosts+=h; }
        for (auto&s: d.services) { if(!svcs.empty()) svcs+=","; svcs+=s; }
        const char* conf = d.confidence>=2?"high":(d.confidence==1?"medium":"low");
        f << "| " << d.id << " | " << (macs.empty()?"-":macs) << " | " << (ips.empty()?"-":ips) << " | " << (hosts.empty()?"-":hosts)
           << " | " << (svcs.empty()?"-":svcs) << " | " << d.first_ts << " | " << d.last_ts << " | " << conf << " |\n";
    }
    f << "\n## Traffic Over Time (top buckets by packets)\n| Timestamp | Packets | Bytes | TCP | UDP | DNS | Known | Unknown | NewFlows |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n";
    std::vector<std::pair<uint32_t,TimeBucket>> tb(stats_.timeBuckets.begin(), stats_.timeBuckets.end());
    std::sort(tb.begin(), tb.end(), [](auto&a, auto&b){return a.second.pkts>b.second.pkts;});
    for (size_t i=0;i<tb.size() && i<15;i++) {
        auto&[t,b]=tb[i];
        f << "| " << t << " | " << b.pkts << " | " << b.bytes << " | " << b.tcp_pkts << " | " << b.udp_pkts
           << " | " << b.dns << " | " << b.known << " | " << b.unknown << " | " << b.newFlows << " |\n";
    }
    f << "\n## Security Observations\n";
    f << "- High-traffic devices (>50% of packets):\n";
    for (auto&[ip,c]: stats_.ipPackets) if (c * 2 > stats_.packets && stats_.packets>0) f << "  - " << ip << " (" << c << " packets)\n";
    if (stats_.dnsRcodes.count("NXDOMAIN") && stats_.dnsRcodes["NXDOMAIN"] > 10) f << "- Repeated DNS failures: " << stats_.dnsRcodes["NXDOMAIN"] << " NXDOMAIN responses\n";
    f << "- Unknown traffic: " << stats_.unknownPkts << " packets (" << (stats_.packets? (stats_.unknownPkts*100/stats_.packets):0) << "%)\n";
    f << "- High fan-out IPs (>100 distinct flows as src):\n";
    std::map<std::string,int> fanout;
    for (auto&[k,v]: stats_.flows) fanout[k.src_ip]++;
    for (auto&[ip,c]: fanout) if (c > 100) f << "  - " << ip << " (" << c << " flows)\n";
    f << "\n## Top Flows\n| Src | Sport | Dst | Dport | Proto | Fwd | Rev | FwdBytes | RevBytes | App |\n|---|---:|---|---:|---:|---:|---:|---:|---:|---|\n";
    std::vector<std::pair<FlowKey,FlowStats>> fl(stats_.flows.begin(), stats_.flows.end());
    std::sort(fl.begin(), fl.end(), [](auto&a, auto&b){return (a.second.fwd_bytes+a.second.rev_bytes)>(b.second.fwd_bytes+b.second.rev_bytes);});
    for (size_t i=0;i<fl.size() && i<20;i++) {
        auto&[k,v]=fl[i];
        f << "| " << k.src_ip << " | " << k.src_port << " | " << k.dst_ip << " | " << k.dst_port << " | " << (int)k.proto << " | "
           << v.fwd_pkts << " | " << v.rev_pkts << " | " << v.fwd_bytes << " | " << v.rev_bytes << " | " << (v.app.empty()?"Unknown":v.app) << " |\n";
    }
    f.close();
    std::cout << "Wrote " << path << "\n";
    return true;
}

bool OfflineAnalyzer::writeJson(const std::string& path) {
    std::ofstream f(path);
    f << "{\n";
    f << "  \"schema_version\": \"1.0\",\n";
    f << "  \"packets\": " << stats_.packets << ",\n";
    f << "  \"captured_bytes\": " << stats_.capturedBytes << ",\n";
    f << "  \"original_bytes\": " << stats_.origBytes << ",\n";
    f << "  \"tcp_packets\": " << stats_.tcp << ",\n";
    f << "  \"udp_packets\": " << stats_.udp << ",\n";
    f << "  \"dns_packets\": " << stats_.dns << ",\n";
    f << "  \"tls_packets\": " << stats_.tls << ",\n";
    f << "  \"quic_packets\": " << stats_.quic << ",\n";
    f << "  \"unique_ips\": " << stats_.ipPackets.size() << ",\n";
    f << "  \"flows\": " << stats_.flows.size() << ",\n";
    f << "  \"unknown_packets\": " << stats_.unknownPkts << ",\n";
    f << "  \"unknown_bytes\": " << stats_.unknownBytes << ",\n";

    // Top IPs
    f << "  \"top_ips\": [";
    std::vector<std::pair<std::string,uint64_t>> ips(stats_.ipPackets.begin(), stats_.ipPackets.end());
    std::sort(ips.begin(), ips.end(), [](auto&a, auto&b){return a.second>b.second;});
    bool first=true;
    for (size_t i=0;i<ips.size() && i<50;i++){ if(!first) f<<","; f<<"\n    {\"ip\":\""<<ips[i].first<<"\",\"packets\":"<<ips[i].second<<"}"; first=false; }
    if(!ips.empty()) f<<"\n  ";
    f << "],\n";

    // Applications
    f << "  \"applications\": [";
    std::vector<std::pair<std::string,uint64_t>> apps(stats_.appCount.begin(), stats_.appCount.end());
    std::sort(apps.begin(), apps.end(), [](auto&a, auto&b){return a.second>b.second;});
    first=true;
    for (auto&[k,v]: stats_.appCount){ if(!first) f<<","; f<<"\n    {\"name\":\""<<k<<"\",\"packets\":"<<v<<"}"; first=false; }
    if(!apps.empty()) f<<"\n  ";
    f << "],\n";

    // SNI
    f << "  \"sni\": [";
    first=true;
    for (auto&[k,v]: stats_.sniCount){ if(!first) f<<","; f<<"\n    {\"host\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.sniCount.empty()) f<<"\n  ";
    f << "],\n";

    // DNS queries
    f << "  \"dns_queries\": [";
    std::vector<std::pair<std::string,uint64_t>> dns(stats_.dnsCount.begin(), stats_.dnsCount.end());
    std::sort(dns.begin(), dns.end(), [](auto&a, auto&b){return a.second>b.second;});
    first=true;
    for (size_t i=0;i<dns.size() && i<50;i++){ if(!first) f<<","; f<<"\n    {\"domain\":\""<<dns[i].first<<"\",\"count\":"<<dns[i].second<<"}"; first=false; }
    if(!dns.empty()) f<<"\n  ";
    f << "],\n";

    // DNS rcodes
    f << "  \"dns_rcodes\": [";
    first=true;
    for (auto&[k,v]: stats_.dnsRcodes){ if(!first) f<<","; f<<"\n    {\"rcode\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.dnsRcodes.empty()) f<<"\n  ";
    f << "],\n";

    // DNS qtypes
    f << "  \"dns_qtypes\": [";
    first=true;
    for (auto&[k,v]: stats_.dnsQtypes){ if(!first) f<<","; f<<"\n    {\"type\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.dnsQtypes.empty()) f<<"\n  ";
    f << "],\n";

    // Unknown reasons
    f << "  \"unknown_reasons\": [";
    first=true;
    for (auto&[k,v]: stats_.unknownReasons){ if(!first) f<<","; f<<"\n    {\"reason\":\""<<k<<"\",\"packets\":"<<v<<"}"; first=false; }
    if(!stats_.unknownReasons.empty()) f<<"\n  ";
    f << "],\n";

    // QUIC versions
    f << "  \"quic_versions\": [";
    first=true;
    for (auto&[k,v]: stats_.quicVersions){ if(!first) f<<","; f<<"\n    {\"version\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.quicVersions.empty()) f<<"\n  ";
    f << "],\n";

    // QUIC types
    f << "  \"quic_types\": [";
    first=true;
    for (auto&[k,v]: stats_.quicTypes){ if(!first) f<<","; f<<"\n    {\"type\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.quicTypes.empty()) f<<"\n  ";
    f << "],\n";

    // ARP
    f << "  \"arp\": [";
    first=true;
    for (auto&[k,v]: stats_.arpEntries){ if(!first) f<<","; f<<"\n    {\"entry\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.arpEntries.empty()) f<<"\n  ";
    f << "],\n";

    // mDNS
    f << "  \"mdns\": [";
    first=true;
    for (auto&[k,v]: stats_.mdnsServices){ if(!first) f<<","; f<<"\n    {\"service\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.mdnsServices.empty()) f<<"\n  ";
    f << "],\n";

    // SSDP
    f << "  \"ssdp\": [";
    first=true;
    for (auto&[k,v]: stats_.ssdpMethods){ if(!first) f<<","; f<<"\n    {\"method\":\""<<k<<"\",\"count\":"<<v<<"}"; first=false; }
    if(!stats_.ssdpMethods.empty()) f<<"\n  ";
    f << "],\n";

    // Devices
    f << "  \"devices\": [";
    first=true;
    for (auto&[k,d]: stats_.devices){
        if(!first) f<<",";
        f<<"\n    {\"id\":\""<<d.id<<"\",\"macs\":[";
        bool mfirst=true; for(auto&m:d.macs){ if(!mfirst) f<<","; f<<"\""<<m<<"\""; mfirst=false; }
        f<<"],\"ips\":[";
        bool ifirst=true; for(auto&i:d.ips){ if(!ifirst) f<<","; f<<"\""<<i<<"\""; ifirst=false; }
        f<<"],\"hostnames\":[";
        bool hfirst=true; for(auto&h:d.hostnames){ if(!hfirst) f<<","; f<<"\""<<h<<"\""; hfirst=false; }
        f<<"],\"services\":[";
        bool sfirst=true; for(auto&s:d.services){ if(!sfirst) f<<","; f<<"\""<<s<<"\""; sfirst=false; }
        f<<"],\"first_ts\":"<<d.first_ts<<",\"last_ts\":"<<d.last_ts<<",\"confidence\":"<<d.confidence<<"}";
        first=false;
    }
    if(!stats_.devices.empty()) f<<"\n  ";
    f << "],\n";

    // Time buckets
    f << "  \"time_buckets\": [";
    first=true;
    for (auto&[t,b]: stats_.timeBuckets){
        if(!first) f<<",";
        f<<"\n    {\"ts\":"<<t<<",\"packets\":"<<b.pkts<<",\"bytes\":"<<b.bytes<<",\"tcp_packets\":"<<b.tcp_pkts<<",\"udp_packets\":"<<b.udp_pkts<<",\"dns\":"<<b.dns<<",\"known\":"<<b.known<<",\"unknown\":"<<b.unknown<<",\"new_flows\":"<<b.newFlows<<"}";
        first=false;
    }
    if(!stats_.timeBuckets.empty()) f<<"\n  ";
    f << "],\n";

    // Flows
    f << "  \"flows\": [";
    first=true;
    for (auto&[k,v]: stats_.flows){
        if(!first) f<<",";
        f<<"\n    {\"src_ip\":\""<<k.src_ip<<"\",\"src_port\":"<<k.src_port<<",\"dst_ip\":\""<<k.dst_ip<<"\",\"dst_port\":"<<k.dst_port<<",\"proto\":"<<(int)k.proto<<",\"fwd_packets\":"<<v.fwd_pkts<<",\"rev_packets\":"<<v.rev_pkts<<",\"fwd_bytes\":"<<v.fwd_bytes<<",\"rev_bytes\":"<<v.rev_bytes<<",\"app\":\""<<(v.app.empty()?"Unknown":v.app)<<"\"}";
        first=false;
    }
    if(!stats_.flows.empty()) f<<"\n  ";
    f << "]\n}\n";
    f.close();
    std::cout << "Wrote " << path << "\n";
    return true;
}