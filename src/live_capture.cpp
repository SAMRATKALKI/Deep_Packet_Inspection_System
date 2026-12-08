// Stage 6/7: Npcap live packet acquisition + single-threaded DPI processing.
//
// Isolated helper target, built only when the Npcap SDK is available.
// Reuses the EXISTING DPI building blocks (no second engine, no duplicated
// classification logic):
//   - PacketParser::parse            (src/packet_parser.cpp)
//   - SNIExtractor/HTTPHostExtractor/DNSExtractor + sniToAppType (sni_extractor.cpp/types.cpp)
//   - ConnectionTracker              (src/connection_tracker.cpp)
//   - RuleManager::shouldBlock       (src/rule_manager.cpp)
//
// Single-threaded only: no queues, no worker pools, no flow-affinity logic.
// Capture statistics are reported separately from DPI processing statistics.
//
// Build (with Npcap SDK):  cmake -S . -B build -DNPCAP_SDK_ROOT="C:/Program Files/Npcap SDK"
// Run:                     build/live_capture.exe [--block-app NAME] [--block-domain D] [--block-ip IP]

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#endif

#include <pcap.h>

#include <atomic>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "interface_selection.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "types.h"
#include "connection_tracker.h"
#include "rule_manager.h"

namespace {

constexpr int kSnaplen = 65535;          // explicit snapshot length
constexpr int kPromisc = 1;              // deliberate: promiscuous mode enabled
constexpr int kReadTimeoutMs = 1000;     // finite read timeout (responsive stop)

std::atomic<bool> g_stop{false};

void handleStopSignal(int) { g_stop.store(true); }

struct PcapCloser {
    void operator()(pcap_t* p) const { if (p != nullptr) pcap_close(p); }
};
using PcapHandle = std::unique_ptr<pcap_t, PcapCloser>;

void printAddress(const struct sockaddr* sa) {
    if (sa == nullptr) return;
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        const auto* b = reinterpret_cast<const unsigned char*>(&sin->sin_addr);
        std::printf("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        const auto* b = reinterpret_cast<const unsigned char*>(&sin6->sin6_addr);
        std::printf("[");
        for (int i = 0; i < 16; i += 2)
            std::printf("%s%02x%02x", (i == 0) ? "" : ":", b[i], b[i + 1]);
        std::printf("]");
    } else {
        std::printf("(address family %d)", static_cast<int>(sa->sa_family));
    }
}

// Map a textual app name to AppType using the existing mapping table.
bool appFromName(const std::string& name, DPI::AppType& out) {
    for (int i = 0; i < static_cast<int>(DPI::AppType::APP_COUNT); ++i) {
        auto a = static_cast<DPI::AppType>(i);
        if (DPI::appTypeToString(a) == name) { out = a; return true; }
    }
    return false;
}

} // namespace

// ============================================================================
// Diagnostic logging (enabled by --diag flag)
// ============================================================================
struct DiagConfig {
    bool enabled = false;
    bool verbose = false;
};

void diagLog(const DiagConfig& cfg, const char* fmt, ...) {
    if (!cfg.enabled) return;
    va_list args;
    va_start(args, fmt);
    std::vprintf(fmt, args);
    va_end(args);
}

int main(int argc, char** argv) {
    // ---- Optional rule configuration (reuses existing RuleManager) --------
    DPI::RuleManager rules;
    DiagConfig diag;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--block-ip" && i + 1 < argc) {
            rules.blockIP(argv[++i]);
        } else if (a == "--block-domain" && i + 1 < argc) {
            rules.blockDomain(argv[++i]);
        } else if (a == "--block-app" && i + 1 < argc) {
            DPI::AppType t;
            if (appFromName(argv[++i], t)) rules.blockApp(t);
            else std::fprintf(stderr, "[Rules] Unknown app: %s\n", argv[i]);
        } else if (a == "--diag") {
            diag.enabled = true;
        } else if (a == "--diag-verbose") {
            diag.enabled = true;
            diag.verbose = true;
        }
    }

    // ---- 1. Enumerate interfaces (Stage 4 logic) -------------------------
    pcap_if_t* alldevs = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::fprintf(stderr, "Error: pcap_findalldevs failed: %s\n",
                     (errbuf[0] != '\0') ? errbuf : "unknown error");
        return 1;
    }

    std::vector<dpi::InterfaceInfo> ifaces;
    int count = 0;
    for (pcap_if_t* dev = alldevs; dev != nullptr; dev = dev->next) {
        ++count;
        dpi::InterfaceInfo info;
        info.name = (dev->name != nullptr) ? dev->name : "";
        info.description = (dev->description != nullptr && dev->description[0] != '\0')
                               ? dev->description : "";
        info.loopback = (dev->flags & PCAP_IF_LOOPBACK) != 0;
        ifaces.push_back(info);

        std::printf("\nInterface #%d\n  Name:        %s\n  Description: %s\n  Loopback:    %s\n",
                    count, info.name.c_str(),
                    info.description.empty() ? "(none)" : info.description.c_str(),
                    info.loopback ? "yes" : "no");
        std::printf("  Addresses:\n");
        bool any = false;
        for (pcap_addr_t* ad = dev->addresses; ad != nullptr; ad = ad->next) {
            if (ad->addr != nullptr) { std::printf("    "); printAddress(ad->addr); std::printf("\n"); any = true; }
        }
        if (!any) std::printf("    (none)\n");
    }

    if (ifaces.empty()) {
        std::printf("\nNo network interfaces found. Nothing to capture.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    // ---- 2. Select interface (Stage 5 logic) -----------------------------
    std::printf("\nSelect an interface by number (1-%d): ", count);
    std::fflush(stdout);
    std::string input;
    if (!std::getline(std::cin, input)) {
        std::printf("\nError: no selection provided.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }
    dpi::SelectionResult sel = dpi::selectInterface(ifaces, input);
    pcap_freealldevs(alldevs);  // owned copies in sel remain valid
    if (!sel.ok) { std::fprintf(stderr, "Error: %s\n", sel.error.c_str()); return 1; }
    std::printf("\nSelected: %s\n  %s\n", sel.device.c_str(),
                sel.description.empty() ? "(no description)" : sel.description.c_str());

    // ---- 3. Open + validate link type ------------------------------------
    PcapHandle handle;
    errbuf[0] = '\0';
    pcap_t* opened = pcap_open_live(sel.device.c_str(), kSnaplen, kPromisc, kReadTimeoutMs, errbuf);
    if (opened == nullptr) {
        std::fprintf(stderr,
                     "Error: pcap_open_live failed for '%s': %s\n"
                     "  (check Npcap install, adapter availability, and permissions)\n",
                     sel.device.c_str(), (errbuf[0] != '\0') ? errbuf : "unknown error");
        return 1;
    }
    handle.reset(opened);

    int dlt = pcap_datalink(handle.get());
    if (dlt != DLT_EN10MB) {
        std::fprintf(stderr,
                     "Error: unsupported link-layer type %d on '%s'. Only Ethernet (DLT_EN10MB) is supported.\n",
                     dlt, sel.device.c_str());
        return 1;  // RAII closes handle
    }
    std::printf("Link type: Ethernet (DLT_EN10MB). Live DPI started. Press Ctrl+C to stop.\n\n");

    // ---- 4. DPI state (existing components) ------------------------------
    DPI::ConnectionTracker tracker(0);  // single-threaded: one tracker
    std::signal(SIGINT, handleStopSignal);

    // Capture statistics (Npcap) vs DPI statistics — kept separate.
    unsigned long long cap_packets = 0, cap_bytes = 0;
    unsigned long long dpi_parsed = 0, dpi_processed = 0;
    unsigned long long dpi_classified = 0, dpi_unknown = 0, dpi_dropped = 0;

    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;

    while (!g_stop.load()) {
        int rc = pcap_next_ex(handle.get(), &header, &data);
        if (rc == 0) continue;                 // read timeout
        if (rc == -1) { std::fprintf(stderr, "Error: pcap_next_ex: %s\n", pcap_geterr(handle.get())); break; }
        if (rc == -2) break;                   // loop terminated
        if (rc != 1 || header == nullptr || data == nullptr) continue;

        ++cap_packets;
        cap_bytes += header->caplen;

        // Copy into an owned buffer (RawPacket) — never retain libpcap pointer.
        PacketAnalyzer::RawPacket raw;
        raw.header.ts_sec = static_cast<uint32_t>(header->ts.tv_sec);
        raw.header.ts_usec = static_cast<uint32_t>(header->ts.tv_usec);
        raw.header.incl_len = header->caplen;   // captured length
        raw.header.orig_len = header->len;      // original (wire) length
        raw.data.assign(data, data + header->caplen);

        // --- Existing parser ---
        PacketAnalyzer::ParsedPacket parsed;
        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            std::printf("Packet #%llu  caplen=%u  PARSE_FAIL\n", cap_packets, header->caplen);
            continue;
        }
        ++dpi_parsed;

        diagLog(diag, "[DIAG] pkt#%llu parsed: eth_type=0x%04x has_ip=%d proto=%u tcp=%d udp=%d "
                   "src=%s:%u dst=%s:%u payload_len=%zu payload_ptr=%p\n",
                   cap_packets, parsed.ether_type, parsed.has_ip, parsed.protocol,
                   parsed.has_tcp, parsed.has_udp,
                   parsed.src_ip.c_str(), parsed.src_port,
                   parsed.dest_ip.c_str(), parsed.dest_port,
                   parsed.payload_length, (void*)parsed.payload_data);

        if (!parsed.has_ip || (!parsed.has_tcp && !parsed.has_udp)) {
            std::printf("Packet #%llu  caplen=%u  (non-IP/TCP/UDP, skipped)\n", cap_packets, header->caplen);
            continue;
        }
        ++dpi_processed;

        // --- Existing five-tuple + connection tracking ---
        auto parseIP = [](const std::string& ip) -> uint32_t {
            uint32_t r = 0; int o = 0, sh = 0;
            for (char c : ip) {
                if (c == '.') { r |= (o << sh); sh += 8; o = 0; }
                else if (c >= '0' && c <= '9') o = o * 10 + (c - '0');
            }
            return r | (o << sh);
        };
        DPI::FiveTuple tuple;
        tuple.src_ip = parseIP(parsed.src_ip);
        tuple.dst_ip = parseIP(parsed.dest_ip);
        tuple.src_port = parsed.src_port;
        tuple.dst_port = parsed.dest_port;
        tuple.protocol = parsed.protocol;

        DPI::Connection* conn = tracker.getOrCreateConnection(tuple);
        if (conn == nullptr) continue;
        tracker.updateConnection(conn, raw.data.size(), /*is_outbound=*/true);

        // --- Existing classification (only if not yet classified) ---
        if (conn->state != DPI::ConnectionState::CLASSIFIED &&
            parsed.payload_length > 0 && parsed.payload_data != nullptr) {
            const uint8_t* pl = parsed.payload_data;
            size_t pln = parsed.payload_length;
            if (parsed.has_tcp && parsed.dest_port == 443) {
                diagLog(diag, "[DIAG] pkt#%llu TLS attempt: dest_port=443 payload_len=%zu\n", cap_packets, pln);
                if (auto sni = DPI::SNIExtractor::extract(pl, pln)) {
                    tracker.classifyConnection(conn, DPI::sniToAppType(*sni), *sni);
                    diagLog(diag, "[DIAG] pkt#%llu SNI extracted: %s -> app=%s\n", cap_packets, sni->c_str(), DPI::appTypeToString(DPI::sniToAppType(*sni)).c_str());
                } else {
                    diagLog(diag, "[DIAG] pkt#%llu SNI extract returned nullopt\n", cap_packets);
                }
            } else if (parsed.has_tcp && parsed.dest_port == 80) {
                diagLog(diag, "[DIAG] pkt#%llu HTTP attempt: dest_port=80 payload_len=%zu tcp_flags=0x%02x\n", cap_packets, pln, parsed.tcp_flags);
                if (diag.verbose && pln > 0) {
                    // Print first 200 bytes of payload for debugging
                    size_t dump_len = std::min<size_t>(pln, 200);
                    std::printf("[DIAG] pkt#%llu HTTP payload (first %zu bytes):\n", cap_packets, dump_len);
                    for (size_t i = 0; i < dump_len; ++i) {
                        char c = (pl[i] >= 32 && pl[i] <= 126) ? (char)pl[i] : '.';
                        std::printf("%c", c);
                        if ((i + 1) % 80 == 0) std::printf("\n");
                    }
                    std::printf("\n");
                }
                bool isReq = DPI::HTTPHostExtractor::isHTTPRequest(pl, pln);
                diagLog(diag, "[DIAG] pkt#%llu isHTTPRequest=%d\n", cap_packets, isReq);
                if (auto host = DPI::HTTPHostExtractor::extract(pl, pln)) {
                    tracker.classifyConnection(conn, DPI::AppType::HTTP, *host);
                    diagLog(diag, "[DIAG] pkt#%llu Host extracted: %s -> app=HTTP\n", cap_packets, host->c_str());
                } else {
                    diagLog(diag, "[DIAG] pkt#%llu Host extract returned nullopt\n", cap_packets);
                }
            } else if (parsed.dest_port == 53 || parsed.src_port == 53) {
                diagLog(diag, "[DIAG] pkt#%llu DNS attempt: port=53 payload_len=%zu\n", cap_packets, pln);
                if (auto dom = DPI::DNSExtractor::extractQuery(pl, pln)) {
                    tracker.classifyConnection(conn, DPI::AppType::DNS, *dom);
                    diagLog(diag, "[DIAG] pkt#%llu DNS extracted: %s\n", cap_packets, dom->c_str());
                } else {
                    diagLog(diag, "[DIAG] pkt#%llu DNS extract returned nullopt\n", cap_packets);
                }
            }
        }

        DPI::AppType app = conn->app_type;
        if (app != DPI::AppType::UNKNOWN) ++dpi_classified; else ++dpi_unknown;

        // --- Existing rule processing ---
        const char* action = "FORWARD";
        if (conn->state == DPI::ConnectionState::BLOCKED) {
            action = "DROP(blocked-flow)";
            ++dpi_dropped;
        } else if (rules.shouldBlock(tuple.src_ip, tuple.dst_port, app, conn->sni).has_value()) {
            tracker.blockConnection(conn);
            action = "DROP(rule)";
            ++dpi_dropped;
        }

        std::printf("Packet #%llu  caplen=%u origlen=%u ts=%u.%06u  app=%s  %s\n",
                    cap_packets, header->caplen, header->len,
                    static_cast<unsigned>(header->ts.tv_sec),
                    static_cast<unsigned>(header->ts.tv_usec),
                    DPI::appTypeToString(app).c_str(), action);
    }

    // ---- 5. Capture statistics (Npcap) — separate from DPI ---------------
    struct pcap_stat stats;
    std::memset(&stats, 0, sizeof(stats));
    std::printf("\n--- Npcap capture statistics (NOT DPI) ---\n");
    if (pcap_stats(handle.get(), &stats) == 0) {
        std::printf("  ps_recv=%u  ps_drop=%u  ps_ifdrop=%u\n",
                    stats.ps_recv, stats.ps_drop, stats.ps_ifdrop);
    } else {
        std::printf("  (pcap_stats unavailable)\n");
    }
    std::printf("  captured packets=%llu  captured bytes=%llu\n", cap_packets, cap_bytes);

    // ---- 6. DPI processing statistics (separate) -------------------------
    std::printf("\n--- DPI processing statistics ---\n");
    std::printf("  parsed OK      = %llu\n", dpi_parsed);
    std::printf("  processed      = %llu\n", dpi_processed);
    std::printf("  classified     = %llu\n", dpi_classified);
    std::printf("  unknown        = %llu\n", dpi_unknown);
    std::printf("  dropped (rules)= %llu\n", dpi_dropped);
    std::printf("\nStopped cleanly. Capture handle closed by RAII.\n");
    return 0;  // handle closed here
}