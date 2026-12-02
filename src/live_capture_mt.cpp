// Stage 8: Multithreaded Npcap live DPI (capture thread -> flow dispatcher ->
// bounded worker queues -> DPI workers). Single-threaded live_capture.cpp is
// left intact.
//
// Reuses EXISTING DPI components (no duplicated parser/classifier/tracker/rule
// logic): PacketParser::parse, SNIExtractor/HTTPHostExtractor/DNSExtractor +
// sniToAppType, ConnectionTracker (one per worker), RuleManager (shared).
//
// Flow affinity: packets are dispatched by a BIDIRECTIONAL-canonical 5-tuple
// hash, so both directions of a connection reach the SAME worker (the existing
// dpi_mt two-stage LB does NOT guarantee this).
//
// Build (with Npcap SDK): cmake -S . -B build -DNPCAP_SDK_ROOT="C:/Users/samra/Npcap SDK"
// Run:                    build/live_capture_mt.exe [--workers N] [--block-app NAME] ...

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#endif

#include <pcap.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "interface_selection.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "types.h"
#include "connection_tracker.h"
#include "rule_manager.h"

namespace {

constexpr int kSnaplen = 65535;
constexpr int kPromisc = 1;
constexpr int kReadTimeoutMs = 1000;   // finite: capture loop can observe stop
constexpr size_t kQueueCapacity = 10000;

std::atomic<bool> g_stop{false};
void handleStopSignal(int) { g_stop.store(true); }

struct PcapCloser { void operator()(pcap_t* p) const { if (p) pcap_close(p); } };
using PcapHandle = std::unique_ptr<pcap_t, PcapCloser>;

// ---- Bounded, thread-safe, drain-on-close queue --------------------------
template <class T>
class BoundedQueue {
public:
    explicit BoundedQueue(size_t cap) : cap_(cap) {}
    bool push(T v) {
        std::unique_lock<std::mutex> lk(m_);
        notFull_.wait(lk, [&] { return q_.size() < cap_ || closed_; });
        if (closed_) return false;
        q_.push_back(std::move(v));
        notEmpty_.notify_one();
        return true;
    }
    // Returns nullopt only when closed AND empty (i.e., fully drained).
    std::optional<T> pop() {
        std::unique_lock<std::mutex> lk(m_);
        notEmpty_.wait(lk, [&] { return !q_.empty() || closed_; });
        if (q_.empty()) return std::nullopt;
        T v = std::move(q_.front());
        q_.pop_front();
        notFull_.notify_one();
        return v;
    }
    void close() {
        std::lock_guard<std::mutex> lk(m_);
        closed_ = true;
        notEmpty_.notify_all();
        notFull_.notify_all();
    }
private:
    std::mutex m_;
    std::condition_variable notEmpty_, notFull_;
    std::deque<T> q_;
    size_t cap_;
    bool closed_ = false;
};

// ---- Bidirectional-canonical 5-tuple (both directions -> same worker) -----
DPI::FiveTuple canonical(const DPI::FiveTuple& t) {
    DPI::FiveTuple r = t.reverse();
    auto less = [](const DPI::FiveTuple& a, const DPI::FiveTuple& b) {
        if (a.src_ip != b.src_ip) return a.src_ip < b.src_ip;
        if (a.dst_ip != b.dst_ip) return a.dst_ip < b.dst_ip;
        if (a.src_port != b.src_port) return a.src_port < b.src_port;
        return a.dst_port < b.dst_port;
    };
    return less(t, r) ? t : r;
}

uint32_t parseIP(const std::string& ip) {
    uint32_t r = 0; int o = 0, sh = 0;
    for (char c : ip) {
        if (c == '.') { r |= (o << sh); sh += 8; o = 0; }
        else if (c >= '0' && c <= '9') o = o * 10 + (c - '0');
    }
    return r | (o << sh);
}

bool appFromName(const std::string& name, DPI::AppType& out) {
    for (int i = 0; i < static_cast<int>(DPI::AppType::APP_COUNT); ++i) {
        auto a = static_cast<DPI::AppType>(i);
        if (DPI::appTypeToString(a) == name) { out = a; return true; }
    }
    return false;
}

void printAddress(const struct sockaddr* sa) {
    if (!sa) return;
    if (sa->sa_family == AF_INET) {
        const auto* s = reinterpret_cast<const sockaddr_in*>(sa);
        const auto* b = reinterpret_cast<const unsigned char*>(&s->sin_addr);
        std::printf("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    } else if (sa->sa_family == AF_INET6) {
        std::printf("[ipv6]");
    }
}

// ---- Shared statistics (atomics) -----------------------------------------
struct Stats {
    std::atomic<unsigned long long> captured{0}, bytes{0};
    std::atomic<unsigned long long> parsed{0}, processed{0};
    std::atomic<unsigned long long> classified{0}, unknown{0}, dropped{0};
};
Stats g_stats;

// ---- Worker: process packets from its own queue --------------------------
void workerMain(int id, BoundedQueue<DPI::PacketJob>* q, DPI::RuleManager* rules) {
    DPI::ConnectionTracker tracker(id);  // per-worker, no sharing
    while (auto job = q->pop()) {        // drains remaining on close, then exits
        DPI::PacketJob& pj = *job;
        PacketAnalyzer::RawPacket raw;
        raw.header.ts_sec = pj.ts_sec;
        raw.header.ts_usec = pj.ts_usec;
        raw.header.incl_len = (uint32_t)pj.data.size();
        raw.header.orig_len = (uint32_t)pj.data.size();
        raw.data = pj.data;
        PacketAnalyzer::ParsedPacket parsed;
        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            continue;  // parse fail: not counted as parsed
        }
        g_stats.parsed++;

        if (!parsed.has_ip || (!parsed.has_tcp && !parsed.has_udp)) continue;
        g_stats.processed++;

        DPI::FiveTuple t = pj.tuple;
        DPI::Connection* conn = tracker.getOrCreateConnection(t);
        if (!conn) continue;
        tracker.updateConnection(conn, pj.data.size(), true);

        if (conn->state != DPI::ConnectionState::CLASSIFIED &&
            parsed.payload_length > 0 && parsed.payload_data) {
            const uint8_t* pl = parsed.payload_data;
            size_t n = parsed.payload_length;
            if (parsed.has_tcp && parsed.dest_port == 443) {
                if (auto s = DPI::SNIExtractor::extract(pl, n))
                    tracker.classifyConnection(conn, DPI::sniToAppType(*s), *s);
            } else if (parsed.has_tcp && parsed.dest_port == 80) {
                if (auto h = DPI::HTTPHostExtractor::extract(pl, n))
                    tracker.classifyConnection(conn, DPI::sniToAppType(*h), *h);
            } else if (parsed.dest_port == 53 || parsed.src_port == 53) {
                if (auto d = DPI::DNSExtractor::extractQuery(pl, n))
                    tracker.classifyConnection(conn, DPI::AppType::DNS, *d);
            }
        }

        DPI::AppType app = conn->app_type;
        if (app != DPI::AppType::UNKNOWN) g_stats.classified++; else g_stats.unknown++;

        const char* action = "FORWARD";
        if (conn->state == DPI::ConnectionState::BLOCKED) {
            action = "DROP(blocked-flow)"; g_stats.dropped++;
        } else if (rules->shouldBlock(t.src_ip, t.dst_port, app, conn->sni).has_value()) {
            tracker.blockConnection(conn);
            action = "DROP(rule)"; g_stats.dropped++;
        }
        std::printf("[W%d] #%llu app=%s %s\n", id,
                    (unsigned long long)g_stats.processed.load(),
                    DPI::appTypeToString(app).c_str(), action);
    }
}

} // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);  // line-buffered live output
    int num_workers = 4;
    DPI::RuleManager rules;  // shared, thread-safe
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--workers" && i + 1 < argc) num_workers = std::max(1, std::atoi(argv[++i]));
        else if (a == "--block-ip" && i + 1 < argc) rules.blockIP(argv[++i]);
        else if (a == "--block-domain" && i + 1 < argc) rules.blockDomain(argv[++i]);
        else if (a == "--block-app" && i + 1 < argc) {
            DPI::AppType t;
            if (appFromName(argv[++i], t)) rules.blockApp(t);
            else std::fprintf(stderr, "[Rules] Unknown app: %s\n", argv[i]);
        }
    }

    // ---- Enumerate + select (Stage 4/5) ----
    pcap_if_t* alldevs = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE]; errbuf[0] = '\0';
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::fprintf(stderr, "Error: pcap_findalldevs: %s\n",
                     errbuf[0] ? errbuf : "unknown"); return 1;
    }
    std::vector<dpi::InterfaceInfo> ifaces;
    int count = 0;
    for (pcap_if_t* d = alldevs; d; d = d->next) {
        ++count;
        dpi::InterfaceInfo info;
        info.name = d->name ? d->name : "";
        info.description = (d->description && d->description[0]) ? d->description : "";
        info.loopback = (d->flags & PCAP_IF_LOOPBACK) != 0;
        ifaces.push_back(info);
        std::printf("\nInterface #%d\n  Name: %s\n  Description: %s\n  Loopback: %s\n",
                    count, info.name.c_str(),
                    info.description.empty() ? "(none)" : info.description.c_str(),
                    info.loopback ? "yes" : "no");
        std::printf("  Addresses:\n");
        bool any = false;
        for (pcap_addr_t* ad = d->addresses; ad; ad = ad->next)
            if (ad->addr) { std::printf("    "); printAddress(ad->addr); std::printf("\n"); any = true; }
        if (!any) std::printf("    (none)\n");
    }
    if (ifaces.empty()) { std::printf("\nNo interfaces found.\n"); pcap_freealldevs(alldevs); return 1; }

    std::printf("\nSelect an interface by number (1-%d): ", count);
    std::fflush(stdout);
    std::string input;
    if (!std::getline(std::cin, input)) { pcap_freealldevs(alldevs); return 1; }
    dpi::SelectionResult sel = dpi::selectInterface(ifaces, input);
    pcap_freealldevs(alldevs);
    if (!sel.ok) { std::fprintf(stderr, "Error: %s\n", sel.error.c_str()); return 1; }
    std::printf("\nSelected: %s\n", sel.device.c_str());

    // ---- Open + DLT validate ----
    PcapHandle handle;
    errbuf[0] = '\0';
    pcap_t* opened = pcap_open_live(sel.device.c_str(), kSnaplen, kPromisc, kReadTimeoutMs, errbuf);
    if (!opened) {
        std::fprintf(stderr, "Error: pcap_open_live '%s': %s\n",
                     sel.device.c_str(), errbuf[0] ? errbuf : "unknown"); return 1;
    }
    handle.reset(opened);
    int dlt = pcap_datalink(handle.get());
    if (dlt != DLT_EN10MB) {
        std::fprintf(stderr, "Error: unsupported link type %d (Ethernet only).\n", dlt); return 1;
    }
    std::printf("Link: Ethernet. %d workers. Live MT DPI. Ctrl+C to stop.\n\n", num_workers);

    // ---- Start workers + queues ----
    std::vector<std::unique_ptr<BoundedQueue<DPI::PacketJob>>> queues;
    std::vector<std::thread> workers;
    for (int i = 0; i < num_workers; ++i) {
        queues.push_back(std::make_unique<BoundedQueue<DPI::PacketJob>>(kQueueCapacity));
        workers.emplace_back(workerMain, i, queues.back().get(), &rules);
    }

    std::signal(SIGINT, handleStopSignal);

    // ---- Capture thread (main): acquire -> own -> dispatch ----
    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    while (!g_stop.load()) {
        int rc = pcap_next_ex(handle.get(), &header, &data);
        if (rc == 0) continue;
        if (rc == -1) { std::fprintf(stderr, "Error: pcap_next_ex: %s\n", pcap_geterr(handle.get())); break; }
        if (rc == -2) break;
        if (rc != 1 || !header || !data) continue;

        g_stats.captured++;
        g_stats.bytes += header->caplen;

        DPI::PacketJob pj;
        pj.packet_id = (uint32_t)g_stats.captured.load();
        pj.data.assign(data, data + header->caplen);   // owned copy
        pj.ts_sec = (uint32_t)header->ts.tv_sec;
        pj.ts_usec = (uint32_t)header->ts.tv_usec;

        PacketAnalyzer::RawPacket raw;
        raw.header.ts_sec = (uint32_t)header->ts.tv_sec;
        raw.header.ts_usec = (uint32_t)header->ts.tv_usec;
        raw.header.incl_len = header->caplen;
        raw.header.orig_len = header->len;
        raw.data.assign(data, data + header->caplen);
        pj.data = raw.data;  // owned copy shared with RawPacket

        PacketAnalyzer::ParsedPacket parsed;
        if (PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            pj.tuple.src_ip = parseIP(parsed.src_ip);
            pj.tuple.dst_ip = parseIP(parsed.dest_ip);
            pj.tuple.src_port = parsed.src_port;
            pj.tuple.dst_port = parsed.dest_port;
            pj.tuple.protocol = parsed.protocol;
        } else {
            pj.tuple.protocol = 0;  // unparsed -> worker will re-parse/fail
        }

        size_t idx = (size_t)(DPI::FiveTupleHash{}(canonical(pj.tuple)) % num_workers);
        queues[idx]->push(std::move(pj));  // blocks if full (backpressure, no drop)
    }

    // ---- Shutdown: drain queues, then join (no fixed sleep, no loss) ----
    for (auto& q : queues) q->close();
    for (auto& w : workers) if (w.joinable()) w.join();

    // ---- Capture stats (Npcap) ----
    struct pcap_stat ps; std::memset(&ps, 0, sizeof(ps));
    std::printf("\n--- Npcap capture statistics (NOT DPI) ---\n");
    if (pcap_stats(handle.get(), &ps) == 0)
        std::printf("  ps_recv=%u ps_drop=%u ps_ifdrop=%u\n", ps.ps_recv, ps.ps_drop, ps.ps_ifdrop);
    std::printf("  captured=%llu bytes=%llu\n",
                g_stats.captured.load(), g_stats.bytes.load());

    // ---- DPI stats ----
    std::printf("\n--- DPI processing statistics (MT) ---\n");
    std::printf("  parsed=%llu processed=%llu classified=%llu unknown=%llu dropped=%llu\n",
                g_stats.parsed.load(), g_stats.processed.load(), g_stats.classified.load(),
                g_stats.unknown.load(), g_stats.dropped.load());
    std::printf("\nStopped cleanly. Handle closed by RAII.\n");
    return 0;  // handle closed here
}