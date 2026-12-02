// Focused parser / memory-safety tests for the DPI engine.
// No external test framework: returns non-zero on any failure.
//
// Covers:
//  - Packets shorter than required headers (Ethernet/IPv4/TCP/UDP)
//  - Invalid IPv4 IHL and TCP data-offset
//  - QUIC payload where the implied record offset would be < 5 (underflow guard)
//  - Valid TCP/UDP packets (regression: parsing behavior unchanged)
//  - Valid TLS ClientHello SNI and HTTP Host extraction (regression)

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "pcap_reader.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "interface_selection.h"
#include "connection_tracker.h"
#include "rule_manager.h"

using namespace PacketAnalyzer;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++g_checks;                                                          \
        if (!(cond)) {                                                       \
            ++g_failures;                                                    \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);      \
        }                                                                    \
    } while (0)

namespace {

void putBE16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}
void putBE32(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v >> 24));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}

std::vector<uint8_t> ethHeader(uint16_t etherType = 0x0800) {
    std::vector<uint8_t> e;
    for (int i = 0; i < 12; ++i) e.push_back(0x00);  // dst+src MAC
    putBE16(e, etherType);
    return e;
}

// version_ihl: high nibble version(4), low nibble IHL in 32-bit words.
std::vector<uint8_t> ipv4Header(uint8_t version_ihl, uint8_t protocol,
                                uint32_t src, uint32_t dst) {
    std::vector<uint8_t> h;
    h.push_back(version_ihl);
    h.push_back(0x00);              // TOS
    putBE16(h, 20);                 // total length (header only here)
    putBE16(h, 0x0000);             // id
    putBE16(h, 0x0000);             // flags/frag
    h.push_back(64);                // TTL
    h.push_back(protocol);          // proto
    putBE16(h, 0x0000);             // checksum (ignored)
    putBE32(h, src);
    putBE32(h, dst);
    return h;
}

std::vector<uint8_t> tcpHeader(uint16_t sp, uint16_t dp, uint8_t dataOffNibble) {
    std::vector<uint8_t> t;
    putBE16(t, sp);
    putBE16(t, dp);
    putBE32(t, 1);                  // seq
    putBE32(t, 0);                  // ack
    t.push_back(static_cast<uint8_t>(dataOffNibble << 4));  // data offset
    t.push_back(0x18);              // flags PSH+ACK
    putBE16(t, 1024);               // window
    putBE16(t, 0);                  // checksum
    putBE16(t, 0);                  // urgent
    return t;
}

std::vector<uint8_t> udpHeader(uint16_t sp, uint16_t dp) {
    std::vector<uint8_t> u;
    putBE16(u, sp);
    putBE16(u, dp);
    putBE16(u, 8);                  // length
    putBE16(u, 0);                  // checksum
    return u;
}

RawPacket makeRaw(std::vector<uint8_t> bytes) {
    RawPacket r;
    r.header.ts_sec = 0;
    r.header.ts_usec = 0;
    r.header.incl_len = static_cast<uint32_t>(bytes.size());
    r.header.orig_len = static_cast<uint32_t>(bytes.size());
    r.data = std::move(bytes);
    return r;
}

std::vector<uint8_t> join(std::vector<uint8_t> a, const std::vector<uint8_t>& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// Build a minimal but valid TLS 1.2 ClientHello carrying SNI = host.
std::vector<uint8_t> tlsClientHello(const std::string& host) {
    std::vector<uint8_t> body;
    putBE16(body, 0x0303);                 // client version TLS 1.2
    for (int i = 0; i < 32; ++i) body.push_back(0x00);  // random
    body.push_back(0x00);                  // session id length
    putBE16(body, 0x0002);                 // cipher suites length
    putBE16(body, 0x002f);                 // one suite
    body.push_back(0x01);                  // compression methods length
    body.push_back(0x00);                  // null compression

    // SNI extension
    std::vector<uint8_t> sni;
    putBE16(sni, static_cast<uint16_t>(host.size() + 3));  // list length
    sni.push_back(0x00);                                   // name type host
    putBE16(sni, static_cast<uint16_t>(host.size()));      // name length
    sni.insert(sni.end(), host.begin(), host.end());

    std::vector<uint8_t> ext;
    putBE16(ext, 0x0000);                                   // ext type SNI
    putBE16(ext, static_cast<uint16_t>(sni.size()));        // ext length
    ext.insert(ext.end(), sni.begin(), sni.end());

    putBE16(body, static_cast<uint16_t>(ext.size()));       // extensions length
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<uint8_t> handshake;
    handshake.push_back(0x01);                              // ClientHello
    handshake.push_back(static_cast<uint8_t>(body.size() >> 16));
    handshake.push_back(static_cast<uint8_t>(body.size() >> 8));
    handshake.push_back(static_cast<uint8_t>(body.size() & 0xFF));
    handshake.insert(handshake.end(), body.begin(), body.end());

    std::vector<uint8_t> record;
    record.push_back(0x16);                                 // handshake
    putBE16(record, 0x0301);                                // version
    putBE16(record, static_cast<uint16_t>(handshake.size()));  // length
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

void testShortEthernet() {
    ParsedPacket p;
    RawPacket r = makeRaw({0x00, 0x01, 0x02});  // 3 bytes
    CHECK(PacketParser::parse(r, p) == false);
}

void testTruncatedIPv4() {
    ParsedPacket p;
    auto pkt = join(ethHeader(), std::vector<uint8_t>(10, 0x00));  // eth + 10
    RawPacket r = makeRaw(std::move(pkt));
    CHECK(PacketParser::parse(r, p) == false);
}

void testInvalidIHL() {
    ParsedPacket p;
    auto pkt = join(ethHeader(), ipv4Header(0x43, 6, 0x01020304u, 0x05060708u));  // IHL=3 (<5)
    RawPacket r = makeRaw(std::move(pkt));
    CHECK(PacketParser::parse(r, p) == false);
}

void testTruncatedTCP() {
    ParsedPacket p;
    auto pkt = join(ethHeader(), ipv4Header(0x45, 6, 1, 2));
    pkt = join(std::move(pkt), std::vector<uint8_t>(10, 0x00));  // only 10 TCP bytes
    RawPacket r = makeRaw(std::move(pkt));
    CHECK(PacketParser::parse(r, p) == false);
}

void testInvalidTCPDataOffset() {
    ParsedPacket p;
    auto pkt = join(ethHeader(), ipv4Header(0x45, 6, 1, 2));
    pkt = join(std::move(pkt), tcpHeader(1234, 80, 0x04));  // data offset 4 (<5)
    RawPacket r = makeRaw(std::move(pkt));
    CHECK(PacketParser::parse(r, p) == false);
}

void testTruncatedUDP() {
    ParsedPacket p;
    auto pkt = join(ethHeader(), ipv4Header(0x45, 17, 1, 2));
    pkt = join(std::move(pkt), std::vector<uint8_t>(4, 0x00));  // only 4 UDP bytes
    RawPacket r = makeRaw(std::move(pkt));
    CHECK(PacketParser::parse(r, p) == false);
}

void testValidTCP() {
    ParsedPacket p;
    std::vector<uint8_t> payload = {'H', 'E', 'L', 'L', 'O'};
    auto pkt = join(ethHeader(), ipv4Header(0x45, 6, 0x0A000001u, 0x0A000002u));
    pkt = join(std::move(pkt), tcpHeader(12345, 443, 0x05));
    pkt = join(std::move(pkt), payload);
    RawPacket r = makeRaw(std::move(pkt));

    CHECK(PacketParser::parse(r, p) == true);
    CHECK(p.has_ip == true);
    CHECK(p.has_tcp == true);
    CHECK(p.has_udp == false);
    CHECK(p.src_port == 12345);
    CHECK(p.dest_port == 443);
    CHECK(p.src_ip == "10.0.0.1");
    CHECK(p.dest_ip == "10.0.0.2");
    CHECK(p.payload_length == payload.size());
    CHECK(p.payload_data != nullptr);
    CHECK(p.payload_data[0] == 'H');
}

void testValidUDP() {
    ParsedPacket p;
    auto pkt = join(ethHeader(), ipv4Header(0x45, 17, 0x08080808u, 0x09090909u));
    pkt = join(std::move(pkt), udpHeader(5353, 53));
    pkt = join(std::move(pkt), std::vector<uint8_t>(4, 0xAA));
    RawPacket r = makeRaw(std::move(pkt));

    CHECK(PacketParser::parse(r, p) == true);
    CHECK(p.has_udp == true);
    CHECK(p.has_tcp == false);
    CHECK(p.src_port == 5353);
    CHECK(p.dest_port == 53);
}

void testQuicUnderflowGuard() {
    // First byte 0x01 at index 0 (< 5): old code computed payload + 0 - 5
    // (size_t underflow -> OOB). New code starts scanning at i = 5.
    std::vector<uint8_t> buf(64, 0x00);
    buf[0] = 0x01;
    auto sni = DPI::QUICSNIExtractor::extract(buf.data(), buf.size());
    CHECK(sni == std::nullopt);  // must not crash and must not find anything

    // A 0x01 at index 3 (still < 5) must also be skipped safely.
    std::vector<uint8_t> buf2(64, 0x00);
    buf2[3] = 0x01;
    auto sni2 = DPI::QUICSNIExtractor::extract(buf2.data(), buf2.size());
    CHECK(sni2 == std::nullopt);
}

void testValidTLS() {
    std::string host = "www.example.com";
    std::vector<uint8_t> payload = tlsClientHello(host);
    auto sni = DPI::SNIExtractor::extract(payload.data(), payload.size());
    CHECK(sni.has_value());
    if (sni) CHECK(*sni == host);
}

void testValidHTTP() {
    std::string req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    std::vector<uint8_t> payload(req.begin(), req.end());
    auto host = DPI::HTTPHostExtractor::extract(payload.data(), payload.size());
    CHECK(host.has_value());
    if (host) CHECK(*host == "example.com");
}

// ---- Link-layer (DLT) validation -----------------------------------------

void putLE16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
void putLE32(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

// Write a minimal little-endian PCAP file with the given DLT and one packet.
void writePcap(const std::string& path, uint32_t network,
               const std::vector<uint8_t>& pkt) {
    std::vector<uint8_t> h;
    putLE32(h, 0xa1b2c3d4u);  // magic
    putLE16(h, 2);            // version major
    putLE16(h, 4);            // version minor
    putLE32(h, 0);            // thiszone
    putLE32(h, 0);            // sigfigs
    putLE32(h, 65535);        // snaplen
    putLE32(h, network);      // DLT
    putLE32(h, 0);            // ts_sec
    putLE32(h, 0);            // ts_usec
    putLE32(h, static_cast<uint32_t>(pkt.size()));  // incl_len
    putLE32(h, static_cast<uint32_t>(pkt.size()));  // orig_len
    h.insert(h.end(), pkt.begin(), pkt.end());

    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(h.data()), h.size());
}

void testLinkTypeSupport() {
    CHECK(PacketParser::isSupportedLinkType(DLT::EN10MB) == true);
    CHECK(PacketParser::isSupportedLinkType(DLT::NULL_) == false);
    CHECK(PacketParser::isSupportedLinkType(DLT::RAW) == false);
    CHECK(PacketParser::isSupportedLinkType(DLT::SLL) == false);
    CHECK(PacketParser::isSupportedLinkType(DLT::RADIOTAP) == false);
    CHECK(PacketParser::isSupportedLinkType(999) == false);  // unknown/invalid
}

void testLinkTypeToString() {
    CHECK(PacketParser::linkTypeToString(DLT::EN10MB).find("Ethernet") != std::string::npos);
    CHECK(PacketParser::linkTypeToString(DLT::RAW).find("Raw IP") != std::string::npos);
    CHECK(PacketParser::linkTypeToString(999).find("Unknown") != std::string::npos);
}

void testPcapDltMetadataEthernet() {
    // Valid Ethernet TCP packet.
    std::vector<uint8_t> payload = {'H', 'I'};
    auto pkt = join(ethHeader(), ipv4Header(0x45, 6, 0x0A000001u, 0x0A000002u));
    pkt = join(std::move(pkt), tcpHeader(1111, 80, 0x05));
    pkt = join(std::move(pkt), payload);

    const std::string path = "test_eth_dlt.pcap";
    writePcap(path, DLT::EN10MB, pkt);

    PcapReader reader;
    CHECK(reader.open(path) == true);
    CHECK(reader.getGlobalHeader().network == DLT::EN10MB);
    CHECK(PacketParser::isSupportedLinkType(reader.getGlobalHeader().network) == true);

    RawPacket r;
    ParsedPacket p;
    CHECK(reader.readNextPacket(r) == true);
    CHECK(PacketParser::parse(r, p) == true);
    CHECK(p.has_tcp == true);
    reader.close();
    std::remove(path.c_str());
}

void testPcapDltMetadataUnsupported() {
    // Same bytes, but DLT = Linux cooked (113): must be rejected by the gate
    // before any Ethernet parsing, and never interpreted as Ethernet.
    std::vector<uint8_t> pkt(20, 0x00);
    const std::string path = "test_sll_dlt.pcap";
    writePcap(path, DLT::SLL, pkt);

    PcapReader reader;
    CHECK(reader.open(path) == true);
    CHECK(reader.getGlobalHeader().network == DLT::SLL);
    CHECK(PacketParser::isSupportedLinkType(reader.getGlobalHeader().network) == false);
    reader.close();
    std::remove(path.c_str());
}

void testPcapInvalidDltMetadata() {
    // DLT = 0 (NULL) is valid metadata but unsupported here.
    const std::string path = "test_null_dlt.pcap";
    writePcap(path, 0, std::vector<uint8_t>(4, 0x00));
    PcapReader reader;
    CHECK(reader.open(path) == true);
    CHECK(PacketParser::isSupportedLinkType(reader.getGlobalHeader().network) == false);
    reader.close();
    std::remove(path.c_str());
}

// ---- Interface selection (Stage 5, Npcap-independent) --------------------

static std::vector<dpi::InterfaceInfo> makeIfaces() {
    return {
        {"\\Device\\NPF_{AAA}", "Ethernet", false},
        {"\\Device\\NPF_{BBB}", "Wi-Fi", false},
        {"\\Device\\NPF_Loopback", "", true},  // missing description on purpose
    };
}

void testSelectMultiple() {
    auto ifaces = makeIfaces();
    auto r = dpi::selectInterface(ifaces, "2");
    CHECK(r.ok == true);
    CHECK(r.index == 1);
    CHECK(r.device == "\\Device\\NPF_{BBB}");
    CHECK(r.description == "Wi-Fi");
}

void testSelectSingle() {
    std::vector<dpi::InterfaceInfo> one = {{"\\Device\\NPF_X", "Only", false}};
    auto r = dpi::selectInterface(one, "1");
    CHECK(r.ok == true);
    CHECK(r.index == 0);
    CHECK(r.device == "\\Device\\NPF_X");
}

void testSelectNone() {
    std::vector<dpi::InterfaceInfo> none;
    auto r = dpi::selectInterface(none, "1");
    CHECK(r.ok == false);
    CHECK(r.error == "No interfaces available");
}

void testSelectZero() {
    auto ifaces = makeIfaces();
    auto r = dpi::selectInterface(ifaces, "0");
    CHECK(r.ok == false);
    CHECK(r.error == "Selection out of range");
}

void testSelectNegative() {
    auto ifaces = makeIfaces();
    auto r = dpi::selectInterface(ifaces, "-1");
    CHECK(r.ok == false);
    CHECK(r.error == "Selection out of range");
}

void testSelectOutOfRange() {
    auto ifaces = makeIfaces();
    auto r = dpi::selectInterface(ifaces, "4");  // only 3 interfaces
    CHECK(r.ok == false);
    CHECK(r.error == "Selection out of range");
}

void testSelectNonNumeric() {
    auto ifaces = makeIfaces();
    CHECK(dpi::selectInterface(ifaces, "abc").error == "Invalid selection");
    CHECK(dpi::selectInterface(ifaces, "2x").error == "Invalid selection");
    CHECK(dpi::selectInterface(ifaces, "").error == "Invalid selection");
}

void testSelectMissingDescriptionPreserved() {
    auto ifaces = makeIfaces();
    auto r = dpi::selectInterface(ifaces, "3");  // loopback, empty description
    CHECK(r.ok == true);
    CHECK(r.device == "\\Device\\NPF_Loopback");
    CHECK(r.description.empty() == true);
}

void testDeviceIdentifierSurvivesListFree() {
    auto ifaces = makeIfaces();
    auto r = dpi::selectInterface(ifaces, "1");
    CHECK(r.ok == true);
    std::string expected = r.device;
    ifaces.clear();  // simulate pcap_freealldevs(): source list gone
    CHECK(r.device == expected);          // owned copy still valid
    CHECK(r.device == "\\Device\\NPF_{AAA}");
}

// ---- Live DPI per-packet path (Stage 7) ----------------------------------
// Exercises the exact sequence live_capture.cpp runs per packet, reusing the
// real components: PacketParser -> ConnectionTracker -> SNIExtractor/
// sniToAppType -> RuleManager. (Npcap itself is not exercised here.)

static DPI::FiveTuple tupleFrom(const ParsedPacket& p) {
    auto parseIP = [](const std::string& ip) -> uint32_t {
        uint32_t r = 0; int o = 0, sh = 0;
        for (char c : ip) {
            if (c == '.') { r |= (o << sh); sh += 8; o = 0; }
            else if (c >= '0' && c <= '9') o = o * 10 + (c - '0');
        }
        return r | (o << sh);
    };
    DPI::FiveTuple t;
    t.src_ip = parseIP(p.src_ip);
    t.dst_ip = parseIP(p.dest_ip);
    t.src_port = p.src_port;
    t.dst_port = p.dest_port;
    t.protocol = p.protocol;
    return t;
}

static void classify(DPI::ConnectionTracker& tr, DPI::Connection* conn,
                     const ParsedPacket& p) {
    if (conn->state == DPI::ConnectionState::CLASSIFIED) return;
    if (p.payload_length == 0 || p.payload_data == nullptr) return;
    const uint8_t* pl = p.payload_data;
    size_t n = p.payload_length;
    if (p.has_tcp && p.dest_port == 443) {
        if (auto s = DPI::SNIExtractor::extract(pl, n))
            tr.classifyConnection(conn, DPI::sniToAppType(*s), *s);
    } else if (p.has_tcp && p.dest_port == 80) {
        if (auto h = DPI::HTTPHostExtractor::extract(pl, n))
            tr.classifyConnection(conn, DPI::sniToAppType(*h), *h);
    }
}

void testLiveDpiPipelineClassifyAndBlock() {
    // Ethernet/IPv4/TCP(443)/TLS ClientHello with SNI www.youtube.com
    auto pkt = join(ethHeader(), ipv4Header(0x45, 6, 0x0A000001u, 0x0A000002u));
    pkt = join(std::move(pkt), tcpHeader(40000, 443, 0x05));
    pkt = join(std::move(pkt), tlsClientHello("www.youtube.com"));
    RawPacket r = makeRaw(std::move(pkt));

    ParsedPacket p;
    CHECK(PacketParser::parse(r, p) == true);
    CHECK(p.has_tcp && p.dest_port == 443);

    DPI::ConnectionTracker tr(0);
    DPI::FiveTuple t = tupleFrom(p);
    DPI::Connection* conn = tr.getOrCreateConnection(t);
    CHECK(conn != nullptr);
    classify(tr, conn, p);
    CHECK(conn->app_type == DPI::AppType::YOUTUBE);
    CHECK(conn->sni == "www.youtube.com");

    DPI::RuleManager rules;
    rules.blockApp(DPI::AppType::YOUTUBE);
    auto br = rules.shouldBlock(t.src_ip, t.dst_port, conn->app_type, conn->sni);
    CHECK(br.has_value());  // blocked by existing rule logic
}

void testLiveDpiPipelineNoRuleForwards() {
    auto pkt = join(ethHeader(), ipv4Header(0x45, 6, 0x0A000001u, 0x0A000002u));
    pkt = join(std::move(pkt), tcpHeader(40001, 443, 0x05));
    pkt = join(std::move(pkt), tlsClientHello("example.com"));
    RawPacket r = makeRaw(std::move(pkt));

    ParsedPacket p;
    CHECK(PacketParser::parse(r, p) == true);

    DPI::ConnectionTracker tr(0);
    DPI::FiveTuple t = tupleFrom(p);
    DPI::Connection* conn = tr.getOrCreateConnection(t);
    classify(tr, conn, p);
    CHECK(conn->app_type != DPI::AppType::UNKNOWN);

    DPI::RuleManager rules;  // no rules
    CHECK(rules.shouldBlock(t.src_ip, t.dst_port, conn->app_type, conn->sni) == std::nullopt);
}

} // namespace

int main() {
    testShortEthernet();
    testTruncatedIPv4();
    testInvalidIHL();
    testTruncatedTCP();
    testInvalidTCPDataOffset();
    testTruncatedUDP();
    testValidTCP();
    testValidUDP();
    testQuicUnderflowGuard();
    testValidTLS();
    testValidHTTP();
    testLinkTypeSupport();
    testLinkTypeToString();
    testPcapDltMetadataEthernet();
    testPcapDltMetadataUnsupported();
    testPcapInvalidDltMetadata();
    testSelectMultiple();
    testSelectSingle();
    testSelectNone();
    testSelectZero();
    testSelectNegative();
    testSelectOutOfRange();
    testSelectNonNumeric();
    testSelectMissingDescriptionPreserved();
    testDeviceIdentifierSurvivesListFree();
    testLiveDpiPipelineClassifyAndBlock();
    testLiveDpiPipelineNoRuleForwards();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("TESTS FAILED\n");
    return 1;
}