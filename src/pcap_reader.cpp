#include "pcap_reader.h"
#include <iostream>
#include <cstring>

namespace PacketAnalyzer {

// Magic numbers for classic PCAP files.
// The magic is read as a native uint32; the value tells us both the byte
// order of the file and the timestamp resolution.
constexpr uint32_t PCAP_MAGIC_US_NATIVE  = 0xa1b2c3d4;  // little-endian, microseconds
constexpr uint32_t PCAP_MAGIC_US_SWAPPED = 0xd4c3b2a1;  // big-endian,    microseconds
constexpr uint32_t PCAP_MAGIC_NS_NATIVE  = 0xa1b2cd34;  // little-endian, nanoseconds
constexpr uint32_t PCAP_MAGIC_NS_SWAPPED = 0x34cdb2a1;  // big-endian,    nanoseconds

// PCAPNG uses a completely different container format (Section Header Block).
constexpr uint32_t PCAPNG_MAGIC = 0x0a0d0d0a;

PcapReader::~PcapReader() {
    close();
}

bool PcapReader::open(const std::string& filename) {
    // Close any previously opened file
    close();
    
    // Open in binary mode - this is crucial for reading raw bytes
    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) {
        std::cerr << "Error: Could not open file: " << filename << std::endl;
        return false;
    }
    
    // Read the global header (first 24 bytes of the file)
    file_.read(reinterpret_cast<char*>(&global_header_), sizeof(PcapGlobalHeader));
    if (file_.gcount() != static_cast<std::streamsize>(sizeof(PcapGlobalHeader))) {
        std::cerr << "Error: Could not read PCAP global header (truncated file)"
                  << std::endl;
        close();
        return false;
    }
    
    // Check the magic number to determine byte order and timestamp resolution.
    // 0xa1b2cd34 is ambiguous: it is used by BOTH standard nanosecond PCAP
    // (16-byte packet header) and the legacy Kuznetsov "modified" PCAP
    // (24-byte packet header, microsecond timestamps). Disambiguate below.
    const uint32_t magic = global_header_.magic_number;
    bool ambiguous_ns = false;
    if (magic == PCAPNG_MAGIC) {
        std::cerr << "Error: Input is a PCAPNG file (magic 0x" << std::hex
                  << magic << std::dec
                  << "). PCAPNG is not supported; convert to classic PCAP first."
                  << std::endl;
        close();
        return false;
    } else if (magic == PCAP_MAGIC_US_NATIVE) {
        needs_byte_swap_ = false;
        nanosecond_resolution_ = false;
    } else if (magic == PCAP_MAGIC_US_SWAPPED) {
        needs_byte_swap_ = true;
        nanosecond_resolution_ = false;
    } else if (magic == PCAP_MAGIC_NS_NATIVE) {
        needs_byte_swap_ = false;
        nanosecond_resolution_ = true;
        ambiguous_ns = true;
    } else if (magic == PCAP_MAGIC_NS_SWAPPED) {
        needs_byte_swap_ = true;
        nanosecond_resolution_ = true;
        ambiguous_ns = true;
    } else {
        std::cerr << "Error: Invalid PCAP magic number: 0x" << std::hex << magic
                  << std::dec << std::endl;
        close();
        return false;
    }
    
    // Swap the remaining header fields into host byte order when needed.
    if (needs_byte_swap_) {
        global_header_.version_major = maybeSwap16(global_header_.version_major);
        global_header_.version_minor = maybeSwap16(global_header_.version_minor);
        global_header_.thiszone = static_cast<int32_t>(maybeSwap32(
            static_cast<uint32_t>(global_header_.thiszone)));
        global_header_.sigfigs = maybeSwap32(global_header_.sigfigs);
        global_header_.snaplen = maybeSwap32(global_header_.snaplen);
        global_header_.network = maybeSwap32(global_header_.network);
    }
    
    // Validate the PCAP version (classic PCAP is 2.x).
    if (global_header_.version_major != 2) {
        std::cerr << "Error: Unsupported PCAP version "
                  << global_header_.version_major << "."
                  << global_header_.version_minor << " (expected 2.x)"
                  << std::endl;
        close();
        return false;
    }

    // Disambiguate the nanosecond magic (standard ns PCAP vs modified PCAP).
    if (ambiguous_ns) {
        packet_header_size_ = detectPacketHeaderSize();
        if (packet_header_size_ != static_cast<uint16_t>(sizeof(PcapPacketHeader))) {
            // 24-byte header => legacy "modified" format, microsecond timestamps.
            modified_format_ = true;
            nanosecond_resolution_ = false;
        }
    }

    // Normalise the magic to the native (little-endian) representation for the
    // detected resolution so any output written from this header is a valid,
    // consistent classic PCAP file regardless of the input byte order.
    global_header_.magic_number = nanosecond_resolution_ ? PCAP_MAGIC_NS_NATIVE
                                                         : PCAP_MAGIC_US_NATIVE;

    std::cout << "Opened PCAP file: " << filename << std::endl;
    std::cout << "  Version: " << global_header_.version_major << "."
              << global_header_.version_minor << std::endl;
    std::cout << "  Snaplen: " << global_header_.snaplen << " bytes" << std::endl;
    if (modified_format_) {
        std::cout << "  Format: modified PCAP (Kuznetsov), 24-byte packet header"
                  << std::endl;
    }
    std::cout << "  Resolution: " << (nanosecond_resolution_ ? "nanoseconds" : "microseconds")
              << std::endl;
    std::cout << "  Byte order: " << (needs_byte_swap_ ? "big-endian (swapped)" : "little-endian")
              << std::endl;
    std::cout << "  Link type: " << global_header_.network
              << (global_header_.network == 1 ? " (Ethernet)" : "") << std::endl;

    return true;
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    needs_byte_swap_ = false;
    nanosecond_resolution_ = false;
    modified_format_ = false;
    packet_header_size_ = sizeof(PcapPacketHeader);
}

bool PcapReader::readNextPacket(RawPacket& packet) {
    if (!file_.is_open()) {
        return false;
    }

    // Read the per-packet header. Standard/µs/ns PCAP uses 16 bytes; the
    // legacy "modified" format uses 24 bytes (extra ifindex/protocol/type).
    const std::streamsize hdr_size = packet_header_size_;
    file_.read(reinterpret_cast<char*>(&packet.header), sizeof(PcapPacketHeader));
    if (file_.gcount() != static_cast<std::streamsize>(sizeof(PcapPacketHeader))) {
        // Clean end of file (0 bytes read) or a truncated trailing header.
        if (file_.gcount() != 0) {
            std::cerr << "Error: Truncated packet header at end of file" << std::endl;
        }
        return false;
    }
    if (hdr_size > static_cast<std::streamsize>(sizeof(PcapPacketHeader))) {
        // Discard the extra modified-format fields.
        char extra[8];
        file_.read(extra, hdr_size - sizeof(PcapPacketHeader));
        if (file_.gcount() != hdr_size - sizeof(PcapPacketHeader)) {
            std::cerr << "Error: Truncated packet header at end of file" << std::endl;
            return false;
        }
    }
    
    // Swap bytes if needed
    if (needs_byte_swap_) {
        packet.header.ts_sec = maybeSwap32(packet.header.ts_sec);
        packet.header.ts_usec = maybeSwap32(packet.header.ts_usec);
        packet.header.incl_len = maybeSwap32(packet.header.incl_len);
        packet.header.orig_len = maybeSwap32(packet.header.orig_len);
    }
    
    // Sanity check on packet length. A snaplen of 0 means "no limit" in some
    // writers, so only enforce it when it is non-zero. A generous absolute
    // cap guards against corrupt lengths causing huge allocations.
    constexpr uint32_t kMaxPacketBytes = 64u * 1024u * 1024u;  // 64 MiB
    const uint32_t snaplen = global_header_.snaplen;
    if (packet.header.incl_len > kMaxPacketBytes ||
        (snaplen != 0 && packet.header.incl_len > snaplen)) {
        std::cerr << "Error: Invalid packet length: " << packet.header.incl_len
                  << std::endl;
        return false;
    }
    
    // Read the packet data
    packet.data.resize(packet.header.incl_len);
    if (packet.header.incl_len > 0) {
        file_.read(reinterpret_cast<char*>(packet.data.data()), packet.header.incl_len);
        if (file_.gcount() != static_cast<std::streamsize>(packet.header.incl_len)) {
            std::cerr << "Error: Could not read packet data (truncated file)"
                      << std::endl;
            return false;
        }
    }
    
    return true;
}

uint16_t PcapReader::maybeSwap16(uint16_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
}

uint32_t PcapReader::maybeSwap32(uint32_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF000000) >> 24) |
           ((value & 0x00FF0000) >> 8)  |
           ((value & 0x0000FF00) << 8)  |
           ((value & 0x000000FF) << 24);
}

uint32_t PcapReader::read32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return maybeSwap32(v);
}

uint16_t PcapReader::detectPacketHeaderSize() {
    const std::streamoff start = file_.tellg();  // first packet offset (24)

    file_.seekg(0, std::ios::end);
    const std::streamoff end = file_.tellg();

    const uint32_t maxLen = global_header_.snaplen != 0 ? global_header_.snaplen : 262144u;
    const auto kStd = static_cast<uint16_t>(sizeof(PcapPacketHeader));  // 16
    const uint16_t kMod = kStd + 8;                                     // 24

    auto validChain = [&](uint16_t hdrSize) -> bool {
        file_.seekg(start);
        uint8_t hdr[24];
        file_.read(reinterpret_cast<char*>(hdr), hdrSize);
        if (file_.gcount() != hdrSize) return false;
        const uint32_t incl = read32(hdr + 8);
        if (incl == 0 || incl > maxLen) return false;
        const std::streamoff next = start + static_cast<std::streamoff>(hdrSize) +
                                    static_cast<std::streamoff>(incl);
        if (next + static_cast<std::streamoff>(kStd) > end) {
            return next == end;  // exactly one trailing packet
        }
        file_.seekg(next);
        uint8_t hdr2[16];
        file_.read(reinterpret_cast<char*>(hdr2), kStd);
        if (file_.gcount() != kStd) return false;
        const uint32_t incl2 = read32(hdr2 + 8);
        return incl2 != 0 && incl2 <= maxLen;
    };

    uint16_t result = kStd;
    if (validChain(kStd)) {
        result = kStd;
    } else if (validChain(kMod)) {
        result = kMod;
    }

    file_.clear();
    file_.seekg(start);
    return result;
}

} // namespace PacketAnalyzer
