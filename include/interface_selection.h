#ifndef DPI_INTERFACE_SELECTION_H
#define DPI_INTERFACE_SELECTION_H

// Stage 5: pure, Npcap-independent interface-selection logic.
// Kept header-only and free of pcap.h so it can be unit-tested without the
// Npcap SDK. list_interfaces.cpp builds the InterfaceInfo list from
// pcap_findalldevs() and calls selectInterface().

#include <cstddef>
#include <cstdlib>
#include <string>
#include <vector>

namespace dpi {

struct InterfaceInfo {
    std::string name;         // Npcap device identifier (pcap_if_t::name)
    std::string description;  // human-readable (may be empty)
    bool loopback = false;
};

struct SelectionResult {
    bool ok = false;
    int index = -1;           // 0-based index into the list, -1 if none
    std::string device;       // OWNED copy of the selected pcap_if_t::name
    std::string description;  // OWNED copy of the selected description
    std::string error;        // populated when ok == false
};

namespace detail {

inline std::string trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

} // namespace detail

// Select an interface by its 1-based displayed number.
// - Empty list            -> ok=false, error "No interfaces available".
// - Non-numeric / empty   -> ok=false, error "Invalid selection".
// - number < 1 or > count -> ok=false, error "Selection out of range".
// - valid                 -> ok=true, index/device/description populated.
// The device identifier is copied into owned storage (std::string), so it stays
// valid after the pcap_if_t list is freed with pcap_freealldevs().
inline SelectionResult selectInterface(const std::vector<InterfaceInfo>& ifaces,
                                       const std::string& input) {
    SelectionResult r;

    if (ifaces.empty()) {
        r.error = "No interfaces available";
        return r;
    }

    std::string s = detail::trim(input);
    if (s.empty()) {
        r.error = "Invalid selection";
        return r;
    }

    char* end = nullptr;
    long n = std::strtol(s.c_str(), &end, 10);
    if (end == s.c_str() || *end != '\0') {  // no digits, or trailing garbage
        r.error = "Invalid selection";
        return r;
    }

    if (n < 1 || n > static_cast<long>(ifaces.size())) {
        r.error = "Selection out of range";
        return r;
    }

    r.ok = true;
    r.index = static_cast<int>(n - 1);
    r.device = ifaces[r.index].name;         // owned copy of the device id
    r.description = ifaces[r.index].description;
    return r;
}

} // namespace dpi

#endif // DPI_INTERFACE_SELECTION_H