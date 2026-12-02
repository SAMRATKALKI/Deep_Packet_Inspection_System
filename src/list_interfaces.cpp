// Stage 4/5: Npcap network interface enumeration + selection (no capture).
//
// Isolated helper target. It does NOT touch the DPI parser or processing
// engines and is only built when the Npcap SDK is available (see CMakeLists).
//
// Build (with Npcap SDK):  cmake -S . -B build -DNPCAP_SDK_ROOT="C:/Program Files/Npcap SDK"
// Run:                     build/list_interfaces.exe
//
// Stage 5: the user selects an interface by its displayed number. The selected
// Npcap device identifier (pcap_if_t::name) is copied into owned storage and
// reported for the next (live-capture) stage. No packets are captured here.

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#endif

#include <pcap.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#include "interface_selection.h"

static void printAddress(const struct sockaddr* sa) {
    if (sa == nullptr) return;

    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        const auto* b = reinterpret_cast<const unsigned char*>(&sin->sin_addr);
        std::printf("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        const auto* b = reinterpret_cast<const unsigned char*>(&sin6->sin6_addr);
        std::printf("[");
        for (int i = 0; i < 16; i += 2) {
            std::printf("%s%02x%02x", (i == 0) ? "" : ":", b[i], b[i + 1]);
        }
        std::printf("]");
    } else {
        std::printf("(address family %d)", static_cast<int>(sa->sa_family));
    }
}

int main() {
    pcap_if_t* alldevs = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::fprintf(stderr,
                     "Error: pcap_findalldevs failed: %s\n",
                     (errbuf[0] != '\0') ? errbuf : "unknown error");
        return 1;
    }

    // Build an owned list of interface records (copies name/description) so the
    // selection survives pcap_freealldevs() below.
    std::vector<dpi::InterfaceInfo> ifaces;
    int count = 0;
    for (pcap_if_t* dev = alldevs; dev != nullptr; dev = dev->next) {
        ++count;
        dpi::InterfaceInfo info;
        info.name = (dev->name != nullptr) ? dev->name : "";
        info.description =
            (dev->description != nullptr && dev->description[0] != '\0')
                ? dev->description
                : "";
        info.loopback = (dev->flags & PCAP_IF_LOOPBACK) != 0;
        ifaces.push_back(std::move(info));

        std::printf("\nInterface #%d\n", count);
        std::printf("  Name:        %s\n",
                    (dev->name != nullptr) ? dev->name : "(null)");
        std::printf("  Description: %s\n",
                    (dev->description != nullptr && dev->description[0] != '\0')
                        ? dev->description
                        : "(none)");
        std::printf("  Loopback:    %s\n", info.loopback ? "yes" : "no");

        std::printf("  Addresses:\n");
        bool any = false;
        for (pcap_addr_t* addr = dev->addresses; addr != nullptr; addr = addr->next) {
            if (addr->addr != nullptr) {
                std::printf("    ");
                printAddress(addr->addr);
                std::printf("\n");
                any = true;
            }
        }
        if (!any) std::printf("    (none)\n");
    }

    if (ifaces.empty()) {
        std::printf("\nNo network interfaces found. Nothing to select.\n");
        pcap_freealldevs(alldevs);
        return 0;
    }

    std::printf("\nSelect an interface by number (1-%d): ", count);
    std::fflush(stdout);

    std::string input;
    if (!std::getline(std::cin, input)) {
        std::printf("\nError: no selection provided.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    dpi::SelectionResult sel = dpi::selectInterface(ifaces, input);

    // Free enumeration resources now; the selection holds owned copies.
    pcap_freealldevs(alldevs);

    if (!sel.ok) {
        std::fprintf(stderr, "Error: %s\n", sel.error.c_str());
        return 1;
    }

    std::printf("\nSelected interface #%d\n", sel.index + 1);
    std::printf("  Device identifier (pcap_if_t::name): %s\n", sel.device.c_str());
    std::printf("  Description: %s\n",
                sel.description.empty() ? "(none)" : sel.description.c_str());
    std::printf("\nReady for live capture (device identifier retained). "
                "No packets were captured.\n");
    return 0;
}