cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Source files
set(SOURCES
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Header files location
include_directories(${CMAKE_SOURCE_DIR}/include)

# Create the executable
add_executable(packet_analyzer ${SOURCES})

# For macOS, we might need to link against system libraries later
if(APPLE)
    # Add any macOS-specific settings here
endif()

# ---------------------------------------------------------------------------
# Offline DPI engine (portable, no Npcap). Builds on Windows (MinGW) and
# Linux (GCC), including Ubuntu ARM64.
# ---------------------------------------------------------------------------
add_executable(dpi_engine
    src/dpi_mt.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/offline_analyzer.cpp
    src/dns_extractor.cpp
    src/quic_extractor.cpp
    src/discovery_extractor.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
)
target_include_directories(dpi_engine PRIVATE ${CMAKE_SOURCE_DIR}/include)
find_package(Threads REQUIRED)
target_link_libraries(dpi_engine PRIVATE Threads::Threads)
set_target_properties(dpi_engine PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)


# Build with:  cmake -S . -B build && cmake --build build
# Run with:    ctest --test-dir build --output-on-failure
# ---------------------------------------------------------------------------
enable_testing()

add_executable(dpi_tests
    tests/test_parser.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
)

target_include_directories(dpi_tests PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME dpi_tests COMMAND dpi_tests)

# ---------------------------------------------------------------------------
# Stage 4: Npcap interface enumeration (enumeration only, no capture).
# Optional and isolated: built only when the Npcap SDK is found. The offline
# PCAP targets above are unaffected when Npcap is absent.
#
# Point CMake at the SDK if it is not auto-detected:
#   cmake -S . -B build -DNPCAP_SDK_ROOT="C:/Program Files/Npcap SDK"
# ---------------------------------------------------------------------------
set(NPCAP_SDK_ROOT "" CACHE PATH "Path to the Npcap SDK (contains include/ and Lib/)")

find_path(NPCAP_INCLUDE_DIR
    NAMES pcap.h
    HINTS "${NPCAP_SDK_ROOT}/include" "C:/Program Files/Npcap SDK/include")

find_library(NPCAP_LIBRARY
    NAMES wpcap
    HINTS "${NPCAP_SDK_ROOT}/Lib/x64" "${NPCAP_SDK_ROOT}/Lib"
          "C:/Program Files/Npcap SDK/Lib/x64" "C:/Program Files/Npcap SDK/Lib")

find_package(Threads REQUIRED)

# Standalone offline PCAP analyzer used by the FastAPI backend (Linux production target).
# Generates JSON and Markdown reports without Npcap or live-capture dependencies.
add_executable(dpi_offline_analyzer
    src/offline_main.cpp
    src/offline_analyzer.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/dns_extractor.cpp
    src/quic_extractor.cpp
    src/discovery_extractor.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

target_include_directories(dpi_offline_analyzer PRIVATE
    ${CMAKE_SOURCE_DIR}/include
)

target_link_libraries(dpi_offline_analyzer PRIVATE Threads::Threads)


if(NPCAP_INCLUDE_DIR AND NPCAP_LIBRARY)
    add_executable(list_interfaces src/list_interfaces.cpp)
    target_include_directories(list_interfaces PRIVATE ${NPCAP_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(list_interfaces PRIVATE ${NPCAP_LIBRARY} ws2_32)

    # Stage 6/7: live packet acquisition + single-threaded DPI (capture only,
    # reuses existing parser/classification/connection/rule components).
    add_executable(live_capture
        src/live_capture.cpp
        src/packet_parser.cpp
        src/sni_extractor.cpp
        src/types.cpp
        src/connection_tracker.cpp
        src/rule_manager.cpp
    )
    target_include_directories(live_capture PRIVATE ${NPCAP_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(live_capture PRIVATE ${NPCAP_LIBRARY} ws2_32)

    # Stage 8: multithreaded live DPI (capture thread -> flow dispatcher ->
    # bounded worker queues -> DPI workers). Single-threaded live_capture is
    # left intact; this is a separate target.
    add_executable(live_capture_mt
        src/live_capture_mt.cpp
        src/packet_parser.cpp
        src/sni_extractor.cpp
        src/types.cpp
        src/connection_tracker.cpp
        src/rule_manager.cpp
    )
    target_include_directories(live_capture_mt PRIVATE ${NPCAP_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(live_capture_mt PRIVATE ${NPCAP_LIBRARY} ws2_32 Threads::Threads)

    message(STATUS "Npcap SDK found -> building 'list_interfaces', 'live_capture' and 'live_capture_mt' targets")
else()
    message(STATUS
        "Npcap SDK not found -> skipping 'list_interfaces'/'live_capture' targets. "
        "Offline PCAP build is unaffected. "
        "Install the Npcap SDK and set -DNPCAP_SDK_ROOT=... to enable enumeration/capture.")
endif()
