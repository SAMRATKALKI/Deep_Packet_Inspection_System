#include "offline_analyzer.h"
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc < 3 || std::string(argv[1]) != "analyze") {
        std::cerr << "Usage: dpi_offline_analyzer analyze <input.pcap> --output <directory>\n";
        return 2;
    }

    PacketAnalyzer::AnalyzerConfig cfg;
    cfg.input = argv[2];

    for (int i = 3; i < argc; ++i) {
        const std::string arg = argv[i];

        if (arg == "--output" && i + 1 < argc) {
            cfg.outdir = argv[++i];
        } else if (arg == "--format" && i + 1 < argc) {
            const std::string format = argv[++i];
            cfg.md = format.find("md") != std::string::npos;
            cfg.json = format.find("json") != std::string::npos;
        } else {
            std::cerr << "Invalid or incomplete argument: " << arg << "\n";
            return 2;
        }
    }

    if (cfg.input.empty() || (!cfg.md && !cfg.json)) {
        std::cerr << "Input and at least one output format are required.\n";
        return 2;
    }

    PacketAnalyzer::OfflineAnalyzer analyzer(cfg);
    return analyzer.run() ? 0 : 1;
}
