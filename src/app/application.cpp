#include "keydot/application.h"
#include "keydot/pe_scanner.h"
#include "keydot/wasm_scanner.h"
#ifdef KEYDOT_HAS_ELF
#include "keydot/elf_scanner.h"
#endif
#include "common/utils.h"
#include "common/timer.h"
#include <iostream>
#include <fstream>

int Application::run(int argc, char* argv[]) {
    if (!parse_arguments(argc, argv)) {
        return 1;
    }
    if (m_show_help) return 0;
    
    // Apply configuration
    set_debug_enabled(m_config.debug);
    set_timer_enabled(m_config.timers);
    if (is_debug_enabled()) DBG("[CFG] Debug logging enabled");
    if (is_timer_enabled()) DBG("[CFG] Timer logging enabled");
    
    Timer total_timer("Total execution");
    return process_file();
}

void Application::print_usage() const {
    std::cerr
        << "KeyDot - Blazingly Fast, Static Godot Engine Encryption Key Extractor\n"
        << "Supported inputs: 64-bit Windows PE"
#ifdef KEYDOT_HAS_ELF
        << ", Linux ELF"
#endif
        << ", and WebAssembly files.\n\n"
        << "Usage:\n"
        << "  keydot [options] <path-to-executable-or-wasm>\n\n"
        << "Options:\n"
        << "  -d, --debug       Enable detailed debug logging\n"
        << "  -t, --timers      Show execution time for each stage\n"
        << "  -h, --help        Show this help message and exit\n\n"
        << "Examples:\n"
        << "  keydot game.x86_64        Extract key/version from a Linux game\n"
        << "  keydot -d game.wasm       Debug extraction from a Godot WASM file\n"
        << std::endl;
}

bool Application::parse_arguments(int argc, char* argv[]) {
  // Loop through all arguments, skipping the program name at index 0
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (arg == "--debug" || arg == "-d") {
            m_config.debug = true;
        } else if (arg == "--timers" || arg == "-t") {
            m_config.timers = true;
        } else if (arg == "--help" || arg == "-h") {
            print_usage();
            m_show_help = true;
            return true;
        } else if (arg.rfind("--", 0) == 0) {
            std::cerr << "Error: Unknown option '" << arg << "'" << std::endl;
            print_usage();
            return false; // Signal error
        } else if (m_config.file_path.empty()) {
            // This is the first non-option argument, treat it as the file path
            m_config.file_path = arg;
        } else {
            // We already have a file path, so this is an unexpected extra argument
            std::cerr << "Error: Unexpected extra argument '" << arg << "'" << std::endl;
            print_usage();
            return false; // Signal error
        }
    }

    // After parsing, check if a file path was provided.
    // This handles the case where the user provides options but no file.
    if (m_config.file_path.empty()) {
        std::cerr << "Error: No input file specified." << std::endl;
        print_usage();
        return false; // Signal error
    }

    // If we get here, all arguments were valid.
    return true;
}

bool Application::is_wasm_file(const std::string& path) const {
    if (path.size() >= 5 && path.substr(path.size() - 5) == ".wasm") return true;
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    char magic[4];
    f.read(magic, 4);
    return f.gcount() == 4 && magic[0] == '\0' && magic[1] == 'a' && magic[2] == 's' && magic[3] == 'm';
}

bool Application::is_elf_file(const std::string& path) const {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    unsigned char magic[4]{};
    f.read(reinterpret_cast<char*>(magic), sizeof(magic));
    return f.gcount() == static_cast<std::streamsize>(sizeof(magic)) &&
           magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F';
}

int Application::process_file() const {
    if (is_wasm_file(m_config.file_path)) {
        return scan_wasm_file(m_config.file_path);
    }
#ifdef KEYDOT_HAS_ELF
    if (is_elf_file(m_config.file_path)) {
        return scan_elf_file(m_config.file_path);
    }
#endif
    return scan_pe_file(m_config.file_path);
}
