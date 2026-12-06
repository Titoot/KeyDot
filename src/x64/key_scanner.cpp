#include "x64/key_scanner.h"
#include "common/timer.h"
#include "common/utils.h"
#include "x64/godot_secure.h"
#include "x64/patterns.h"

#include <iostream>
#include <iomanip>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <algorithm>
#include <cctype>
#include <sstream>
#include <memory>

namespace {
// Extract a bounded C-string view from [start, end).
// Returns a view from start to the first '\0' or end if no '\0' found.
inline std::string_view bounded_cstr_view(const char* start, const char* end) {
    const char* nul = std::find(start, end, '\0');
    return std::string_view(start, static_cast<size_t>(nul - start));
}

// Parse version substring "v<digits...>" from a string_view.
// Returns only the version part (without the 'v'), up to whitespace/end.
inline std::optional<std::string> parse_version_from_view(std::string_view s) {
    size_t pos = s.find('v');
    while (pos != std::string_view::npos) {
        if (pos + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[pos + 1]))) {
            size_t end = s.find_first_of(" \t", pos);
            const size_t start = pos + 1;
            const size_t count = (end == std::string_view::npos ? s.size() : end) - start;
            return std::string(s.substr(start, count));
        }
        pos = s.find('v', pos + 1);
    }
    return std::nullopt;
}

std::optional<std::string> find_godot_version(const Image& pe) {
    Timer timer("find_godot_version");

    const Section* rdata = pe.rodata_section();
    if (!rdata) {
        DBG("[GodotVer] read-only data section not found");
        return std::nullopt;
    }

    const uint8_t* base = pe.get_raw_data().data();
    const char* seg_begin = reinterpret_cast<const char*>(base + rdata->file_offset);
    const char* seg_end   = seg_begin + rdata->file_size;

    static const std::string needle = "Godot Engine";
    static const BytePattern pattern(needle);

    DBG("[GodotVer] Scanning .rdata for '", needle, "' (", rdata->file_size, " bytes)");

    const char* pos = seg_begin;
    size_t occ_idx = 0;
    
    // Prefer these patterns in order of preference
    std::optional<std::string> best_version;
    
    while (true) {
        const char* it = pattern.find(pos, seg_end);
        if (it == seg_end) break; // no more matches
        ++occ_idx;

        std::string_view full_sv = bounded_cstr_view(it, seg_end);
        std::string full_str(full_sv); // For display
        DBG("[GodotVer] Occurrence ", occ_idx, ": ", full_str);

        // Skip strings that are clearly not version strings
        if (full_sv.find("contributors") != std::string_view::npos ||
            full_sv.find("running with") != std::string_view::npos ||
            full_sv.find("UPnP") != std::string_view::npos ||
            full_sv.find("/") != std::string_view::npos) {
            DBG("[GodotVer]   Skipping - not a version string");
            pos = it + needle.size();
            continue;
        }

        // Try to parse version from this occurrence
        std::optional<std::string> version;
        
        // Pattern 1: Look for 'v' prefix (e.g., "v4.4.1.stable.mono.custom_build")
        if (auto ver = parse_version_from_view(full_sv)) {
            version = ver;
            DBG("[GodotVer]   Parsed version (with v): ", *version);
        }
        // Pattern 2: Look for version without 'v' but followed by apostrophe (e.g., "3.6.stable's")
        else {
            // Skip "Godot Engine"
            size_t engine_len = needle.size();
            if (full_sv.size() > engine_len) {
                std::string_view after_engine = full_sv.substr(engine_len);
                
                // Skip whitespace
                size_t start = 0;
                while (start < after_engine.size() && 
                       (after_engine[start] == ' ' || after_engine[start] == '\t')) {
                    start++;
                }
                
                if (start < after_engine.size()) {
                    // Look for version pattern: digit.digit[...]
                    size_t version_start = start;
                    size_t version_end = start;
                    
                    // Find the start (first digit)
                    while (version_start < after_engine.size() && 
                           !std::isdigit(static_cast<unsigned char>(after_engine[version_start]))) {
                        version_start++;
                    }
                    
                    if (version_start < after_engine.size()) {
                        version_end = version_start;
                        
                        // Extract version: digits, dots, and letters
                        while (version_end < after_engine.size()) {
                            char c = after_engine[version_end];
                            if (std::isdigit(static_cast<unsigned char>(c)) || 
                                c == '.' || 
                                std::isalpha(static_cast<unsigned char>(c))) {
                                version_end++;
                            } else {
                                break;
                            }
                        }
                        
                        if (version_end > version_start) {
                            std::string candidate(after_engine.substr(version_start, 
                                                                      version_end - version_start));
                            
                            // Validate: must contain at least one dot
                            if (candidate.find('.') != std::string::npos) {
                                version = candidate;
                                DBG("[GodotVer]   Parsed version (without v): ", *version);
                            }
                        }
                    }
                }
            }
        }
        
        // If we found a version, check if it's a "preferred" pattern
        if (version) {
            // Prefer versions with 'v' prefix (these are usually the main engine version)
            if (full_sv.find(" v") != std::string_view::npos || 
                full_sv.find("(With Godot Secure)") != std::string_view::npos) {
                DBG("[GodotVer]   Found preferred version: ", *version);
                return version; // Return immediately for preferred patterns
            }
            
            // Otherwise store it as a fallback
            if (!best_version) {
                best_version = version;
            }
        }
        
        pos = it + needle.size();
    }
    
    // Return the best fallback version if we found one
    if (best_version) {
        DBG("[GodotVer] Returning fallback version: ", *best_version);
        return best_version;
    }
    
    DBG("[GodotVer] No occurrence contained a version pattern");
    return std::nullopt;
}

// Prints the Godot-Secure section of the report. Returns false if the effective key
// could not be recovered (the 32-byte key above then won't decrypt anything).
bool print_godot_secure(const GodotSecureInfo& gs) {
    auto line = [](const char* label) -> std::ostream& {
        return std::cout << std::left << std::setw(17) << label << ": ";
    };
    auto magic = [](uint32_t m) {
        std::ostringstream ss;
        ss << magic_to_string(m) << " (0x" << std::hex << std::uppercase << std::setw(8)
           << std::setfill('0') << m << ")";
        return ss.str();
    };

    line("Godot-Secure") << "detected" << std::endl;
    if (gs.pack_magic) line("Pack magic") << magic(*gs.pack_magic) << std::endl;
    if (gs.encrypted_magic) line("Encrypted magic") << magic(*gs.encrypted_magic) << std::endl;
    if (!gs.effective_key) {
        line("Effective key") << "not recovered - the 32-byte key above is the project key, "
                                 "which this build mixes with a security token before use" << std::endl;
        return false;
    }
    line("Token VA") << "0x" << std::hex << std::uppercase << gs.token_va << std::dec << std::nouppercase << std::endl;
    line("Token (hex)") << hex_string(std::span<const uint8_t>(*gs.token)) << std::endl;
    line("Key formula") << "effective[i] = " << gs.formula << std::endl;
    line("Cipher") << gs.cipher << "-CFB" << std::endl;
    line("Effective key") << hex_string(std::span<const uint8_t>(*gs.effective_key)) << std::endl;
    return true;
}

// Prints the Godot-Secure part of the report for `key`; returns the exit code (0, or 5 if
// this is a Godot-Secure build whose effective key couldn't be recovered).
int report_godot_secure(const Image& image, uint64_t pack_site_va, const std::vector<uint8_t>& key) {
    const auto secure = analyze_godot_secure(image, pack_site_va,
                                             std::span<const uint8_t, 32>(key.data(), 32));
    return (secure.detected() && !print_godot_secure(secure)) ? 5 : 0;
}

// Last resort when no anchor leads to the key: an unstripped binary's script_encryption_key.
std::optional<int> scan_key_symbol(const Image& image) {
    const auto va = image.find_symbol("script_encryption_key", 32);
    if (!va) return std::nullopt;
    const auto blob = image.read_va(*va, 32);
    if (!blob) return std::nullopt;
    std::cout << std::left << std::setw(17) << "Source" << ": symbol table (script_encryption_key)" << std::endl;
    std::cout << std::left << std::setw(17) << "Blob VA" << ": 0x" << std::hex << std::uppercase << *va
              << std::dec << std::nouppercase << std::endl;
    std::cout << std::left << std::setw(17) << "32-byte (hex)" << ": " << hex_string(*blob) << std::endl;
    return report_godot_secure(image, 0, *blob);
}

}

int scan_x64_image(const Image& image) {
    const Section* text = image.code_section();
    const Section* rdata = image.rodata_section();
    if (!text || !rdata) {
        std::cerr << "Error: Required code and read-only data sections not found." << std::endl;
        return 3;
    }
    DBG("[SECT] code '", text->name, "' RVA=0x", std::hex, text->virtual_address, " size=0x", text->virtual_size, std::dec);
    DBG("[SECT] rodata '", rdata->name, "' RVA=0x", std::hex, rdata->virtual_address, " size=0x", rdata->virtual_size, std::dec);

    // Optional: Godot version extraction
    auto godot_ver = find_godot_version(image);
    if (godot_ver) {
        std::cout << "Godot Engine version: " << *godot_ver << std::endl;
    } else {
        std::cout << "Could not determine Godot Engine version from EXE." << std::endl;
    }

    const std::vector<std::string> anchors = {
        "Can't open encrypted pack directory.",
        "Can't open encrypted pack-referenced file '%s'.",
        "Condition \"fae.is_null()\" is true.",
        "GDScript::load_byte_code"
    };

    // Each anchor string's hits in read-only data, and each code site referencing a hit,
    // yield one (anchor, string VA, LEA site) to try, in priority order.
    // Strings and LEAs are searched lazily so the first success stops all scanning.
    bool found = false;
    int exit_code = 0;
    for (const auto& anchor_str : anchors) {
        Timer anchor_timer("Anchor '" + anchor_str + "' search");

        auto hits = find_subsequence(image.get_raw_data(), rdata->file_offset, rdata->file_size, anchor_str);
        DBG("[ANCHOR] '", anchor_str, "' hits: ", hits.size());

        for (size_t h = 0; h < hits.size() && !found; ++h) {
            const uint32_t anchor_rva = rdata->virtual_address + static_cast<uint32_t>(hits[h] - rdata->file_offset);
            const uint64_t anchor_va = image.get_image_base() + anchor_rva;
            DBG("[ANCHOR] RVA=0x", std::hex, anchor_rva, " VA=0x", anchor_va, std::dec);

            for (uint64_t lea_site = find_next_lea_to_target_va(image, *text, anchor_va);
                 lea_site != 0 && !found;
                 lea_site = find_next_lea_to_target_va(image, *text, anchor_va, lea_site)) {
                DBG("[LEA] Site=0x", std::hex, lea_site, std::dec);

                // Search the function containing the LEA (or a 0x2000 radius without a function table)
                auto load_instr_opt = find_key_load_near_size_arg(image, *text, lea_site, 0x2000);
                if (!load_instr_opt) {
                    DBG("[LOAD_SCAN] Not found via the key-size pattern.");
                    load_instr_opt = find_rip_relative_load_around_va(image, *text, lea_site, 0x2000);
                    if (!load_instr_opt) {
                        DBG("[LOAD_SCAN] Not found in general search.");
                        continue;
                    }
                }
                const auto& load_instr = *load_instr_opt;

                // Get the blob pointer VA, handling MOV vs LEA difference
                uint64_t ptr_to_blob_va = 0;
                if (load_instr.type == LoadType::MOV_DEREF) {
                    DBG("[SCAN] Instruction is MOV, reading pointer from 0x", std::hex, load_instr.target_va, std::dec);
                    auto ptr_opt = image.read_pointer_va(load_instr.target_va);
                    if (!ptr_opt) {
                        DBG("[READ] Failed to read pointer for MOV at VA=0x", std::hex, load_instr.target_va, std::dec);
                        continue;
                    }
                    ptr_to_blob_va = *ptr_opt;
                } else {
                    DBG("[SCAN] Instruction is LEA, target VA is the pointer.");
                    ptr_to_blob_va = load_instr.target_va;
                }
                DBG("[READ] Final Blob pointer VA=0x", std::hex, ptr_to_blob_va, std::dec);

                // The blob must be in a data or read-only data section
                const Section* blob_data_section = nullptr;
                for (const auto& s : image.get_sections()) {
                    if ((image.is_data_section(s) || image.is_rodata_section(s)) &&
                        is_va_in_section(ptr_to_blob_va, image, s)) {
                        blob_data_section = &s;
                        break;
                    }
                }
                if (!blob_data_section) {
                    DBG("[SECT] Final blob VA 0x", std::hex, ptr_to_blob_va, " not in a data section.", std::dec);
                    continue;
                }
                DBG("[SECT] Blob VA is in section '", blob_data_section->name, "'.");

                auto blob = image.read_va(ptr_to_blob_va, 32);
                if (!blob || blob->size() != 32) {
                    DBG("[READ] Blob read failed or not 32 bytes.");
                    continue;
                }

                // A real key is random: at most ~37% of its bytes are printable or zero. If nearly
                // all 32 are, we landed on string data (possibly several strings and padding).
                const auto text_like = std::count_if(blob->begin(), blob->end(),
                    [](uint8_t b) { return b == 0 || (b >= 0x20 && b < 0x7F); });
                if (text_like >= 28) {
                    DBG("[READ] Blob at VA=0x", std::hex, ptr_to_blob_va, std::dec,
                        " looks like text, not a key; skipping.");
                    continue;
                }

                std::cout << std::left << std::setw(17) << "Anchor" << ": " << anchor_str << std::endl;
                std::cout << std::hex << std::uppercase;
                std::cout << std::left << std::setw(17) << "String VA" << ": 0x" << anchor_va << std::endl;
                std::cout << std::left << std::setw(17) << "LEA at" << ": 0x" << lea_site << std::endl;
                std::cout << std::left << std::setw(17) << "off_* qword VA" << ": 0x" << load_instr.target_va << std::endl;
                std::cout << std::left << std::setw(17) << "Blob VA" << ": 0x" << ptr_to_blob_va << std::endl;
                std::cout << std::dec << std::nouppercase;
                std::cout << std::left << std::setw(17) << "32-byte (hex)" << ": " << hex_string(*blob) << std::endl;

                // Godot-Secure builds don't use this key directly; report what they do use.
                exit_code = report_godot_secure(image, lea_site, *blob);
                found = true;
                break;
            }
        }

        if (found) break;
    }

    if (!found) {
        if (const auto code = scan_key_symbol(image)) return *code;
        std::cerr << "Failed to locate the 32-byte key blob using the provided anchors." << std::endl;
        return 4;
    }
    return exit_code;
}
