#include "keydot/elf_scanner.h"

#include "common/mapped_file.h"
#include "common/timer.h"
#include "common/utils.h"
#include "elf_image.h"

#include <elf.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {
struct LeaReference {
    const ElfLoadSegment* segment;
    size_t offset;
    uint64_t address;
};

struct KeyLoad {
    uint64_t instruction_address;
    uint64_t target_address;
    uint64_t blob_address;
    bool dereferences_pointer;
};

std::optional<uint64_t> add_displacement(uint64_t address_after_instruction, int32_t displacement) {
    if (displacement >= 0) {
        const uint64_t positive = static_cast<uint32_t>(displacement);
        if (address_after_instruction > UINT64_MAX - positive) return std::nullopt;
        return address_after_instruction + positive;
    }
    const uint64_t magnitude = static_cast<uint64_t>(-(static_cast<int64_t>(displacement)));
    if (address_after_instruction < magnitude) return std::nullopt;
    return address_after_instruction - magnitude;
}

std::optional<std::string> find_godot_version(const ELFImage& elf) {
    static constexpr std::string_view needle = "Godot Engine";
    auto data = elf.get_raw_data();
    for (const auto& segment : elf.get_load_segments()) {
        if ((segment.flags & PF_R) == 0 || (segment.flags & PF_X) != 0) continue;
        const auto start = static_cast<size_t>(segment.file_offset);
        const auto length = static_cast<size_t>(segment.file_size);
        const char* begin = reinterpret_cast<const char*>(data.data() + start);
        const char* end = begin + length;
        const char* cursor = begin;
        while (cursor < end) {
            const char* match = std::search(cursor, end, needle.begin(), needle.end());
            if (match == end) break;
            const char* string_end = std::find(match, end, '\0');
            std::string_view text(match, static_cast<size_t>(string_end - match));
            if (text.find("contributors") == std::string_view::npos &&
                text.find("running with") == std::string_view::npos &&
                text.find('/') == std::string_view::npos) {
                size_t pos = needle.size();
                while (pos < text.size() && !std::isdigit(static_cast<unsigned char>(text[pos]))) ++pos;
                if (pos < text.size()) {
                    size_t finish = pos;
                    while (finish < text.size()) {
                        const unsigned char c = static_cast<unsigned char>(text[finish]);
                        if (!std::isalnum(c) && c != '.' && c != '_' && c != '-') break;
                        ++finish;
                    }
                    std::string candidate(text.substr(pos, finish - pos));
                    if (candidate.find('.') != std::string::npos) return candidate;
                }
            }
            cursor = match + needle.size();
        }
    }
    return std::nullopt;
}

std::vector<std::pair<uint64_t, std::string>> find_anchors(const ELFImage& elf, const std::vector<std::string>& anchors) {
    std::vector<std::pair<uint64_t, std::string>> found;
    const auto data = elf.get_raw_data();
    for (const auto& anchor : anchors) {
        for (const auto& segment : elf.get_load_segments()) {
            if ((segment.flags & PF_R) == 0 || (segment.flags & PF_X) != 0) continue;
            const size_t start = static_cast<size_t>(segment.file_offset);
            const size_t size = static_cast<size_t>(segment.file_size);
            const auto first = data.begin() + static_cast<std::ptrdiff_t>(start);
            const auto last = first + static_cast<std::ptrdiff_t>(size);
            auto cursor = first;
            while (cursor != last) {
                auto match = std::search(cursor, last, anchor.begin(), anchor.end());
                if (match == last) break;
                const size_t offset = static_cast<size_t>(std::distance(first, match));
                found.emplace_back(segment.virtual_address + offset, anchor);
                cursor = match + static_cast<std::ptrdiff_t>(anchor.size());
            }
        }
    }
    return found;
}

std::vector<LeaReference> find_lea_references(const ELFImage& elf, uint64_t target) {
    static constexpr std::array<uint8_t, 8> valid_modrm = {0x05, 0x0d, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d};
    std::vector<LeaReference> matches;
    const auto raw = elf.get_raw_data();
    for (const auto& segment : elf.get_load_segments()) {
        if ((segment.flags & PF_X) == 0 || segment.file_size < 7) continue;
        const auto code = raw.subspan(static_cast<size_t>(segment.file_offset), static_cast<size_t>(segment.file_size));
        for (size_t i = 1; i + 5 < code.size(); ++i) {
            if (code[i] != 0x8d) continue;
            const uint8_t rex = code[i - 1];
            if ((rex & 0xf0) != 0x40 || (rex & 0x08) == 0) continue;
            if (std::find(valid_modrm.begin(), valid_modrm.end(), code[i + 1]) == valid_modrm.end()) continue;
            int32_t displacement = 0;
            std::memcpy(&displacement, code.data() + i + 2, sizeof(displacement));
            const size_t instruction_offset = i - 1;
            const uint64_t instruction_address = segment.virtual_address + instruction_offset;
            auto resolved = add_displacement(instruction_address + 7, displacement);
            if (resolved && *resolved == target) {
                matches.push_back({&segment, instruction_offset, instruction_address});
            }
        }
    }
    return matches;
}

std::optional<KeyLoad> match_rip_relative_load(const ELFImage& elf, const ElfLoadSegment& segment,
                                               std::span<const uint8_t> code, size_t offset) {
    if (offset + 6 >= code.size()) return std::nullopt;
    const uint8_t rex = code[offset];
    if ((rex & 0xf0) != 0x40 || (rex & 0x08) == 0) return std::nullopt;
    const uint8_t opcode = code[offset + 1];
    if (opcode != 0x8b && opcode != 0x8d) return std::nullopt;
    const uint8_t modrm = code[offset + 2];
    if ((modrm & 0xc7) != 0x05) return std::nullopt;

    int32_t displacement = 0;
    std::memcpy(&displacement, code.data() + offset + 3, sizeof(displacement));
    const uint64_t instruction_address = segment.virtual_address + offset;
    auto target = add_displacement(instruction_address + 7, displacement);
    if (!target) return std::nullopt;

    uint64_t blob_address = *target;
    const bool dereferences_pointer = opcode == 0x8b;
    if (dereferences_pointer) {
        auto pointer = elf.read_u64_va(*target);
        if (!pointer) return std::nullopt;
        blob_address = *pointer;
    }
    if (!elf.is_readable_data(blob_address, 32) || !elf.read_va(blob_address, 32)) return std::nullopt;
    return KeyLoad{instruction_address, *target, blob_address, dereferences_pointer};
}

std::optional<KeyLoad> find_key_load_near(const ELFImage& elf, const LeaReference& lea) {
    const auto raw = elf.get_raw_data();
    const auto code = raw.subspan(static_cast<size_t>(lea.segment->file_offset), static_cast<size_t>(lea.segment->file_size));
    constexpr size_t radius = 0x2000;
    const size_t begin = lea.offset > radius ? lea.offset - radius : 0;
    const size_t end = std::min(code.size(), lea.offset + radius);

    // Godot's encrypted-PCK path passes the 32-byte key size before loading
    // the global key pointer. Prefer this local code pattern when it exists.
    for (size_t i = begin; i + 4 < end; ++i) {
        if (code[i] != 0xba || code[i + 1] != 0x20 || code[i + 2] != 0 || code[i + 3] != 0 || code[i + 4] != 0) continue;
        const size_t load_begin = i + 5;
        const size_t load_end = std::min({load_begin + static_cast<size_t>(0x200), code.size(), end + 0x200});
        for (size_t j = load_begin; j + 6 < load_end; ++j) {
            if (auto load = match_rip_relative_load(elf, *lea.segment, code, j)) return load;
        }
    }

    std::optional<KeyLoad> best;
    size_t best_distance = std::numeric_limits<size_t>::max();
    for (size_t i = begin; i + 6 < end; ++i) {
        if (auto load = match_rip_relative_load(elf, *lea.segment, code, i)) {
            const size_t distance = i > lea.offset ? i - lea.offset : lea.offset - i;
            if (distance < best_distance) {
                best = load;
                best_distance = distance;
            }
        }
    }
    return best;
}
}

int scan_elf_file(const std::string& path) {
    MappedFile mapped_file(path);
    if (!mapped_file.is_valid()) return 1;

    std::optional<ELFImage> parsed;
    {
        Timer parse_timer("ELFImage::parse");
        parsed = ELFImage::parse(mapped_file.get_data());
    }
    if (!parsed) {
        std::cerr << "Error: Not a supported 64-bit little-endian x86-64 ELF executable." << std::endl;
        return 2;
    }
    const ELFImage& elf = *parsed;
    DBG("[ELF] Type=", elf.get_type() == ET_DYN ? "PIE/shared" : "executable",
        " load segments=", elf.get_load_segments().size());

    if (auto version = find_godot_version(elf)) {
        std::cout << "Godot Engine version: " << *version << std::endl;
    } else {
        std::cout << "Could not determine Godot Engine version from ELF." << std::endl;
    }

    const std::vector<std::string> anchors = {
        "Can't open encrypted pack directory.",
        "Can't open encrypted pack-referenced file '%s'.",
        "Condition \"fae.is_null()\" is true.",
        "GDScript::load_byte_code"
    };
    bool found = false;
    for (const auto& [anchor_address, anchor] : find_anchors(elf, anchors)) {
        DBG("[ANCHOR] '" , anchor, "' at VA=0x", std::hex, anchor_address, std::dec);
        for (const auto& lea : find_lea_references(elf, anchor_address)) {
            DBG("[LEA] Reference at VA=0x", std::hex, lea.address, std::dec);
            auto key_load = find_key_load_near(elf, lea);
            if (!key_load) continue;
            auto blob = elf.read_va(key_load->blob_address, 32);
            if (!blob) continue;

            std::cout << std::left << std::setw(17) << "Anchor" << ": " << anchor << std::endl;
            std::cout << std::hex << std::uppercase << std::setfill('0');
            std::cout << std::left << std::setw(17) << "String VA" << ": 0x" << anchor_address << std::endl;
            std::cout << std::left << std::setw(17) << "LEA at" << ": 0x" << lea.address << std::endl;
            std::cout << std::left << std::setw(17) << "off_* qword VA" << ": 0x" << key_load->target_address << std::endl;
            std::cout << std::left << std::setw(17) << "Blob VA" << ": 0x" << key_load->blob_address << std::endl;
            std::cout << std::dec << std::setfill(' ');
            std::cout << std::left << std::setw(17) << "32-byte (hex)" << ": " << hex_string(*blob) << std::endl;
            found = true;
            break;
        }
        if (found) break;
    }

    if (!found) {
        std::cerr << "Failed to locate the 32-byte key blob in the ELF executable using the provided anchors." << std::endl;
        return 4;
    }
    return 0;
}
