#include "pe_patterns.h"
#include "common/timer.h"
#include "common/utils.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>

// Common patterns and constants
constexpr uint8_t LEA_OPCODE = 0x8D;
constexpr uint8_t MOV_OPCODE = 0x8B;
constexpr uint8_t MOVZX_OPCODE_1 = 0x0F;
constexpr uint8_t MOVZX_OPCODE_2 = 0xB6;

namespace {

// ModR/M for [RIP + disp32] addressing: mod=00, rm=101, any reg.
inline bool is_rip_relative_modrm(uint8_t modrm) {
    return (modrm & 0xC7) == 0x05;
}

// REX prefix with the W bit set (0x48-0x4F).
inline bool is_rex_w(uint8_t b) {
    return (b & 0xF8) == 0x48;
}

inline int32_t read_disp32(const uint8_t* p) {
    int32_t disp;
    std::memcpy(&disp, p, sizeof(disp));
    return disp;
}

// Which sections a load target may live in.
enum class SectionFilter {
    Any,
    Data,         // .data*
    DataOrRdata,  // .data* or .rdata*
};

bool is_va_in_filtered_section(uint64_t va, const PEImage& pe, SectionFilter filter) {
    if (filter == SectionFilter::Any) return true;
    for (const auto& section : pe.get_sections()) {
        const bool name_ok = section.name.rfind(".data", 0) == 0 ||
            (filter == SectionFilter::DataOrRdata && section.name.rfind(".rdata", 0) == 0);
        if (name_ok && is_va_in_section(va, pe, section)) {
            return true;
        }
    }
    return false;
}

// View of the .text section's raw bytes plus its base VA.
struct TextView {
    const uint8_t* data;
    size_t size;
    uint64_t base_va;
};

TextView text_view(const PEImage& pe, const Section& text_sec) {
    auto raw = pe.get_raw_data();
    const size_t start = std::min<size_t>(text_sec.file_offset, raw.size());
    const size_t size = std::min<size_t>(text_sec.file_size, raw.size() - start);
    return {raw.data() + start, size, pe.get_image_base() + text_sec.virtual_address};
}

// [begin, end) offsets into the .text view.
struct TextWindow {
    size_t begin;
    size_t end;
};

// The code regions worth searching around `site_va`: the function that contains it
// (from .pdata), or +/- `radius` bytes when the image has no usable exception table.
std::vector<TextWindow> search_windows(const PEImage& pe, const TextView& text,
                                       uint64_t site_va, size_t radius) {
    std::vector<TextWindow> windows;
    for (const auto& fn : pe.function_ranges_containing(site_va)) {
        if (fn.end_va <= text.base_va) continue;
        const size_t begin = fn.begin_va > text.base_va ? static_cast<size_t>(fn.begin_va - text.base_va) : 0;
        const size_t end = std::min<size_t>(static_cast<size_t>(fn.end_va - text.base_va), text.size);
        if (begin < end) {
            DBG("[WINDOW] function range [0x", std::hex, text.base_va + begin, "-0x",
                text.base_va + end, ")", std::dec);
            windows.push_back({begin, end});
        }
    }
    if (!windows.empty()) return windows;

    if (site_va < text.base_va || site_va - text.base_va >= text.size) return windows;
    const size_t site = static_cast<size_t>(site_va - text.base_va);
    const size_t begin = site > radius ? site - radius : 0;
    const size_t end = std::min(site + radius, text.size);
    DBG("[WINDOW] no .pdata entry; using radius window [0x", std::hex, text.base_va + begin,
        "-0x", text.base_va + end, ")", std::dec);
    windows.push_back({begin, end});
    return windows;
}

std::optional<RipRelativeLoad> match_rip_relative_instruction(
    const PEImage& pe, const TextView& text, size_t offset, SectionFilter filter) {

    if (offset + 7 > text.size) return std::nullopt;
    const uint8_t* p = text.data + offset;

    if (!is_rex_w(p[0])) return std::nullopt;
    const uint8_t opcode = p[1];
    if (opcode != MOV_OPCODE && opcode != LEA_OPCODE) return std::nullopt;
    if (!is_rip_relative_modrm(p[2])) return std::nullopt;

    const uint64_t instr_va = text.base_va + offset;
    const uint64_t target_va = instr_va + 7 + read_disp32(p + 3);

    uint64_t final_va = target_va;
    if (opcode == MOV_OPCODE) {
        auto ptr = pe.read_u64_va(target_va);
        if (!ptr) return std::nullopt;
        final_va = *ptr;
    }

    if (!is_va_in_filtered_section(final_va, pe, filter)) return std::nullopt;

    return RipRelativeLoad{
        instr_va,
        target_va,
        opcode == MOV_OPCODE ? LoadType::MOV_DEREF : LoadType::LEA_ADDRESS
    };
}

// The address a load ultimately refers to: dereferenced for MOV, as-is for LEA.
std::optional<uint64_t> final_blob_va(const PEImage& pe, const RipRelativeLoad& load) {
    if (load.type == LoadType::MOV_DEREF) return pe.read_u64_va(load.target_va);
    return load.target_va;
}

// Matches a 16-byte SSE/AVX load from [RIP + disp32] starting at `offset`:
//   [REX] 0F 10|28 modrm disp32          movups / movaps
//   66|F3 [REX] 0F 6F modrm disp32       movdqa / movdqu
//   C5 xx 10|28|6F modrm disp32          VEX vmovups / vmovaps / vmovdq*
// Returns the referenced VA. Newer MSVC builds (seen in Godot 4.7) copy the
// 32-byte key with two such loads instead of a REX.W mov/lea.
std::optional<uint64_t> match_sse_rip_load(const TextView& text, size_t offset) {
    const uint8_t* data = text.data;
    size_t p = offset;
    auto have = [&](size_t n) { return p + n <= text.size; };
    if (!have(1)) return std::nullopt;

    size_t modrm_pos = 0;
    if (data[p] == 0xC5) {
        if (!have(3)) return std::nullopt;
        const uint8_t op = data[p + 2];
        if (op != 0x10 && op != 0x28 && op != 0x6F) return std::nullopt;
        modrm_pos = p + 3;
    } else {
        bool mandatory_prefix = false;
        if (data[p] == 0x66 || data[p] == 0xF3) { mandatory_prefix = true; ++p; }
        if (have(1) && (data[p] & 0xF0) == 0x40) ++p; // optional REX (xmm8-15)
        if (!have(2) || data[p] != 0x0F) return std::nullopt;
        const uint8_t op = data[p + 1];
        if (mandatory_prefix ? op != 0x6F : (op != 0x10 && op != 0x28)) return std::nullopt;
        modrm_pos = p + 2;
    }

    if (modrm_pos + 5 > text.size || !is_rip_relative_modrm(data[modrm_pos])) {
        return std::nullopt;
    }
    const uint64_t instr_end_va = text.base_va + modrm_pos + 5;
    return instr_end_va + read_disp32(&data[modrm_pos + 1]);
}

// Matches two 16-byte SSE loads from [X] and [X+16] (within a short window) where
// X lies in a .data section, i.e. an inlined copy of the 32-byte key.
std::optional<RipRelativeLoad> match_sse_key_pair(const PEImage& pe, const TextView& text, size_t offset) {
    auto first = match_sse_rip_load(text, offset);
    if (!first || !is_va_in_filtered_section(*first, pe, SectionFilter::Data)) {
        return std::nullopt;
    }
    const size_t window_end = std::min(offset + 0x40, text.size);
    for (size_t k = offset + 1; k < window_end; ++k) {
        auto second = match_sse_rip_load(text, k);
        if (second && *second == *first + 16) {
            DBG("[SSE_PAIR] key copy at VA=0x", std::hex, text.base_va + offset,
                " -> 0x", *first, std::dec);
            return RipRelativeLoad{text.base_va + offset, *first, LoadType::LEA_ADDRESS};
        }
    }
    return std::nullopt;
}

// Offsets of every `mov edx, 20h` (BA 20 00 00 00) in [begin, end).
std::vector<size_t> find_mov_edx_20h(const TextView& text, size_t begin, size_t end) {
    static constexpr uint8_t kPattern[] = {0xBA, 0x20, 0x00, 0x00, 0x00};
    std::vector<size_t> hits;
    const uint8_t* first = text.data + begin;
    const uint8_t* last = text.data + end;
    const std::boyer_moore_horspool_searcher searcher(std::begin(kPattern), std::end(kPattern));
    for (auto it = std::search(first, last, searcher); it != last;
         it = std::search(it + 1, last, searcher)) {
        hits.push_back(static_cast<size_t>(it - text.data));
    }
    return hits;
}

} // namespace

std::vector<size_t> find_subsequence(
    std::span<const uint8_t> haystack,
    size_t start,
    size_t length,
    std::string_view needle) {

    Timer timer("find_subsequence", false);

    std::vector<size_t> indices;
    if (start >= haystack.size() || needle.empty()) {
        return indices;
    }
    length = std::min(length, haystack.size() - start);

    const uint8_t* first = haystack.data() + start;
    const uint8_t* last = first + length;
    const auto* needle_begin = reinterpret_cast<const uint8_t*>(needle.data());
    const std::boyer_moore_horspool_searcher searcher(needle_begin, needle_begin + needle.size());

    for (auto it = std::search(first, last, searcher); it != last;
         it = std::search(it + 1, last, searcher)) {
        indices.push_back(static_cast<size_t>(it - haystack.data()));
    }

    timer.print_manual(std::string(needle), needle.length());
    return indices;
}

bool is_va_in_section(uint64_t va, const PEImage& pe, const Section& section) {
    const uint64_t start_va = pe.get_image_base() + section.virtual_address;
    const uint64_t end_va = start_va + section.virtual_size;
    return va >= start_va && va < end_va;
}

uint64_t find_next_lea_to_target_va(
    const PEImage& pe, const Section& text_sec, uint64_t target_va, uint64_t after_va) {

    Timer timer("find_next_lea_to_target_va");
    const TextView text = text_view(pe, text_sec);
    if (text.size < 7) return 0;

    // Start one byte past `after_va` (or at the beginning), leaving room for the REX byte.
    size_t start = 1;
    if (after_va >= text.base_va) {
        start = std::max<size_t>(start, static_cast<size_t>(after_va - text.base_va) + 2);
    }

    // `REX.W 8D modrm disp32`: jump between 0x8D bytes with memchr (vectorised in the CRT).
    const uint8_t* const begin = text.data;
    const uint8_t* const end = text.data + text.size - 5; // need modrm + disp32 after the opcode
    for (const uint8_t* p = begin + start; p < end; ++p) {
        p = static_cast<const uint8_t*>(std::memchr(p, LEA_OPCODE, static_cast<size_t>(end - p)));
        if (!p) break;
        if (is_rex_w(p[-1]) && is_rip_relative_modrm(p[1])) {
            const uint64_t instr_va = text.base_va + static_cast<uint64_t>(p - 1 - begin);
            if (instr_va + 7 + read_disp32(p + 2) == target_va) {
                DBG("[find_lea] LEA at VA=0x", std::hex, instr_va, " -> 0x", target_va, std::dec);
                return instr_va;
            }
        }
    }
    return 0;
}

std::optional<RipRelativeLoad> find_key_load_near_mov_edx_20h(
    const PEImage& pe, const Section& text_sec, uint64_t lea_site, size_t search_radius) {

    Timer timer("find_key_load_near_mov_edx_20h");
    const TextView text = text_view(pe, text_sec);
    if (lea_site < text.base_va) return std::nullopt;
    const size_t lea_in_text = static_cast<size_t>(lea_site - text.base_va);

    for (const auto& window : search_windows(pe, text, lea_site, search_radius)) {
        // `mov edx, 20h` sizes the 32-byte key buffer; try the ones closest to the anchor first.
        auto candidates = find_mov_edx_20h(text, window.begin, window.end);
        std::stable_sort(candidates.begin(), candidates.end(), [&](size_t a, size_t b) {
            const size_t da = a > lea_in_text ? a - lea_in_text : lea_in_text - a;
            const size_t db = b > lea_in_text ? b - lea_in_text : lea_in_text - b;
            return da < db;
        });

        for (size_t i : candidates) {
            DBG("[EDX_SEARCH] Trying 'mov edx, 20h' at VA=0x", std::hex, text.base_va + i, std::dec);
            const size_t key_search_end = std::min(i + 5 + 0x200, window.end);
            for (size_t j = i + 5; j + 7 <= key_search_end; ++j) {
                auto match = match_rip_relative_instruction(pe, text, j, SectionFilter::Data);
                if (!match) {
                    match = match_sse_key_pair(pe, text, j);
                }
                if (match) {
                    return match;
                }
            }
        }
    }

    DBG("[EDX_SEARCH] No key load follows any 'mov edx, 20h' in the search windows");
    return std::nullopt;
}

std::optional<RipRelativeLoad> find_rip_relative_in_range(
    const PEImage& pe, const Section& text_sec,
    size_t start_offset, size_t end_offset,
    uint64_t /*reference_va*/, bool require_data_section) {

    const TextView text = text_view(pe, text_sec);
    const SectionFilter filter = require_data_section ? SectionFilter::Data : SectionFilter::DataOrRdata;
    end_offset = std::min(end_offset, text.size);

    for (size_t i = start_offset; i + 7 <= end_offset; ++i) {
        if (auto match = match_rip_relative_instruction(pe, text, i, filter)) {
            return match;
        }
    }
    return std::nullopt;
}

std::optional<RipRelativeLoad> find_rip_relative_load_around_va(
    const PEImage& pe, const Section& text_sec, uint64_t anchor_va, size_t radius) {

    Timer timer("find_rip_relative_load_around_va");
    DBG("[AROUND_SCAN] anchor_va=0x", std::hex, anchor_va, " radius=", std::dec, radius);

    const TextView text = text_view(pe, text_sec);
    if (anchor_va < text.base_va || anchor_va - text.base_va >= text.size) {
        DBG("[AROUND_SCAN] anchor_va is not inside .text.");
        return std::nullopt;
    }
    const size_t anchor_in_text = static_cast<size_t>(anchor_va - text.base_va);
    const auto windows = search_windows(pe, text, anchor_va, radius);
    const uint8_t* data = text.data;

    // Pattern 1: Key-loading loop pattern (REX.W LEA reg,[rip+key] ; movzx eax, byte [r15+rax])
    for (const auto& w : windows) {
        for (size_t i = w.begin; i + 12 <= w.end; ++i) {
            if (is_rex_w(data[i]) && data[i + 1] == LEA_OPCODE && is_rip_relative_modrm(data[i + 2]) &&
                data[i + 7] == 0x41 && data[i + 8] == MOVZX_OPCODE_1 &&
                data[i + 9] == MOVZX_OPCODE_2 && data[i + 10] == 0x04 && data[i + 11] == 0x07) {

                const uint64_t instr_va = text.base_va + i;
                const uint64_t target_va = instr_va + 7 + read_disp32(data + i + 3);
                if (pe.read_va(target_va, 32)) {
                    DBG("[AROUND_SCAN] Found PATTERN 1 at VA=0x", std::hex, instr_va, std::dec);
                    return RipRelativeLoad{instr_va, target_va, LoadType::LEA_ADDRESS};
                }
            }
        }
    }

    // Pattern 2: MOV EDX, 20h followed by RIP-relative instruction
    for (const auto& w : windows) {
        for (size_t i : find_mov_edx_20h(text, w.begin, w.end)) {
            const size_t pattern_end = std::min(i + 0x100, w.end);
            for (size_t j = i + 5; j + 7 <= pattern_end; ++j) {
                auto match = match_rip_relative_instruction(pe, text, j, SectionFilter::Any);
                if (!match) continue;
                auto final_va = final_blob_va(pe, *match);
                if (final_va && pe.read_va(*final_va, 32)) {
                    DBG("[AROUND_SCAN] Found PATTERN 2 at VA=0x", std::hex, match->instruction_va, std::dec);
                    return match;
                }
            }
        }
    }

    // Pattern 3: General search with filtering
    std::optional<RipRelativeLoad> best_match;
    size_t best_distance = std::numeric_limits<size_t>::max();

    for (const auto& w : windows) {
        for (size_t i = w.begin; i + 7 <= w.end; ++i) {
            auto match = match_rip_relative_instruction(pe, text, i, SectionFilter::Any);
            if (!match || match->instruction_va == anchor_va) continue;

            const size_t distance = (i > anchor_in_text) ? (i - anchor_in_text) : (anchor_in_text - i);
            if (distance >= best_distance) continue;

            auto final_va = final_blob_va(pe, *match);
            if (final_va && pe.read_va(*final_va, 32)) {
                best_match = match;
                best_distance = distance;
            }
        }
    }

    if (best_match) {
        DBG("[AROUND_SCAN] Selected candidate at VA=0x", std::hex, best_match->instruction_va,
            " distance=0x", best_distance, std::dec);
        return best_match;
    }

    DBG("[AROUND_SCAN] No valid MOV/LEA found in the search windows.");
    return std::nullopt;
}
