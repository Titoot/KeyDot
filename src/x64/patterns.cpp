#include "x64/patterns.h"
#include "common/timer.h"
#include "common/utils.h"

#include <algorithm>
#include <cstring>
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
    Data,         // data sections
    DataOrRdata,  // data or read-only data sections
};

bool is_va_in_filtered_section(uint64_t va, const Image& pe, SectionFilter filter) {
    if (filter == SectionFilter::Any) return true;
    for (const auto& section : pe.get_sections()) {
        const bool role_ok = pe.is_data_section(section) ||
            (filter == SectionFilter::DataOrRdata && pe.is_rodata_section(section));
        if (role_ok && is_va_in_section(va, pe, section)) {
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

TextView text_view(const Image& pe, const Section& text_sec) {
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
std::vector<TextWindow> search_windows(const Image& pe, const TextView& text,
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
    const Image& pe, const TextView& text, size_t offset, SectionFilter filter) {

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
        auto ptr = pe.read_pointer_va(target_va);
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
std::optional<uint64_t> final_blob_va(const Image& pe, const RipRelativeLoad& load) {
    if (load.type == LoadType::MOV_DEREF) return pe.read_pointer_va(load.target_va);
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

// Matches two 16-byte SSE loads from [X] and [X+16], in either order (MSVC and GCC load the
// lower half first, Clang the upper half), within a short window where X lies in a data
// section, i.e. an inlined copy of the 32-byte key at X.
std::optional<RipRelativeLoad> match_sse_key_pair(const Image& pe, const TextView& text, size_t offset) {
    auto first = match_sse_rip_load(text, offset);
    if (!first || !is_va_in_filtered_section(*first, pe, SectionFilter::Data)) {
        return std::nullopt;
    }
    const size_t window_end = std::min(offset + 0x40, text.size);
    for (size_t k = offset + 1; k < window_end; ++k) {
        auto second = match_sse_rip_load(text, k);
        if (!second) continue;
        std::optional<uint64_t> key_va;
        if (*second == *first + 16) {
            key_va = *first;
        } else if (*first >= 16 && *second == *first - 16 &&
                   is_va_in_filtered_section(*second, pe, SectionFilter::Data)) {
            key_va = *second;
        }
        if (key_va) {
            DBG("[SSE_PAIR] key copy at VA=0x", std::hex, text.base_va + offset,
                " -> 0x", *key_va, std::dec);
            return RipRelativeLoad{text.base_va + offset, *key_va, LoadType::LEA_ADDRESS};
        }
    }
    return std::nullopt;
}

// A REX.W `mov reg, [rip+X]` (X holds a pointer into .data) or `lea reg, [rip+X]` (X in .data)
// followed shortly by a 32-byte copy through `reg`: qword loads from [reg+8], [reg+0x10] and
// [reg+0x18], or a 16-byte SSE load from [reg+0x10]. This is how MinGW GCC builds copy the key.
std::optional<RipRelativeLoad> match_key_copy(const Image& pe, const TextView& text,
                                              size_t offset, size_t window_end) {
    auto match = match_rip_relative_instruction(pe, text, offset, SectionFilter::Data);
    if (!match) return std::nullopt;

    const uint8_t* insn = text.data + offset;
    const int reg = ((insn[2] >> 3) & 7) | ((insn[0] & 0x04) ? 8 : 0); // ModRM.reg + REX.R

    // True if `p` encodes ModRM mod=01 (disp8), rm=reg (no SIB), with REX.B matching `reg`.
    auto is_reg_disp8 = [&](const uint8_t* modrm_byte, bool rex_b) {
        const uint8_t m = *modrm_byte;
        return (m >> 6) == 1 && (m & 7) == (reg & 7) && (m & 7) != 4 && rex_b == ((reg & 8) != 0);
    };

    bool q8 = false, q16 = false, q24 = false, x16 = false;
    const size_t end = std::min(offset + 7 + 0x40, window_end);
    for (size_t j = offset + 7; j + 4 <= end; ++j) {
        const uint8_t* p = text.data + j;
        // REX.W 8B /r disp8 : mov r64, [reg+disp8]
        if (is_rex_w(p[0]) && p[1] == MOV_OPCODE && is_reg_disp8(p + 2, (p[0] & 1) != 0)) {
            const int8_t disp = static_cast<int8_t>(p[3]);
            q8 |= disp == 8;
            q16 |= disp == 16;
            q24 |= disp == 24;
        }
        // [66|F3] [REX] 0F 10|6F /r disp8 : movups/movdqa/movdqu xmm, [reg+disp8]
        size_t k = 0;
        if (p[k] == 0x66 || p[k] == 0xF3) ++k;
        const bool has_rex = (p[k] & 0xF0) == 0x40;
        const bool rex_b = has_rex && (p[k] & 1);
        if (has_rex) ++k;
        if (j + k + 4 <= end && p[k] == 0x0F && (p[k + 1] == 0x10 || p[k + 1] == 0x6F) &&
            is_reg_disp8(p + k + 2, rex_b) && static_cast<int8_t>(p[k + 3]) == 16) {
            x16 = true;
        }
    }
    if ((q8 && q16 && q24) || x16) return match;
    return std::nullopt;
}

// Offsets of every `mov <2nd argument>, 20h` in [begin, end): the 32 passed to
// Vector::resize for the key buffer. Win64 passes it in edx (BA 20 00 00 00),
// SysV in esi (BE 20 00 00 00).
std::vector<size_t> find_size_arg_20h(const Image& image, const TextView& text, size_t begin, size_t end) {
    static constexpr uint8_t kEdx[] = {0xBA, 0x20, 0x00, 0x00, 0x00};
    static constexpr uint8_t kEsi[] = {0xBE, 0x20, 0x00, 0x00, 0x00};
    static const BytePattern kEdxPattern{std::span<const uint8_t>(kEdx)};
    static const BytePattern kEsiPattern{std::span<const uint8_t>(kEsi)};
    const BytePattern& pattern = image.abi() == Abi::Win64 ? kEdxPattern : kEsiPattern;
    std::vector<size_t> hits;
    const uint8_t* last = text.data + end;
    for (const uint8_t* it = pattern.find(text.data + begin, last); it != last;
         it = pattern.find(it + 1, last)) {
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
    const BytePattern pattern(needle);

    for (const uint8_t* it = pattern.find(first, last); it != last;
         it = pattern.find(it + 1, last)) {
        indices.push_back(static_cast<size_t>(it - haystack.data()));
    }

    timer.print_manual(std::string(needle), needle.length());
    return indices;
}

bool is_va_in_section(uint64_t va, const Image& pe, const Section& section) {
    const uint64_t start_va = pe.get_image_base() + section.virtual_address;
    const uint64_t end_va = start_va + section.virtual_size;
    return va >= start_va && va < end_va;
}

namespace {

// Text offset of the first instruction starting after `after` (a text offset, or none) that
// loads `target_va` as an absolute 32-bit immediate:
//   [REX] B8+r imm32                 mov r32, imm32
//   [REX] C7 C0+r imm32              mov r/m32|64, imm32 (register)
//   [REX] C7 44 SIB disp8 imm32      mov [base+index+disp8], imm32 (e.g. [rsp+0x60])
//   68 imm32                         push imm32
// Non-PIE code passes string addresses this way instead of with a RIP-relative lea.
std::optional<size_t> find_next_absolute_ref(const TextView& text, uint64_t target_va,
                                             std::optional<size_t> after) {
    if (target_va > 0x7FFFFFFF) return std::nullopt; // C7 sign-extends; B8 never needs more here
    const uint32_t imm = static_cast<uint32_t>(target_va);
    uint8_t needle[4];
    std::memcpy(needle, &imm, 4);
    const BytePattern pattern{std::span<const uint8_t>(needle)};

    const uint8_t* const begin = text.data;
    const uint8_t* const last = text.data + text.size;
    const size_t from = after ? *after + 1 : 0;
    auto with_rex = [&](size_t pos) { return pos > 0 && (begin[pos - 1] & 0xF0) == 0x40 ? pos - 1 : pos; };
    for (const uint8_t* it = pattern.find(begin + std::min(from, text.size), last); it != last;
         it = pattern.find(it + 1, last)) {
        const size_t i = static_cast<size_t>(it - begin);
        std::optional<size_t> start;
        if (i >= 1 && (begin[i - 1] & 0xF8) == 0xB8) start = with_rex(i - 1);
        else if (i >= 1 && begin[i - 1] == 0x68) start = i - 1;
        else if (i >= 2 && begin[i - 2] == 0xC7 && (begin[i - 1] & 0xF8) == 0xC0) start = with_rex(i - 2);
        else if (i >= 4 && begin[i - 4] == 0xC7 && begin[i - 3] == 0x44) start = with_rex(i - 4);
        if (start && (!after || *start > *after)) {
            DBG("[find_lea] absolute reference at VA=0x", std::hex, text.base_va + *start,
                " -> 0x", target_va, std::dec);
            return start;
        }
    }
    return std::nullopt;
}

// The next `REX.W lea reg, [rip+disp32]` to `target_va` after `after_va` (0 = from the start).
uint64_t find_next_rip_lea(const TextView& text, uint64_t target_va, uint64_t after_va) {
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

} // namespace

uint64_t find_next_lea_to_target_va(
    const Image& pe, const Section& text_sec, uint64_t target_va, uint64_t after_va) {

    Timer timer("find_next_lea_to_target_va");
    const TextView text = text_view(pe, text_sec);

    uint64_t absolute_site = 0;
    if (pe.code_uses_absolute_addresses()) {
        std::optional<size_t> after;
        if (after_va >= text.base_va) after = static_cast<size_t>(after_va - text.base_va);
        if (const auto off = find_next_absolute_ref(text, target_va, after)) {
            absolute_site = text.base_va + *off;
        }
    }
    const uint64_t lea_site = find_next_rip_lea(text, target_va, after_va);
    if (absolute_site == 0) return lea_site;
    if (lea_site == 0) return absolute_site;
    return std::min(absolute_site, lea_site);
}

std::optional<RipRelativeLoad> find_key_load_near_size_arg(
    const Image& pe, const Section& text_sec, uint64_t lea_site, size_t search_radius) {

    Timer timer("find_key_load_near_size_arg");
    const TextView text = text_view(pe, text_sec);
    if (lea_site < text.base_va) return std::nullopt;
    const size_t lea_in_text = static_cast<size_t>(lea_site - text.base_va);

    for (const auto& window : search_windows(pe, text, lea_site, search_radius)) {
        // The 32-byte size argument sizes the key buffer; try the ones closest to the anchor first.
        auto candidates = find_size_arg_20h(pe, text, window.begin, window.end);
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
    const Image& pe, const Section& text_sec,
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
    const Image& pe, const Section& text_sec, uint64_t anchor_va, size_t radius) {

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
        for (size_t i : find_size_arg_20h(pe, text, w.begin, w.end)) {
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

    // Pattern 2b: inlined 32-byte copy (e.g. MinGW GCC): a RIP-relative pointer/address load
    // into .data, then the 32 bytes read through that register.
    for (const auto& w : windows) {
        for (size_t i = w.begin; i + 7 <= w.end; ++i) {
            if (auto match = match_key_copy(pe, text, i, w.end)) {
                DBG("[AROUND_SCAN] Found PATTERN COPY at VA=0x", std::hex, match->instruction_va, std::dec);
                return match;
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
