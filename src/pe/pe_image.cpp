#include "pe_image.h"
#include "common/timer.h"
#include "common/utils.h"

#include <cstring>
#include <algorithm>
#include <iostream>

namespace {
    // Helper functions to read little-endian values from a buffer safely.
    template<typename T>
    T read_from_buffer(std::span<const uint8_t> buffer, size_t offset) {
        T value;
        // Using memcpy is the safest, most portable way to avoid alignment issues.
        std::memcpy(&value, buffer.data() + offset, sizeof(T));
        return value;
    }

    uint16_t read_u16(std::span<const uint8_t> b, size_t off) { return read_from_buffer<uint16_t>(b, off); }
    uint32_t read_u32(std::span<const uint8_t> b, size_t off) { return read_from_buffer<uint32_t>(b, off); }
    uint64_t read_u64(std::span<const uint8_t> b, size_t off) { return read_from_buffer<uint64_t>(b, off); }
}

PEImage::PEImage(std::span<const uint8_t> data) : m_data(data) {}

std::unique_ptr<PEImage> PEImage::parse(std::span<const uint8_t> data) {
    Timer timer("PE parse");

    // --- DOS Header Checks ---
    if (data.size() < 0x40) return nullptr;
    if (read_u16(data, 0) != 0x5A4D) return nullptr; // 'MZ'

    // --- PE Signature Check ---
    uint32_t e_lfanew = read_u32(data, 0x3C);
    if (e_lfanew + 4 > data.size()) return nullptr;
    if (read_u32(data, e_lfanew) != 0x00004550) return nullptr; // 'PE\0\0'

    // --- COFF Header ---
    const uint32_t coff_header_off = e_lfanew + 4;
    if (coff_header_off + 20 > data.size()) return nullptr;
    uint16_t num_sections = read_u16(data, coff_header_off + 2);
    uint16_t size_opt_header = read_u16(data, coff_header_off + 16);

    // --- Optional Header Check (must be PE32+) ---
    const uint32_t opt_header_off = coff_header_off + 20;
    if (opt_header_off + 2 > data.size()) return nullptr;
    uint16_t magic = read_u16(data, opt_header_off);
    if (magic != 0x20B) { // PE32+ (64-bit) magic number
        DBG("[PE] Not a PE32+ (64-bit) image. Magic: 0x", std::hex, magic);
        return nullptr;
    }

    if (opt_header_off + 0x18 + sizeof(uint64_t) > data.size()) return nullptr;

    // --- Create and Populate Image ---
    auto img = std::unique_ptr<PEImage>(new PEImage(data));
    img->m_is_pe64 = true;
    img->m_image_base = read_u64(img->m_data, opt_header_off + 0x18);
    
    // --- Section Table ---
    const uint32_t sec_table_off = opt_header_off + size_opt_header;
    const uint32_t section_header_size = 40;

    for (uint16_t i = 0; i < num_sections; ++i) {
        uint32_t off = sec_table_off + i * section_header_size;
        if (off + section_header_size > img->m_data.size()) break;

        char name_buf[9] = {0};
        memcpy(name_buf, img->m_data.data() + off, 8);

        img->m_sections.emplace_back(Section{
            std::string(name_buf),
            read_u32(img->m_data, off + 12), // VirtualAddress
            read_u32(img->m_data, off + 8),  // VirtualSize
            read_u32(img->m_data, off + 20), // PointerToRawData
            read_u32(img->m_data, off + 16)  // SizeOfRawData
        });
    }

    // --- Exception directory (.pdata): RUNTIME_FUNCTION table, sorted by BeginAddress ---
    constexpr uint32_t kDataDirsOff = 112;   // DataDirectory offset in a PE32+ optional header
    constexpr uint32_t kExceptionDir = 3;
    constexpr uint32_t kRuntimeFunctionSize = 12;
    const uint32_t exc_entry_off = opt_header_off + kDataDirsOff + kExceptionDir * 8;
    if (size_opt_header >= kDataDirsOff + (kExceptionDir + 1) * 8 &&
        exc_entry_off + 8 <= data.size() &&
        read_u32(data, opt_header_off + kDataDirsOff - 4) > kExceptionDir) { // NumberOfRvaAndSizes
        const uint32_t exc_rva = read_u32(data, exc_entry_off);
        const uint32_t exc_size = read_u32(data, exc_entry_off + 4);
        const int64_t exc_off = exc_rva ? img->rva_to_file_offset(exc_rva) : -1;
        if (exc_off >= 0) {
            const size_t available = (data.size() - static_cast<size_t>(exc_off)) / kRuntimeFunctionSize;
            img->m_pdata_offset = static_cast<size_t>(exc_off);
            img->m_pdata_count = std::min<size_t>(exc_size / kRuntimeFunctionSize, available);
        }
    }
    DBG("[PE] .pdata entries: ", img->m_pdata_count);

    return img;
}

PEImage::RuntimeFunction PEImage::runtime_function_at(size_t index) const {
    const size_t off = m_pdata_offset + index * 12;
    return {read_u32(m_data, off), read_u32(m_data, off + 4), read_u32(m_data, off + 8)};
}

std::optional<size_t> PEImage::runtime_function_index_for(uint32_t rva) const {
    // Last entry whose BeginAddress <= rva.
    size_t lo = 0, hi = m_pdata_count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (runtime_function_at(mid).begin_rva <= rva) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return std::nullopt;
    const size_t idx = lo - 1;
    if (rva >= runtime_function_at(idx).end_rva) return std::nullopt;
    return idx;
}

// Follows UNW_FLAG_CHAININFO links back to the function's primary entry.
PEImage::RuntimeFunction PEImage::resolve_primary(RuntimeFunction rf) const {
    constexpr uint8_t UNW_FLAG_CHAININFO = 0x4;
    for (int depth = 0; depth < 16; ++depth) {
        RuntimeFunction parent{};
        if (rf.unwind_rva & 1) {
            // Low bit set: UnwindData points straight at another RUNTIME_FUNCTION.
            const int64_t off = rva_to_file_offset(rf.unwind_rva & ~1u);
            if (off < 0 || static_cast<size_t>(off) + 12 > m_data.size()) break;
            parent = {read_u32(m_data, off), read_u32(m_data, off + 4), read_u32(m_data, off + 8)};
        } else {
            const int64_t off = rva_to_file_offset(rf.unwind_rva);
            if (off < 0 || static_cast<size_t>(off) + 4 > m_data.size()) break;
            const uint8_t flags = m_data[off] >> 3;
            if (!(flags & UNW_FLAG_CHAININFO)) break;
            const uint8_t code_count = m_data[off + 2];
            const size_t chain_off = static_cast<size_t>(off) + 4 + ((code_count + 1u) & ~1u) * 2;
            if (chain_off + 12 > m_data.size()) break;
            parent = {read_u32(m_data, chain_off), read_u32(m_data, chain_off + 4), read_u32(m_data, chain_off + 8)};
        }
        if (parent.begin_rva >= parent.end_rva || parent.begin_rva == rf.begin_rva) break;
        rf = parent;
    }
    return rf;
}

// Expands from entry `index` over adjacent entries that resolve to the same primary,
// covering functions MSVC describes with several contiguous .pdata entries.
FunctionRange PEImage::function_group_range(size_t index) const {
    const uint32_t primary = resolve_primary(runtime_function_at(index)).begin_rva;
    size_t first = index, last = index;
    for (int n = 0; n < 64 && first > 0 &&
                    resolve_primary(runtime_function_at(first - 1)).begin_rva == primary; ++n) {
        --first;
    }
    for (int n = 0; n < 64 && last + 1 < m_pdata_count &&
                    resolve_primary(runtime_function_at(last + 1)).begin_rva == primary; ++n) {
        ++last;
    }
    return {m_image_base + runtime_function_at(first).begin_rva,
            m_image_base + runtime_function_at(last).end_rva};
}

std::vector<FunctionRange> PEImage::function_ranges_containing(uint64_t va) const {
    if (m_pdata_count == 0 || va < m_image_base || va - m_image_base > 0xFFFFFFFF) return {};
    const auto idx = runtime_function_index_for(static_cast<uint32_t>(va - m_image_base));
    if (!idx) return {};

    std::vector<FunctionRange> ranges{function_group_range(*idx)};

    const RuntimeFunction primary = resolve_primary(runtime_function_at(*idx));
    const uint64_t primary_va = m_image_base + primary.begin_rva;
    if (primary_va < ranges[0].begin_va || primary_va >= ranges[0].end_va) {
        if (auto pidx = runtime_function_index_for(primary.begin_rva)) {
            ranges.push_back(function_group_range(*pidx));
        }
    }
    return ranges;
}

const Section* PEImage::get_section(const std::string& name) const {
    auto it = std::find_if(m_sections.begin(), m_sections.end(), [&](const Section& s) {
        // PE section names are null-padded, so compare only up to the first null char.
        return strncmp(s.name.c_str(), name.c_str(), name.length()) == 0;
    });
    return (it != m_sections.end()) ? &(*it) : nullptr;
}

int64_t PEImage::rva_to_file_offset(uint32_t rva) const {
    for (const auto& s : m_sections) {
        if (rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size) {
            uint32_t delta = rva - s.virtual_address;
            int64_t offset = static_cast<int64_t>(s.file_offset) + delta;
            // Sanity check: the mapped offset must be within the raw file data
            if (offset >= 0 && static_cast<size_t>(offset) < m_data.size()) {
                return offset;
            }
        }
    }
    return -1;
}

int64_t PEImage::va_to_file_offset(uint64_t va) const {
    if (va < m_image_base) return -1;
    uint64_t rva64 = va - m_image_base;
    if (rva64 > 0xFFFFFFFF) return -1;
    return rva_to_file_offset(static_cast<uint32_t>(rva64));
}

std::optional<std::vector<uint8_t>> PEImage::read_va(uint64_t va, size_t size) const {
    int64_t offset = va_to_file_offset(va);
    if (offset < 0 || static_cast<size_t>(offset) + size > m_data.size()) {
        DBG("[READ] read_va(0x", std::hex, va, ", ", std::dec, size, ") failed: out of bounds.");
        return std::nullopt;
    }
    
    auto start_it = m_data.begin() + offset;
    auto end_it = start_it + size;
    return std::vector<uint8_t>(start_it, end_it);
}

std::optional<uint64_t> PEImage::read_u64_va(uint64_t va) const {
    auto buf_opt = read_va(va, 8);
    if (!buf_opt) {
        return std::nullopt;
    }
    return read_u64(*buf_opt, 0);
}