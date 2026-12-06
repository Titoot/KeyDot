#include "elf/elf_image.h"
#include "common/timer.h"
#include "common/utils.h"

#include <algorithm>
#include <cstring>

namespace {

constexpr uint16_t ET_EXEC = 2, ET_DYN = 3;
constexpr uint16_t EM_X86_64 = 62;
constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t SHT_SYMTAB = 2, SHT_RELA = 4, SHT_NOBITS = 8, SHT_DYNSYM = 11;
constexpr uint64_t SHF_ALLOC = 0x2;
constexpr uint32_t R_X86_64_RELATIVE = 8;
constexpr uint8_t STT_OBJECT = 1;

// Bounds-checked little-endian read; nullopt if [off, off + sizeof(T)) isn't inside `d`.
template <typename T>
std::optional<T> rd(std::span<const uint8_t> d, uint64_t off) {
    if (off > d.size() || d.size() - off < sizeof(T)) return std::nullopt;
    T v;
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

// NUL-terminated string at `off`, or empty if out of range or unterminated.
std::string_view cstr_at(std::span<const uint8_t> d, uint64_t off) {
    if (off >= d.size()) return {};
    const auto* begin = reinterpret_cast<const char*>(d.data() + off);
    const auto* end = reinterpret_cast<const char*>(d.data() + d.size());
    const auto* nul = std::find(begin, end, '\0');
    return nul == end ? std::string_view{} : std::string_view(begin, static_cast<size_t>(nul - begin));
}

// Unsigned LEB128 at `off` (also skips SLEB128: same length rule); advances `off`.
std::optional<uint64_t> read_uleb(std::span<const uint8_t> d, uint64_t& off) {
    uint64_t result = 0;
    for (int shift = 0; off < d.size() && shift < 64; shift += 7) {
        const uint8_t b = d[off++];
        result |= uint64_t{b & 0x7Fu} << shift;
        if (!(b & 0x80)) return result;
    }
    return std::nullopt;
}

// A DWARF EH pointer of encoding `enc` at `off`, without applying pcrel/datarel; advances `off`.
// LEB128-encoded pointers aren't used by GNU ld / lld for these fields and are rejected.
std::optional<uint64_t> read_encoded(std::span<const uint8_t> d, uint64_t& off, uint8_t enc) {
    std::optional<uint64_t> v;
    uint64_t n = 0;
    switch (enc & 0x0F) {
        case 0x00: case 0x04: n = 8; v = rd<uint64_t>(d, off); break;                      // absptr, udata8
        case 0x0C: n = 8; if (auto x = rd<int64_t>(d, off)) v = static_cast<uint64_t>(*x); break;
        case 0x02: n = 2; if (auto x = rd<uint16_t>(d, off)) v = *x; break;
        case 0x0A: n = 2; if (auto x = rd<int16_t>(d, off)) v = static_cast<uint64_t>(int64_t{*x}); break;
        case 0x03: n = 4; if (auto x = rd<uint32_t>(d, off)) v = *x; break;
        case 0x0B: n = 4; if (auto x = rd<int32_t>(d, off)) v = static_cast<uint64_t>(int64_t{*x}); break;
        default: return std::nullopt;
    }
    off += n;
    return v;
}

// The FDE pointer encoding (augmentation 'R') of the CIE at file offset `cie`; absptr if none.
std::optional<uint8_t> cie_fde_encoding(std::span<const uint8_t> d, uint64_t cie) {
    const auto length = rd<uint32_t>(d, cie);
    const auto id = rd<uint32_t>(d, cie + 4);
    const auto version = rd<uint8_t>(d, cie + 8);
    if (!length || *length == 0xFFFFFFFF || !id || *id != 0 || !version) return std::nullopt;
    uint64_t p = cie + 9;
    const std::string_view aug = cstr_at(d, p);
    p += aug.size() + 1;
    if (aug.empty() || aug[0] != 'z') return uint8_t{0x00};
    if (!read_uleb(d, p) || !read_uleb(d, p)) return std::nullopt;   // code / data alignment
    if (*version == 1) ++p; else if (!read_uleb(d, p)) return std::nullopt; // return address register
    if (!read_uleb(d, p)) return std::nullopt;                       // augmentation data length
    for (const char c : aug.substr(1)) {
        if (c == 'R') return rd<uint8_t>(d, p);
        if (c == 'L') { ++p; continue; }
        if (c == 'P') {
            const auto penc = rd<uint8_t>(d, p++);
            if (!penc || !read_encoded(d, p, *penc)) return std::nullopt;
            continue;
        }
        if (c == 'S' || c == 'B' || c == 'G') continue;
        return std::nullopt;
    }
    return uint8_t{0x00};
}

} // namespace

bool ElfImage::has_elf_magic(std::span<const uint8_t> data) {
    return data.size() >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F';
}

std::unique_ptr<ElfImage> ElfImage::parse(std::span<const uint8_t> data, std::string& error) {
    Timer timer("ELF parse");
    if (!has_elf_magic(data) || data.size() < 64) { error = "not an ELF file"; return nullptr; }
    if (data[4] != 2) { error = "not 64-bit (ELFCLASS64 required)"; return nullptr; }
    if (data[5] != 1) { error = "big-endian"; return nullptr; }

    const uint16_t type = *rd<uint16_t>(data, 0x10);
    const uint16_t machine = *rd<uint16_t>(data, 0x12);
    if (machine != EM_X86_64) { error = "machine " + std::to_string(machine) + " is not x86-64"; return nullptr; }
    if (type != ET_EXEC && type != ET_DYN) { error = "type " + std::to_string(type) + " is not an executable"; return nullptr; }

    const uint64_t phoff = *rd<uint64_t>(data, 0x20);
    const uint64_t shoff = *rd<uint64_t>(data, 0x28);
    const uint16_t phentsize = *rd<uint16_t>(data, 0x36);
    const uint16_t phnum = *rd<uint16_t>(data, 0x38);
    const uint16_t shentsize = *rd<uint16_t>(data, 0x3A);
    const uint16_t shnum = *rd<uint16_t>(data, 0x3C);
    uint32_t shstrndx = *rd<uint16_t>(data, 0x3E);
    if (shoff == 0 || shnum == 0 || shentsize != 64 || shoff > data.size() ||
        (data.size() - shoff) / 64 < shnum) {
        error = "no section headers";
        return nullptr;
    }
    if (shstrndx == 0xFFFF) shstrndx = *rd<uint32_t>(data, shoff + 0x28); // SHN_XINDEX: in section 0's sh_link

    auto img = std::unique_ptr<ElfImage>(new ElfImage(data));
    img->m_pie = type == ET_DYN;

    // Image base: the lowest PT_LOAD address (0 for a PIE).
    bool have_load = false;
    for (uint16_t i = 0; phentsize == 56 && i < phnum; ++i) {
        const uint64_t ph = phoff + uint64_t{i} * 56;
        const auto p_type = rd<uint32_t>(data, ph);
        const auto p_vaddr = rd<uint64_t>(data, ph + 0x10);
        if (!p_type || !p_vaddr) break;
        if (*p_type != PT_LOAD) continue;
        img->m_image_base = have_load ? std::min(img->m_image_base, *p_vaddr) : *p_vaddr;
        have_load = true;
    }

    std::vector<uint32_t> name_offsets;
    for (uint16_t i = 0; i < shnum; ++i) {
        const uint64_t sh = shoff + uint64_t{i} * 64; // in bounds: checked above
        RawSection s;
        name_offsets.push_back(*rd<uint32_t>(data, sh));
        s.type = *rd<uint32_t>(data, sh + 4);
        s.flags = *rd<uint64_t>(data, sh + 8);
        s.addr = *rd<uint64_t>(data, sh + 0x10);
        s.offset = *rd<uint64_t>(data, sh + 0x18);
        s.size = *rd<uint64_t>(data, sh + 0x20);
        s.link = *rd<uint32_t>(data, sh + 0x28);
        s.entsize = *rd<uint64_t>(data, sh + 0x38);
        img->m_raw.push_back(std::move(s));
    }
    if (shstrndx < img->m_raw.size()) {
        const RawSection names = img->m_raw[shstrndx];
        for (size_t i = 0; i < img->m_raw.size(); ++i) {
            if (name_offsets[i] < names.size) {
                img->m_raw[i].name = std::string(cstr_at(data, names.offset + name_offsets[i]));
            }
        }
    }

    // Loaded sections become Image sections (RVA relative to the image base).
    for (const auto& s : img->m_raw) {
        if (!(s.flags & SHF_ALLOC) || s.addr < img->m_image_base) continue;
        const uint64_t rva = s.addr - img->m_image_base;
        if (rva > 0xFFFFFFFF || s.size > 0xFFFFFFFF - rva) continue;
        uint64_t file_size = 0;
        if (s.type != SHT_NOBITS && s.offset <= data.size() && s.offset <= 0xFFFFFFFF) {
            file_size = std::min<uint64_t>(s.size, data.size() - s.offset);
        }
        img->m_sections.push_back(Section{
            s.name,
            static_cast<uint32_t>(rva),
            static_cast<uint32_t>(s.size),
            static_cast<uint32_t>(file_size ? s.offset : 0),
            static_cast<uint32_t>(file_size)
        });
    }
    DBG("[ELF] base=0x", std::hex, img->m_image_base, std::dec, " sections=", img->m_raw.size(),
        " loaded=", img->m_sections.size());
    return img;
}

const Section* ElfImage::find_section(std::string_view name) const {
    for (const auto& s : m_sections) {
        if (s.name == name) return &s;
    }
    return nullptr;
}

const ElfImage::RawSection* ElfImage::find_raw(std::string_view name) const {
    for (const auto& s : m_raw) {
        if (s.name == name) return &s;
    }
    return nullptr;
}

int64_t ElfImage::va_to_file_offset(uint64_t va) const {
    if (va < m_image_base) return -1;
    const uint64_t rva = va - m_image_base;
    for (const auto& s : m_sections) {
        if (s.file_size == 0 || rva < s.virtual_address || rva - s.virtual_address >= s.file_size) continue;
        return static_cast<int64_t>(s.file_offset) + static_cast<int64_t>(rva - s.virtual_address);
    }
    return -1;
}

void ElfImage::build_relocation_index() const {
    m_relocs_built = true;
    for (const auto& s : m_raw) {
        if (s.type != SHT_RELA || !(s.flags & SHF_ALLOC) || s.entsize != 24 || s.offset > m_data.size()) continue;
        const uint64_t count = std::min<uint64_t>(s.size, m_data.size() - s.offset) / 24;
        for (uint64_t i = 0; i < count; ++i) {
            const uint64_t e = s.offset + i * 24;
            const uint64_t r_offset = *rd<uint64_t>(m_data, e);
            const uint64_t r_info = *rd<uint64_t>(m_data, e + 8);
            const uint64_t addend = *rd<uint64_t>(m_data, e + 16);
            if ((r_info & 0xFFFFFFFF) == R_X86_64_RELATIVE) m_relative.emplace_back(r_offset, addend);
        }
    }
    std::sort(m_relative.begin(), m_relative.end());
    DBG("[ELF] R_X86_64_RELATIVE relocations: ", m_relative.size());
}

// PIE stores pointers as 0 and lets the loader write base + addend (R_X86_64_RELATIVE).
// With the link-time base we report, the value is the addend. Packed RELR relocations keep
// the link-time address in the file, so the plain read is already right for them.
std::optional<uint64_t> ElfImage::read_pointer_va(uint64_t va) const {
    if (!m_relocs_built) build_relocation_index();
    const auto it = std::lower_bound(m_relative.begin(), m_relative.end(), std::make_pair(va, uint64_t{0}));
    if (it != m_relative.end() && it->first == va) return it->second;
    const int64_t off = va_to_file_offset(va);
    if (off < 0) return std::nullopt;
    return rd<uint64_t>(m_data, static_cast<uint64_t>(off));
}

// The pc_range of the FDE at `fde_va`, decoding the field size from its CIE.
std::optional<uint64_t> ElfImage::fde_pc_range(uint64_t fde_va) const {
    const int64_t fde = va_to_file_offset(fde_va);
    if (fde < 0) return std::nullopt;
    uint64_t p = static_cast<uint64_t>(fde);
    const auto length = rd<uint32_t>(m_data, p);
    const auto cie_delta = rd<uint32_t>(m_data, p + 4);
    if (!length || *length == 0xFFFFFFFF || !cie_delta || *cie_delta == 0 || *cie_delta > p + 4) return std::nullopt;
    const auto enc = cie_fde_encoding(m_data, p + 4 - *cie_delta);
    if (!enc) return std::nullopt;
    p += 8;
    if (!read_encoded(m_data, p, *enc)) return std::nullopt;   // pc_begin
    return read_encoded(m_data, p, *enc & 0x0F);                // pc_range: same size, no pcrel
}

// GNU ld and lld write .eh_frame_hdr with a sorted (initial location, FDE address) table,
// both 4-byte signed offsets from the section start (DW_EH_PE_datarel | sdata4). That table
// plays the role of PE's .pdata. Other layouts: no function bounds (callers fall back to a radius).
std::vector<FunctionRange> ElfImage::function_ranges_containing(uint64_t va) const {
    const RawSection* hdr = find_raw(".eh_frame_hdr");
    if (!hdr || hdr->type == SHT_NOBITS) return {};
    const auto version = rd<uint8_t>(m_data, hdr->offset);
    const auto ptr_enc = rd<uint8_t>(m_data, hdr->offset + 1);
    const auto count_enc = rd<uint8_t>(m_data, hdr->offset + 2);
    const auto table_enc = rd<uint8_t>(m_data, hdr->offset + 3);
    if (!version || !ptr_enc || !count_enc || !table_enc || *version != 1 || *table_enc != 0x3B) return {};
    uint64_t p = hdr->offset + 4;
    if (!read_encoded(m_data, p, *ptr_enc)) return {};          // eh_frame_ptr (unused)
    const auto count = read_encoded(m_data, p, *count_enc);
    if (!count || p > m_data.size() || (m_data.size() - p) / 8 < *count) return {};
    const uint64_t table = p;
    auto entry = [&](uint64_t i, uint64_t field) {
        return hdr->addr + static_cast<uint64_t>(int64_t{*rd<int32_t>(m_data, table + i * 8 + field * 4)});
    };

    uint64_t lo = 0, hi = *count; // last entry whose initial location <= va
    while (lo < hi) {
        const uint64_t mid = lo + (hi - lo) / 2;
        if (entry(mid, 0) <= va) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return {};
    const uint64_t begin = entry(lo - 1, 0);
    const auto range = fde_pc_range(entry(lo - 1, 1));
    if (!range || va >= begin + *range) return {};
    return {FunctionRange{begin, begin + *range}};
}

// A data object `name` of `size` bytes from .symtab (unstripped binaries), then .dynsym.
std::optional<uint64_t> ElfImage::find_symbol(std::string_view name, size_t size) const {
    for (const uint32_t table_type : {SHT_SYMTAB, SHT_DYNSYM}) {
        for (const auto& s : m_raw) {
            if (s.type != table_type || s.entsize != 24 || s.link >= m_raw.size() || s.offset > m_data.size()) continue;
            const RawSection& strtab = m_raw[s.link];
            const uint64_t count = std::min<uint64_t>(s.size, m_data.size() - s.offset) / 24;
            for (uint64_t i = 0; i < count; ++i) {
                const uint64_t e = s.offset + i * 24;
                const uint32_t st_name = *rd<uint32_t>(m_data, e);
                const uint8_t st_info = *rd<uint8_t>(m_data, e + 4);
                const uint64_t st_value = *rd<uint64_t>(m_data, e + 8);
                const uint64_t st_size = *rd<uint64_t>(m_data, e + 16);
                if ((st_info & 0x0F) != STT_OBJECT || st_size != size || st_name >= strtab.size) continue;
                if (cstr_at(m_data, strtab.offset + st_name) == name) {
                    DBG("[ELF] symbol '", name, "' at VA=0x", std::hex, st_value, std::dec);
                    return st_value;
                }
            }
        }
    }
    return std::nullopt;
}
