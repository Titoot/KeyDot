#include "elf_image.h"

#include "common/utils.h"

#include <elf.h>
#include <cstring>
#include <limits>

namespace {
bool range_is_valid(size_t total_size, uint64_t offset, uint64_t length) {
    return offset <= total_size && length <= total_size - offset;
}

template <typename T>
bool read_object(std::span<const uint8_t> data, uint64_t offset, T& value) {
    if (!range_is_valid(data.size(), offset, sizeof(T))) return false;
    std::memcpy(&value, data.data() + static_cast<size_t>(offset), sizeof(T));
    return true;
}
}

std::optional<ELFImage> ELFImage::parse(std::span<const uint8_t> data) {
    if (data.size() < sizeof(Elf64_Ehdr)) return std::nullopt;

    Elf64_Ehdr header{};
    if (!read_object(data, 0, header) ||
        std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
        header.e_ident[EI_CLASS] != ELFCLASS64 ||
        header.e_ident[EI_DATA] != ELFDATA2LSB ||
        header.e_machine != EM_X86_64 ||
        (header.e_type != ET_EXEC && header.e_type != ET_DYN)) {
        return std::nullopt;
    }

    if (header.e_phentsize < sizeof(Elf64_Phdr) ||
        !range_is_valid(data.size(), header.e_phoff,
                        static_cast<uint64_t>(header.e_phentsize) * header.e_phnum)) {
        return std::nullopt;
    }

    ELFImage image(data);
    image.m_type = header.e_type;
    image.m_program_header_offset = header.e_phoff;
    image.m_program_header_entry_size = header.e_phentsize;
    image.m_program_header_count = header.e_phnum;
    image.m_section_header_offset = header.e_shoff;
    image.m_section_header_entry_size = header.e_shentsize;
    image.m_section_header_count = header.e_shnum;

    for (uint16_t i = 0; i < header.e_phnum; ++i) {
        const uint64_t offset = header.e_phoff + static_cast<uint64_t>(i) * header.e_phentsize;
        Elf64_Phdr program_header{};
        if (!read_object(data, offset, program_header)) return std::nullopt;
        if (program_header.p_type != PT_LOAD) continue;
        if (program_header.p_filesz > program_header.p_memsz ||
            !range_is_valid(data.size(), program_header.p_offset, program_header.p_filesz)) {
            return std::nullopt;
        }
        image.m_segments.push_back({
            program_header.p_vaddr,
            program_header.p_memsz,
            program_header.p_offset,
            program_header.p_filesz,
            program_header.p_flags
        });
    }

    if (image.m_segments.empty()) return std::nullopt;
    image.parse_relocations();
    return image;
}

std::optional<size_t> ELFImage::va_to_file_offset(uint64_t va, size_t size) const {
    for (const auto& segment : m_segments) {
        if (va < segment.virtual_address) continue;
        const uint64_t delta = va - segment.virtual_address;
        if (delta > segment.file_size || size > segment.file_size - delta) continue;
        const uint64_t offset = segment.file_offset + delta;
        if (offset > std::numeric_limits<size_t>::max() ||
            !range_is_valid(m_data.size(), offset, size)) continue;
        return static_cast<size_t>(offset);
    }
    return std::nullopt;
}

std::optional<std::span<const uint8_t>> ELFImage::read_va(uint64_t va, size_t size) const {
    auto offset = va_to_file_offset(va, size);
    if (!offset) return std::nullopt;
    return m_data.subspan(*offset, size);
}

std::optional<uint64_t> ELFImage::read_u64_va(uint64_t va) const {
    auto relocation = m_relative_relocations.find(va);
    if (relocation != m_relative_relocations.end()) return relocation->second;

    auto bytes = read_va(va, sizeof(uint64_t));
    if (!bytes) return std::nullopt;
    uint64_t value = 0;
    std::memcpy(&value, bytes->data(), sizeof(value));
    return value;
}

bool ELFImage::is_readable_data(uint64_t va, size_t size) const {
    for (const auto& segment : m_segments) {
        if ((segment.flags & PF_R) == 0 || (segment.flags & PF_X) != 0 || va < segment.virtual_address) continue;
        const uint64_t delta = va - segment.virtual_address;
        if (delta <= segment.file_size && size <= segment.file_size - delta) return true;
    }
    return false;
}

void ELFImage::add_relocation(uint64_t offset, uint64_t info, int64_t addend, bool has_addend) {
    if (ELF64_R_TYPE(info) != R_X86_64_RELATIVE) return;
    if (!has_addend) {
        auto bytes = read_va(offset, sizeof(uint64_t));
        if (!bytes) return;
        std::memcpy(&addend, bytes->data(), sizeof(uint64_t));
    }
    m_relative_relocations[offset] = static_cast<uint64_t>(addend);
}

void ELFImage::add_relocation_table(uint64_t address, uint64_t size, uint64_t entry_size, bool with_addend) {
    const uint64_t expected_size = with_addend ? sizeof(Elf64_Rela) : sizeof(Elf64_Rel);
    if (entry_size < expected_size || size % entry_size != 0) return;
    auto table_offset = va_to_file_offset(address, static_cast<size_t>(size));
    if (!table_offset) return;

    for (uint64_t i = 0; i < size; i += entry_size) {
        if (with_addend) {
            Elf64_Rela relocation{};
            if (!read_object(m_data, *table_offset + i, relocation)) break;
            add_relocation(relocation.r_offset, relocation.r_info, relocation.r_addend, true);
        } else {
            Elf64_Rel relocation{};
            if (!read_object(m_data, *table_offset + i, relocation)) break;
            add_relocation(relocation.r_offset, relocation.r_info, 0, false);
        }
    }
}

void ELFImage::parse_relocations() {
    if (m_section_header_count != 0 && m_section_header_entry_size >= sizeof(Elf64_Shdr) &&
        range_is_valid(m_data.size(), m_section_header_offset,
                       static_cast<uint64_t>(m_section_header_entry_size) * m_section_header_count)) {
        for (uint16_t i = 0; i < m_section_header_count; ++i) {
            const uint64_t offset = m_section_header_offset + static_cast<uint64_t>(i) * m_section_header_entry_size;
            Elf64_Shdr section{};
            if (!read_object(m_data, offset, section)) break;
            if (section.sh_type == SHT_RELA) {
                add_relocation_table(section.sh_addr, section.sh_size, section.sh_entsize, true);
            } else if (section.sh_type == SHT_REL) {
                add_relocation_table(section.sh_addr, section.sh_size, section.sh_entsize, false);
            }
        }
    }

    // Section headers can be removed from stripped executables. Dynamic tags
    // still describe the relocation tables needed to resolve PIE data pointers.
    for (uint16_t i = 0; i < m_program_header_count; ++i) {
        const uint64_t offset = m_program_header_offset + static_cast<uint64_t>(i) * m_program_header_entry_size;
        Elf64_Phdr program_header{};
        if (!read_object(m_data, offset, program_header)) break;
        if (program_header.p_type != PT_DYNAMIC || program_header.p_filesz < sizeof(Elf64_Dyn)) continue;

        bool has_rela = false, has_rel = false, has_plt = false;
        uint64_t rela = 0, rela_size = 0, rela_entry = sizeof(Elf64_Rela);
        uint64_t rel = 0, rel_size = 0, rel_entry = sizeof(Elf64_Rel);
        uint64_t plt = 0, plt_size = 0, plt_entry = 0;
        for (uint64_t cursor = 0; cursor + sizeof(Elf64_Dyn) <= program_header.p_filesz; cursor += sizeof(Elf64_Dyn)) {
            Elf64_Dyn dynamic{};
            if (!read_object(m_data, program_header.p_offset + cursor, dynamic) || dynamic.d_tag == DT_NULL) break;
            switch (dynamic.d_tag) {
                case DT_RELA: rela = dynamic.d_un.d_ptr; has_rela = true; break;
                case DT_RELASZ: rela_size = dynamic.d_un.d_val; break;
                case DT_RELAENT: rela_entry = dynamic.d_un.d_val; break;
                case DT_REL: rel = dynamic.d_un.d_ptr; has_rel = true; break;
                case DT_RELSZ: rel_size = dynamic.d_un.d_val; break;
                case DT_RELENT: rel_entry = dynamic.d_un.d_val; break;
                case DT_JMPREL: plt = dynamic.d_un.d_ptr; has_plt = true; break;
                case DT_PLTRELSZ: plt_size = dynamic.d_un.d_val; break;
                case DT_PLTREL: plt_entry = dynamic.d_un.d_val; break;
                default: break;
            }
        }
        if (has_rela) add_relocation_table(rela, rela_size, rela_entry, true);
        if (has_rel) add_relocation_table(rel, rel_size, rel_entry, false);
        if (has_plt && plt_entry == DT_RELA) add_relocation_table(plt, plt_size, sizeof(Elf64_Rela), true);
        if (has_plt && plt_entry == DT_REL) add_relocation_table(plt, plt_size, sizeof(Elf64_Rel), false);
    }
}
