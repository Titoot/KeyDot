#pragma once

#include "x64/image.h"

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// A 64-bit little-endian x86-64 ELF executable or PIE, read through its section headers.
class ElfImage final : public Image {
public:
    static bool has_elf_magic(std::span<const uint8_t> data);

    // Returns nullptr and sets `error` if `data` isn't a supported ELF.
    static std::unique_ptr<ElfImage> parse(std::span<const uint8_t> data, std::string& error);

    ElfImage(const ElfImage&) = delete;
    ElfImage& operator=(const ElfImage&) = delete;

    // --- Image ---
    Abi abi() const override { return Abi::SysV; }
    uint64_t get_image_base() const override { return m_image_base; }
    const std::vector<Section>& get_sections() const override { return m_sections; }
    std::span<const uint8_t> get_raw_data() const override { return m_data; }
    const Section* code_section() const override { return find_section(".text"); }
    const Section* rodata_section() const override { return find_section(".rodata"); }
    bool is_data_section(const Section& s) const override { return s.name.rfind(".data", 0) == 0; }
    bool is_rodata_section(const Section& s) const override { return s.name.rfind(".rodata", 0) == 0; }
    int64_t va_to_file_offset(uint64_t va) const override;
    std::optional<uint64_t> read_pointer_va(uint64_t va) const override;
    std::vector<FunctionRange> function_ranges_containing(uint64_t va) const override;
    std::optional<uint64_t> find_symbol(std::string_view name, size_t size) const override;
    bool code_uses_absolute_addresses() const override { return !m_pie; }

    // A loaded (SHF_ALLOC) section by exact name.
    const Section* find_section(std::string_view name) const;

private:
    // Section header fields KeyDot uses, for every section (loaded or not).
    struct RawSection {
        std::string name;
        uint32_t type = 0;
        uint64_t flags = 0, addr = 0, offset = 0, size = 0;
        uint32_t link = 0;
        uint64_t entsize = 0;
    };

    explicit ElfImage(std::span<const uint8_t> data) : m_data(data) {}
    const RawSection* find_raw(std::string_view name) const;
    std::optional<uint64_t> fde_pc_range(uint64_t fde_va) const;
    void build_relocation_index() const;

    std::span<const uint8_t> m_data;
    uint64_t m_image_base = 0;
    bool m_pie = true; // ET_DYN; ET_EXEC code is linked at a fixed address
    std::vector<RawSection> m_raw;
    std::vector<Section> m_sections; // SHF_ALLOC sections

    mutable bool m_relocs_built = false;
    mutable std::vector<std::pair<uint64_t, uint64_t>> m_relative; // (r_offset, addend), sorted
};
