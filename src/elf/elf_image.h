#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

struct ElfLoadSegment {
    uint64_t virtual_address = 0;
    uint64_t memory_size = 0;
    uint64_t file_offset = 0;
    uint64_t file_size = 0;
    uint32_t flags = 0;
};

class ELFImage {
public:
    static std::optional<ELFImage> parse(std::span<const uint8_t> data);

    std::span<const uint8_t> get_raw_data() const { return m_data; }
    const std::vector<ElfLoadSegment>& get_load_segments() const { return m_segments; }
    uint16_t get_type() const { return m_type; }

    std::optional<size_t> va_to_file_offset(uint64_t va, size_t size = 1) const;
    std::optional<std::span<const uint8_t>> read_va(uint64_t va, size_t size) const;
    std::optional<uint64_t> read_u64_va(uint64_t va) const;
    bool is_readable_data(uint64_t va, size_t size) const;

private:
    explicit ELFImage(std::span<const uint8_t> data) : m_data(data) {}
    void parse_relocations();
    void add_relocation_table(uint64_t address, uint64_t size, uint64_t entry_size, bool with_addend);
    void add_relocation(uint64_t offset, uint64_t info, int64_t addend, bool has_addend);

    std::span<const uint8_t> m_data;
    std::vector<ElfLoadSegment> m_segments;
    std::unordered_map<uint64_t, uint64_t> m_relative_relocations;
    uint16_t m_type = 0;
    uint64_t m_program_header_offset = 0;
    uint16_t m_program_header_entry_size = 0;
    uint16_t m_program_header_count = 0;
    uint64_t m_section_header_offset = 0;
    uint16_t m_section_header_entry_size = 0;
    uint16_t m_section_header_count = 0;
};
