#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <span>
#include <memory>
#include <optional>

#include "x64/image.h"

class PEImage final : public Image {
public:
    static std::unique_ptr<PEImage> parse(std::span<const uint8_t> data);

    // Disable copy/move operations for simplicity
    PEImage(const PEImage&) = delete;
    PEImage& operator=(const PEImage&) = delete;

    bool is_pe64() const { return m_is_pe64; }

    // --- Image ---
    Abi abi() const override { return Abi::Win64; }
    uint64_t get_image_base() const override { return m_image_base; }
    const std::vector<Section>& get_sections() const override { return m_sections; }
    std::span<const uint8_t> get_raw_data() const override { return m_data; }
    const Section* code_section() const override { return get_section(".text"); }
    const Section* rodata_section() const override { return get_section(".rdata"); }
    bool is_data_section(const Section& s) const override { return s.name.rfind(".data", 0) == 0; }
    bool is_rodata_section(const Section& s) const override { return s.name.rfind(".rdata", 0) == 0; }
    int64_t va_to_file_offset(uint64_t va) const override;
    std::optional<uint64_t> read_pointer_va(uint64_t va) const override { return read_u64_va(va); }

    // Code ranges of the function containing `va`, using .pdata. The first range is
    // the contiguous group of entries around `va` that belong to the same function;
    // if that group is a split-off chunk, the primary function's group follows.
    // Empty if `va` isn't covered by .pdata.
    std::vector<FunctionRange> function_ranges_containing(uint64_t va) const override;

    // --- PE specifics ---
    const Section* get_section(const std::string& name) const;
    std::optional<uint64_t> read_u64_va(uint64_t va) const;

    // Number of RUNTIME_FUNCTION entries in the exception directory (.pdata).
    size_t function_entry_count() const { return m_pdata_count; }

private:
    struct RuntimeFunction {
        uint32_t begin_rva;
        uint32_t end_rva;
        uint32_t unwind_rva;
    };

    explicit PEImage(std::span<const uint8_t> data);
    int64_t rva_to_file_offset(uint32_t rva) const;
    RuntimeFunction runtime_function_at(size_t index) const;
    std::optional<size_t> runtime_function_index_for(uint32_t rva) const;
    RuntimeFunction resolve_primary(RuntimeFunction rf) const;
    FunctionRange function_group_range(size_t index) const;

    std::span<const uint8_t> m_data;
    size_t m_pdata_offset = 0;
    size_t m_pdata_count = 0;
    std::vector<Section> m_sections;
    uint64_t m_image_base = 0;
    bool m_is_pe64 = false;
};