#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// A section of a loaded image. `virtual_address` is relative to Image::get_image_base();
// `file_size` is 0 for sections without file bytes (e.g. ELF .bss).
struct Section {
    std::string name;
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t file_offset;
    uint32_t file_size;
};

// A [begin_va, end_va) code range of one function.
struct FunctionRange {
    uint64_t begin_va;
    uint64_t end_va;
};

// Calling convention of the image's code. Decides which register carries the second
// argument (Win64: rdx, SysV: rsi) and which registers a call may clobber.
enum class Abi { Win64, SysV };

// What KeyDot's x86-64 analysis needs from an executable image (PE or ELF).
class Image {
public:
    virtual ~Image() = default;

    virtual Abi abi() const = 0;
    virtual uint64_t get_image_base() const = 0;
    virtual const std::vector<Section>& get_sections() const = 0;
    virtual std::span<const uint8_t> get_raw_data() const = 0;

    // Section roles. code: the main code section; rodata: where string literals live;
    // data: writable or relocated data (where the key and pointers to it live).
    virtual const Section* code_section() const = 0;
    virtual const Section* rodata_section() const = 0;
    virtual bool is_data_section(const Section& s) const = 0;
    virtual bool is_rodata_section(const Section& s) const = 0;

    // File offset of `va`, or -1 if no file bytes back it.
    virtual int64_t va_to_file_offset(uint64_t va) const = 0;

    // The 8-byte pointer stored at `va` as the loaded program sees it (ELF applies
    // relocations; PE returns the file bytes).
    virtual std::optional<uint64_t> read_pointer_va(uint64_t va) const = 0;

    // Code ranges of the function containing `va` (the first one contains `va`), or
    // empty if the image has no usable function table for it.
    virtual std::vector<FunctionRange> function_ranges_containing(uint64_t va) const = 0;

    // True if code may load addresses as absolute 32-bit immediates (`mov r32, imm32`), as
    // non-PIE ELF executables do for string literals. PE and PIE code uses RIP-relative `lea`.
    virtual bool code_uses_absolute_addresses() const { return false; }

    // VA of a data object `name` of `size` bytes from the image's symbol table, if any.
    virtual std::optional<uint64_t> find_symbol(std::string_view /*name*/, size_t /*size*/) const {
        return std::nullopt;
    }

    // `size` bytes at `va`, if they are all backed by the file.
    std::optional<std::vector<uint8_t>> read_va(uint64_t va, size_t size) const;
};
