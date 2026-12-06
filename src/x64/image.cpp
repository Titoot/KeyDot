#include "x64/image.h"
#include "common/utils.h"

std::optional<std::vector<uint8_t>> Image::read_va(uint64_t va, size_t size) const {
    const int64_t offset = va_to_file_offset(va);
    const auto raw = get_raw_data();
    if (offset < 0 || static_cast<size_t>(offset) + size > raw.size()) {
        DBG("[READ] read_va(0x", std::hex, va, ", ", std::dec, size, ") failed: out of bounds.");
        return std::nullopt;
    }
    const auto start = raw.begin() + offset;
    return std::vector<uint8_t>(start, start + static_cast<std::ptrdiff_t>(size));
}
