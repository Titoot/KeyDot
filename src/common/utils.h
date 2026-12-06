#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "config.h"

// PE and WASM fields are little-endian and are read with memcpy into native integers.
static_assert(std::endian::native == std::endian::little,
              "KeyDot requires a little-endian host (x86-64, ARM64, ...)");

// Helper for debug printing
template<typename... Args>
void DBG(Args&&... args) {
    if (is_debug_enabled()) {
        (std::cout << ... << args) << std::endl;
    }
}

std::string hex_string(const std::vector<uint8_t>& data);

std::string hex_string(std::span<const uint8_t> data);

// Boyer-Moore-Horspool byte-string search. Portable replacement for
// std::boyer_moore(_horspool)_searcher, which older libc++ (Xcode < 16) lacks.
class BytePattern {
public:
    explicit BytePattern(std::span<const uint8_t> needle);
    explicit BytePattern(std::string_view needle);

    // First occurrence in [first, last), or `last` if there is none.
    const uint8_t* find(const uint8_t* first, const uint8_t* last) const;
    const char* find(const char* first, const char* last) const;

    size_t size() const { return m_needle.size(); }

private:
    std::vector<uint8_t> m_needle;
    std::array<size_t, 256> m_skip{};
};