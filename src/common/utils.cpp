#include "utils.h"
#include <iomanip>
#include <sstream>
#include <cstring>

static std::atomic<bool> g_debug_enabled{false};
static std::atomic<bool> g_timer_enabled{false};

bool is_debug_enabled() { return g_debug_enabled.load(std::memory_order_relaxed); }
void set_debug_enabled(bool enabled) { g_debug_enabled.store(enabled, std::memory_order_relaxed); }

bool is_timer_enabled() { return g_timer_enabled.load(std::memory_order_relaxed); }
void set_timer_enabled(bool enabled) { g_timer_enabled.store(enabled, std::memory_order_relaxed); }


std::string hex_string(const std::vector<uint8_t>& data) {
    return hex_string(std::span<const uint8_t>(data));
}

std::string hex_string(std::span<const uint8_t> data) {
    std::stringstream ss;
    ss << std::hex << std::uppercase << std::setfill('0');
    for (auto byte : data) {
        ss << std::setw(2) << static_cast<int>(byte);
    }
    return ss.str();
}
BytePattern::BytePattern(std::span<const uint8_t> needle)
    : m_needle(needle.begin(), needle.end()) {
    const size_t n = m_needle.size();
    m_skip.fill(n == 0 ? 1 : n);
    for (size_t i = 0; i + 1 < n; ++i) {
        m_skip[m_needle[i]] = n - 1 - i;
    }
}

BytePattern::BytePattern(std::string_view needle)
    : BytePattern(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(needle.data()), needle.size())) {}

const uint8_t* BytePattern::find(const uint8_t* first, const uint8_t* last) const {
    const size_t n = m_needle.size();
    if (n == 0) return first;
    if (last < first || static_cast<size_t>(last - first) < n) return last;
    if (n == 1) {
        const void* hit = std::memchr(first, m_needle[0], static_cast<size_t>(last - first));
        return hit ? static_cast<const uint8_t*>(hit) : last;
    }

    const uint8_t* const needle = m_needle.data();
    const uint8_t last_byte = needle[n - 1];
    const uint8_t* const stop = last - n; // last valid start position
    for (const uint8_t* p = first; p <= stop; ) {
        const uint8_t c = p[n - 1];
        if (c == last_byte && std::memcmp(p, needle, n - 1) == 0) return p;
        p += m_skip[c];
    }
    return last;
}

const char* BytePattern::find(const char* first, const char* last) const {
    auto* hit = find(reinterpret_cast<const uint8_t*>(first), reinterpret_cast<const uint8_t*>(last));
    return reinterpret_cast<const char*>(hit);
}
