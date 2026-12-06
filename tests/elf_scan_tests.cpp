#include "check.h"
#include "elf_builder.h"
#include "common/utils.h"
#include "elf/elf_image.h"
#include "keydot/elf_scanner.h"
#include "x64/key_scanner.h"

#include <filesystem>
#include <fstream>
#include <sstream>

using namespace elf_test;

namespace {

// Redirects std::cout for the lifetime of the object.
class CoutCapture {
public:
    CoutCapture() : m_old(std::cout.rdbuf(m_buf.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(m_old); }
    std::string str() const { return m_buf.str(); }
private:
    std::ostringstream m_buf;
    std::streambuf* m_old;
};

struct ScanResult {
    int code;
    std::string out;
};

ScanResult scan(const Options& o) {
    const auto bytes = build(o);
    std::string error;
    auto img = ElfImage::parse(bytes, error);
    if (!img) return {-1, error};
    CoutCapture cap;
    const int code = scan_x64_image(*img);
    return {code, cap.str()};
}

const std::string kKeyLine = "32-byte (hex)    : " + hex_string(std::span<const uint8_t>(kKey));

} // namespace

TEST(elf_scan_finds_key_via_lea) {
    const auto r = scan(Options{});
    CHECK_EQ(r.code, 0);
    CHECK(r.out.find(kKeyLine) != std::string::npos);
    CHECK(r.out.find("Anchor           : Can't open encrypted pack directory.") != std::string::npos);
}

TEST(elf_scan_finds_key_through_relocated_pointer) {
    Options o; o.key_load = KeyLoad::PointerViaRelocation;
    const auto r = scan(o);
    CHECK_EQ(r.code, 0);
    CHECK(r.out.find(kKeyLine) != std::string::npos);
}

TEST(elf_scan_finds_key_in_non_pie_executable) {
    // Non-PIE GCC code loads the anchor's address as an immediate and copies the key with
    // two SSE loads (seen in a Godot 4.7.2 linuxbsd release template).
    Options o; o.pie = false; o.absolute_anchor = true; o.key_load = KeyLoad::SsePair; o.symbol = false;
    const auto r = scan(o);
    CHECK_EQ(r.code, 0);
    CHECK(r.out.find(kKeyLine) != std::string::npos);
    CHECK(r.out.find("Anchor           : Can't open encrypted pack directory.") != std::string::npos);
}

TEST(elf_scan_finds_key_copied_high_half_first) {
    // Clang copies the key's upper 16 bytes first (seen in a Godot 4.7.2 linuxbsd template).
    Options o; o.pie = false; o.absolute_anchor = true; o.key_load = KeyLoad::SsePairHighFirst; o.symbol = false;
    const auto r = scan(o);
    CHECK_EQ(r.code, 0);
    CHECK(r.out.find(kKeyLine) != std::string::npos);
}

// Godot-Secure on ELF: the effective key from the derivation loop, with the token referenced
// through `lea` (PIE) or as an absolute displacement `[r15+TOKEN]` (non-PIE GCC, as in a
// Godot 4.7.2 linuxbsd template patched by Godot-Secure).
void check_godot_secure(bool non_pie) {
    Options o; o.godot_secure = true; o.pie = !non_pie; o.absolute_anchor = non_pie; o.symbol = false;
    o.key_load = KeyLoad::SsePair;
    const auto r = scan(o);
    const auto want = gs_expected_key();
    CHECK_EQ(r.code, 0);
    CHECK(r.out.find("Godot-Secure     : detected") != std::string::npos);
    CHECK(r.out.find("Effective key    : " + hex_string(std::span<const uint8_t>(want))) != std::string::npos);
    if (r.code != 0) std::cerr << r.out;
}

TEST(elf_godot_secure_pie) { check_godot_secure(false); }
TEST(elf_godot_secure_non_pie) { check_godot_secure(true); }

TEST(elf_absolute_anchor_needs_non_pie) {
    // In a PIE an immediate equal to the anchor's address is not a reference to it.
    Options o; o.pie = true; o.absolute_anchor = true; o.key_load = KeyLoad::SsePair; o.symbol = false;
    CHECK_EQ(scan(o).code, 4);
}

TEST(elf_scan_falls_back_to_symbol) {
    Options o; o.key_load = KeyLoad::None; o.anchor = false;
    const auto r = scan(o);
    CHECK_EQ(r.code, 0);
    CHECK(r.out.find("Source           : symbol table (script_encryption_key)") != std::string::npos);
    CHECK(r.out.find(kKeyLine) != std::string::npos);
}

TEST(elf_scan_reports_missing_key) {
    Options o; o.key_load = KeyLoad::None; o.anchor = false; o.symbol = false;
    CHECK_EQ(scan(o).code, 4);
}

TEST(elf_scan_file_end_to_end) {
    const auto path = std::filesystem::temp_directory_path() / "keydot_elf_test.bin";
    {
        const auto bytes = build();
        std::ofstream f(path, std::ios::binary);
        f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    int code = -1;
    std::string out;
    {
        CoutCapture cap;
        code = scan_elf_file(path.string());
        out = cap.str();
    }
    std::filesystem::remove(path);
    CHECK_EQ(code, 0);
    CHECK(out.find(kKeyLine) != std::string::npos);
}
