#include "check.h"
#include "elf_builder.h"
#include "elf/elf_image.h"

#include <algorithm>

using namespace elf_test;

namespace {
std::unique_ptr<ElfImage> parse_ok(const std::vector<uint8_t>& bytes) {
    std::string error;
    auto img = ElfImage::parse(bytes, error);
    if (!img) std::cerr << "parse failed: " << error << "\n";
    return img;
}

std::string parse_error(const std::vector<uint8_t>& bytes) {
    std::string error;
    auto img = ElfImage::parse(bytes, error);
    return img ? std::string("<parsed>") : error;
}
} // namespace

TEST(elf_rejects_unsupported_files) {
    CHECK_EQ(parse_error(std::vector<uint8_t>(64, 0)), std::string("not an ELF file"));
    Options o32; o32.ei_class = 1;
    CHECK_EQ(parse_error(build(o32)), std::string("not 64-bit (ELFCLASS64 required)"));
    Options obe; obe.ei_data = 2;
    CHECK_EQ(parse_error(build(obe)), std::string("big-endian"));
    Options oarm; oarm.machine = 183;
    CHECK_EQ(parse_error(build(oarm)), std::string("machine 183 is not x86-64"));
    Options onosh; onosh.section_headers = false;
    CHECK_EQ(parse_error(build(onosh)), std::string("no section headers"));
    CHECK(parse_ok(build()) != nullptr);
}

TEST(elf_sections_roles_and_mapping) {
    const auto bytes = build();
    auto img = parse_ok(bytes);
    if (!img) return;
    CHECK(img->abi() == Abi::SysV);
    CHECK_EQ(img->get_image_base(), uint64_t{0});
    CHECK(img->code_section() && img->code_section()->name == ".text");
    CHECK(img->rodata_section() && img->rodata_section()->name == ".rodata");
    const Section* data = img->find_section(".data");
    CHECK(data && img->is_data_section(*data) && !img->is_rodata_section(*data));
    CHECK(img->find_section(".symtab") == nullptr);                 // not loaded
    CHECK_EQ(img->va_to_file_offset(kKeyVa), static_cast<int64_t>(kKeyVa));
    CHECK_EQ(img->va_to_file_offset(kData + 0x90), int64_t{-1});    // .bss has no file bytes
    const auto key = img->read_va(kKeyVa, 32);
    CHECK(key && std::equal(key->begin(), key->end(), kKey.begin()));
}

TEST(elf_pointer_reads_apply_relative_relocations) {
    const auto bytes = build();
    auto img = parse_ok(bytes);
    if (!img) return;
    const auto raw = img->read_va(kKeyPtrVa, 8);
    CHECK(raw && std::all_of(raw->begin(), raw->end(), [](uint8_t b) { return b == 0; })); // 0 in the file
    CHECK_EQ(img->read_pointer_va(kKeyPtrVa), std::optional<uint64_t>(kKeyVa));            // relocated
    CHECK_EQ(img->read_pointer_va(kKeyVa).has_value(), true);                              // plain read
}

TEST(elf_function_ranges_from_eh_frame) {
    const auto bytes = build();
    auto img = parse_ok(bytes);
    if (!img) return;
    const auto ranges = img->function_ranges_containing(kText + 0xC);
    CHECK_EQ(ranges.size(), size_t{1});
    if (ranges.size() == 1) {
        CHECK_EQ(ranges[0].begin_va, kText);
        CHECK_EQ(ranges[0].end_va, kText + kFuncSize);
    }
    CHECK(img->function_ranges_containing(kText + kFuncSize + 0x10).empty()); // past the function
    CHECK(img->function_ranges_containing(kText - 1).empty());                // before any function
}

TEST(elf_find_symbol) {
    const auto bytes = build();
    auto img = parse_ok(bytes);
    if (!img) return;
    CHECK_EQ(img->find_symbol("script_encryption_key", 32), std::optional<uint64_t>(kKeyVa));
    CHECK(!img->find_symbol("script_encryption_key", 16));   // wrong size
    CHECK(!img->find_symbol("other_symbol", 32));
    Options nosym; nosym.symbol = false;
    const auto stripped = build(nosym);
    auto img2 = parse_ok(stripped);
    CHECK(img2 && !img2->find_symbol("script_encryption_key", 32));
}
