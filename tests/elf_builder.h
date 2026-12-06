#pragma once
// Builds small synthetic x86-64 ELF images for tests: ET_DYN, one PT_LOAD at VA 0,
// file offset == VA. One function in .text loads the key the way Godot does
// (size argument, then a RIP-relative reference to the key) and references the anchor string.

#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace elf_test {

constexpr uint64_t kText = 0x1000, kFuncSize = 0x40;
constexpr uint64_t kRodata = 0x2000, kEhHdr = 0x2400, kEhFrame = 0x2480;
constexpr uint64_t kData = 0x3000, kRela = 0x3100;
constexpr uint64_t kSymtab = 0x3200, kStrtab = 0x3300, kShstrtab = 0x3380, kShdrs = 0x3400;
constexpr uint64_t kKeyPtrVa = kData;      // 8-byte pointer slot: 0 in the file, relocated to kKeyVa
constexpr uint64_t kKeyVa = kData + 0x10;  // the 32-byte key
constexpr uint16_t kSectionCount = 11;

constexpr std::array<uint8_t, 32> kKey = {
    0x9A, 0xF1, 0x07, 0xC3, 0x5E, 0x88, 0xB2, 0x14, 0xE6, 0x0D, 0x93, 0xAF, 0x71, 0xC8, 0x2B, 0xF4,
    0x86, 0x1F, 0xD5, 0x3A, 0xBE, 0x92, 0x08, 0xE1, 0x7C, 0xA3, 0x16, 0xFB, 0xC0, 0x8D, 0x55, 0x9E};
constexpr char kAnchor[] = "Can't open encrypted pack directory.";

// Godot-Secure: FileAccessEncrypted::open_and_parse with its derivation loop, as GCC emits it
// for `token_key.write[i] = ((((TOKEN[i] ^ key[i]) + key[i]) ^ 248) + key[i])`.
constexpr uint64_t kGsFunc = kText + 0x40;
constexpr uint64_t kGsMarker = kRodata + 0x40, kGsCondition = kRodata + 0x80, kGsToken = kRodata + 0xC0;
constexpr char kGsMarkerText[] = "(With Godot Secure)";
constexpr char kGsConditionText[] = "Condition \"p_key.size() != 32\" is true.";
constexpr std::array<uint8_t, 32> kGsTokenBytes = {
    0xC9, 0xA5, 0x4D, 0xE3, 0xEC, 0x4E, 0x11, 0xA0, 0x01, 0xF1, 0xC2, 0xD3, 0xD0, 0x4D, 0xD8, 0x0B,
    0xD9, 0xF3, 0x50, 0xBF, 0x32, 0xB3, 0xF5, 0xA5, 0xD5, 0x52, 0xE8, 0x00, 0x2E, 0xFE, 0x13, 0xE4};

inline std::array<uint8_t, 32> gs_expected_key() {
    std::array<uint8_t, 32> out{};
    for (size_t i = 0; i < 32; ++i) {
        const int t = kGsTokenBytes[i], k = kKey[i];
        out[i] = static_cast<uint8_t>((((t ^ k) + k) ^ 248) + k);
    }
    return out;
}

enum class KeyLoad { Lea, PointerViaRelocation, SsePair, SsePairHighFirst, None };

struct Options {
    KeyLoad key_load = KeyLoad::Lea;
    bool anchor = true;          // reference the anchor string from the function
    bool pie = true;             // ET_DYN; false = ET_EXEC
    bool absolute_anchor = false; // reference the anchor as `mov ecx, imm32` (non-PIE style)
    bool godot_secure = false;   // add a Godot-Secure open_and_parse (absolute_anchor: non-PIE code)
    bool symbol = true;          // .symtab entry for script_encryption_key
    uint8_t ei_class = 2;        // 2 = ELFCLASS64
    uint8_t ei_data = 1;         // 1 = little-endian
    uint16_t machine = 62;       // EM_X86_64
    bool section_headers = true;
};

inline std::vector<uint8_t> build(const Options& o = {}) {
    std::vector<uint8_t> f(kShdrs + kSectionCount * 64, 0);
    auto put = [&](uint64_t off, const void* p, size_t n) { std::memcpy(f.data() + off, p, n); };
    auto put8 = [&](uint64_t off, uint8_t v) { f[off] = v; };
    auto put16 = [&](uint64_t off, uint16_t v) { put(off, &v, 2); };
    auto put32 = [&](uint64_t off, uint32_t v) { put(off, &v, 4); };
    auto put64 = [&](uint64_t off, uint64_t v) { put(off, &v, 8); };
    auto rel32 = [](uint64_t from, uint64_t to) { return static_cast<uint32_t>(to - from); };

    // ELF header
    const uint8_t ident[] = {0x7F, 'E', 'L', 'F', o.ei_class, o.ei_data, 1, 0};
    put(0, ident, sizeof ident);
    put16(0x10, o.pie ? 3 : 2);                      // ET_DYN or ET_EXEC
    put16(0x12, o.machine);
    put32(0x14, 1);                                  // EV_CURRENT
    put64(0x18, kText);                              // e_entry
    put64(0x20, 0x40);                               // e_phoff
    put64(0x28, o.section_headers ? kShdrs : 0);     // e_shoff
    put16(0x34, 64);                                 // e_ehsize
    put16(0x36, 56);                                 // e_phentsize
    put16(0x38, 1);                                  // e_phnum
    put16(0x3A, 64);                                 // e_shentsize
    put16(0x3C, o.section_headers ? kSectionCount : 0);
    put16(0x3E, kSectionCount - 1);                  // e_shstrndx: .shstrtab is last

    // PT_LOAD covering the image at VA 0
    put32(0x40, 1);                                  // PT_LOAD
    put32(0x44, 5);                                  // R+X
    put64(0x60, kShdrs);                             // p_filesz
    put64(0x68, kShdrs);                             // p_memsz
    put64(0x70, 0x1000);                             // p_align

    // .text: [kText, kText + kFuncSize)
    uint64_t pc = kText;
    auto emit = [&](std::initializer_list<uint8_t> bytes) { for (uint8_t b : bytes) f[pc++] = b; };
    emit({0xBE, 0x20, 0x00, 0x00, 0x00});                                         // mov esi, 20h
    if (o.key_load == KeyLoad::Lea) {
        emit({0x48, 0x8D, 0x05}); put32(pc, rel32(pc + 4, kKeyVa)); pc += 4;        // lea rax, [rip+key]
    } else if (o.key_load == KeyLoad::PointerViaRelocation) {
        emit({0x48, 0x8B, 0x05}); put32(pc, rel32(pc + 4, kKeyPtrVa)); pc += 4;     // mov rax, [rip+key_ptr]
    } else if (o.key_load == KeyLoad::SsePair) {                                    // GCC, Godot 4.7:
        emit({0xF3, 0x0F, 0x6F, 0x1D}); put32(pc, rel32(pc + 4, kKeyVa)); pc += 4;      // movdqu xmm3, [rip+key]
        emit({0xF3, 0x0F, 0x6F, 0x25}); put32(pc, rel32(pc + 4, kKeyVa + 16)); pc += 4; // movdqu xmm4, [rip+key+16]
    } else if (o.key_load == KeyLoad::SsePairHighFirst) {                           // Clang, Godot 4.7:
        emit({0x0F, 0x28, 0x05}); put32(pc, rel32(pc + 4, kKeyVa + 16)); pc += 4;      // movaps xmm0, [rip+key+16]
        emit({0x0F, 0x11, 0x40, 0x10});                                                 // movups [rax+0x10], xmm0
        emit({0x0F, 0x28, 0x05}); put32(pc, rel32(pc + 4, kKeyVa)); pc += 4;           // movaps xmm0, [rip+key]
    }
    if (o.anchor && !o.absolute_anchor) {
        emit({0x48, 0x8D, 0x0D}); put32(pc, rel32(pc + 4, kRodata)); pc += 4;       // lea rcx, [rip+anchor]
    } else if (o.anchor) {
        emit({0xB9}); put32(pc, static_cast<uint32_t>(kRodata)); pc += 4;           // mov ecx, offset anchor
    }
    emit({0xC3});                                                                   // ret
    while (pc < kText + kFuncSize) f[pc++] = 0xCC;

    if (o.godot_secure) {
        pc = kGsFunc;
        if (o.absolute_anchor) {
            emit({0xB9}); put32(pc, static_cast<uint32_t>(kGsCondition)); pc += 4;        // mov ecx, offset cond
        } else {
            emit({0x48, 0x8D, 0x0D}); put32(pc, rel32(pc + 4, kGsCondition)); pc += 4;   // lea rcx, [rip+cond]
            emit({0x48, 0x8D, 0x35}); put32(pc, rel32(pc + 4, kGsToken)); pc += 4;       // lea rsi, [rip+TOKEN]
        }
        emit({0x45, 0x31, 0xFF});                                                       // xor r15d, r15d
        const uint64_t loop = pc;
        emit({0x43, 0x0F, 0xB6, 0x04, 0x3C});                                           // movzx eax, byte [r12+r15]
        if (o.absolute_anchor) {
            emit({0x45, 0x0F, 0xB6, 0xB7}); put32(pc, static_cast<uint32_t>(kGsToken)); pc += 4; // movzx r14d, byte [r15+TOKEN]
        } else {
            emit({0x46, 0x0F, 0xB6, 0x34, 0x3E});                                       // movzx r14d, byte [rsi+r15]
        }
        emit({0x41, 0x31, 0xC6});                                                       // xor r14d, eax
        emit({0x41, 0x01, 0xC6});                                                       // add r14d, eax
        emit({0x41, 0x83, 0xF6, 0xF8});                                                 // xor r14d, -8
        emit({0x41, 0x01, 0xC6});                                                       // add r14d, eax
        emit({0x46, 0x88, 0x34, 0x3A});                                                 // mov [rdx+r15], r14b
        emit({0x49, 0x83, 0xC7, 0x01});                                                 // add r15, 1
        emit({0x49, 0x83, 0xFF, 0x20});                                                 // cmp r15, 20h
        emit({0x75, static_cast<uint8_t>(loop - (pc + 2))});                            // jne loop
        emit({0xC3});                                                                   // ret
        while (pc < kGsFunc + kFuncSize) f[pc++] = 0xCC;
        put(kGsMarker, kGsMarkerText, sizeof kGsMarkerText);
        put(kGsCondition, kGsConditionText, sizeof kGsConditionText);
        put(kGsToken, kGsTokenBytes.data(), kGsTokenBytes.size());
    }

    // .rodata: the anchor string
    put(kRodata, kAnchor, sizeof kAnchor);

    // .data: pointer slot (stays 0 in the file) and the key
    put(kKeyVa, kKey.data(), kKey.size());

    // .rela.dyn: R_X86_64_RELATIVE for the pointer slot, addend = key VA
    put64(kRela, kKeyPtrVa);
    put64(kRela + 8, 8);
    put64(kRela + 16, kKeyVa);

    // .eh_frame: CIE (augmentation "zR", FDE pointers pcrel|sdata4), one FDE, terminator
    put32(kEhFrame, 0x14);                            // CIE length
    put32(kEhFrame + 4, 0);                           // CIE id
    put8(kEhFrame + 8, 1);                            // version
    put(kEhFrame + 9, "zR", 3);                       // augmentation + NUL
    put8(kEhFrame + 12, 1);                           // code alignment (uleb 1)
    put8(kEhFrame + 13, 0x78);                        // data alignment (sleb -8)
    put8(kEhFrame + 14, 16);                          // return address register
    put8(kEhFrame + 15, 1);                           // augmentation data length
    put8(kEhFrame + 16, 0x1B);                        // R: DW_EH_PE_pcrel | DW_EH_PE_sdata4
    const uint64_t fde = kEhFrame + 0x18;
    put32(fde, 0x14);                                 // FDE length
    put32(fde + 4, static_cast<uint32_t>(fde + 4 - kEhFrame)); // CIE pointer
    put32(fde + 8, rel32(fde + 8, kText));            // pc_begin (pcrel)
    put32(fde + 12, static_cast<uint32_t>(kFuncSize));// pc_range
    put8(fde + 16, 0);                                // augmentation data length
    const uint64_t fde2 = fde + 0x18;                 // second FDE (Godot-Secure function)
    if (o.godot_secure) {
        put32(fde2, 0x14);
        put32(fde2 + 4, static_cast<uint32_t>(fde2 + 4 - kEhFrame));
        put32(fde2 + 8, rel32(fde2 + 8, kGsFunc));
        put32(fde2 + 12, static_cast<uint32_t>(kFuncSize));
    }
    // then a zero terminator (already 0)

    // .eh_frame_hdr: version 1, eh_frame_ptr pcrel|sdata4, count udata4, table datarel|sdata4
    put8(kEhHdr, 1); put8(kEhHdr + 1, 0x1B); put8(kEhHdr + 2, 0x03); put8(kEhHdr + 3, 0x3B);
    put32(kEhHdr + 4, rel32(kEhHdr + 4, kEhFrame));
    put32(kEhHdr + 8, o.godot_secure ? 2 : 1);
    put32(kEhHdr + 12, rel32(kEhHdr, kText));         // initial location
    put32(kEhHdr + 16, rel32(kEhHdr, fde));           // FDE address
    if (o.godot_secure) {
        put32(kEhHdr + 20, rel32(kEhHdr, kGsFunc));
        put32(kEhHdr + 24, rel32(kEhHdr, fde2));
    }

    // .strtab / .symtab (entry 0 is the null symbol)
    put(kStrtab + 1, "script_encryption_key", 22);
    if (o.symbol) {
        const uint64_t sym = kSymtab + 24;
        put32(sym, 1);                                // st_name
        put8(sym + 4, 0x11);                          // STB_GLOBAL | STT_OBJECT
        put16(sym + 6, 3);                            // st_shndx: .data
        put64(sym + 8, kKeyVa);                       // st_value
        put64(sym + 16, 32);                          // st_size
    }

    // Section headers (index 0 stays null)
    struct Sh { const char* name; uint32_t type; uint64_t flags, addr, offset, size; uint32_t link; uint64_t entsize; };
    const Sh shs[] = {
        {".text", 1, 0x6, kText, kText, o.godot_secure ? 2 * kFuncSize : kFuncSize, 0, 0}, // PROGBITS, ALLOC|EXEC
        {".rodata", 1, 0x2, kRodata, kRodata, 0x100, 0, 0},
        {".data", 1, 0x3, kData, kData, 0x80, 0, 0},               // ALLOC|WRITE
        {".bss", 8, 0x3, kData + 0x80, kData + 0x80, 0x80, 0, 0},  // NOBITS
        {".eh_frame_hdr", 1, 0x2, kEhHdr, kEhHdr, o.godot_secure ? 28u : 20u, 0, 0},
        {".eh_frame", 1, 0x2, kEhFrame, kEhFrame, o.godot_secure ? 0x4Cu : 0x34u, 0, 0},
        {".rela.dyn", 4, 0x2, kRela, kRela, 24, 0, 24},            // RELA
        {".symtab", 2, 0, 0, kSymtab, 48, 9, 24},                  // SYMTAB, link .strtab
        {".strtab", 3, 0, 0, kStrtab, 0x20, 0, 0},
        {".shstrtab", 3, 0, 0, kShstrtab, 0, 0, 0},                // size set below
    };
    std::string shstr(1, '\0');
    for (size_t i = 0; i < std::size(shs); ++i) {
        const Sh& s = shs[i];
        const uint64_t h = kShdrs + (i + 1) * 64;
        put32(h, static_cast<uint32_t>(shstr.size()));
        shstr += s.name;
        shstr += '\0';
        put32(h + 4, s.type);
        put64(h + 8, s.flags);
        put64(h + 0x10, s.addr);
        put64(h + 0x18, s.offset);
        put64(h + 0x20, std::string_view(s.name) == ".shstrtab" ? shstr.size() : s.size);
        put32(h + 0x28, s.link);
        put64(h + 0x30, 1);
        put64(h + 0x38, s.entsize);
    }
    put(kShstrtab, shstr.data(), shstr.size());
    return f;
}

} // namespace elf_test
