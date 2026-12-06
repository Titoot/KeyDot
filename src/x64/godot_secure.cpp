#include "x64/godot_secure.h"
#include "x64/patterns.h"
#include "common/timer.h"
#include "common/utils.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <functional>
#include <iomanip>
#include <map>
#include <sstream>
#include <vector>

namespace {

constexpr uint32_t kStockPackMagic = 0x43504447;      // "GDPC"
constexpr uint32_t kStockEncryptedMagic = 0x43454447; // "GDEC"

struct CodeRange {
    uint64_t begin_va;
    uint64_t end_va;
};

// Pointer to `size` raw bytes at `va`, or nullptr if they aren't all in the file.
const uint8_t* bytes_at(const Image& pe, uint64_t va, size_t size) {
    const int64_t off = pe.va_to_file_offset(va);
    if (off < 0 || static_cast<size_t>(off) + size > pe.get_raw_data().size()) return nullptr;
    return pe.get_raw_data().data() + off;
}

bool in_section(const Image& pe, const Section& s, uint64_t va, size_t size = 1) {
    const uint64_t begin = pe.get_image_base() + s.virtual_address;
    return va >= begin && va + size <= begin + std::max(s.virtual_size, s.file_size);
}

std::vector<CodeRange> function_of(const Image& pe, uint64_t va) {
    std::vector<CodeRange> ranges;
    for (const auto& f : pe.function_ranges_containing(va)) ranges.push_back({f.begin_va, f.end_va});
    return ranges;
}

uint32_t rd32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// ---------------------------------------------------------------------------------------------
// Magic tags: `cmp eax, imm32` / `cmp r32, imm32` + a conditional jump, imm32 being 4 tag chars.
// ---------------------------------------------------------------------------------------------

bool is_tag_char(uint8_t c) {
    return std::isalnum(c) || c == '_' || c == '-';
}

std::optional<uint32_t> find_magic_compare(const Image& pe, const std::vector<CodeRange>& fn) {
    std::map<uint32_t, int> counts;
    std::vector<uint32_t> order;
    for (const auto& r : fn) {
        const size_t n = static_cast<size_t>(r.end_va - r.begin_va);
        const uint8_t* p = bytes_at(pe, r.begin_va, n);
        if (!p) continue;
        for (size_t i = 0; i + 8 <= n; ++i) {
            size_t imm = 0;
            if (p[i] == 0x3D) imm = i + 1;                                     // cmp eax, imm32
            else if (p[i] == 0x81 && (p[i + 1] & 0xF8) == 0xF8) imm = i + 2;   // cmp r32, imm32
            else continue;
            if (imm + 6 > n || !std::all_of(p + imm, p + imm + 4, is_tag_char)) continue;
            const uint8_t* j = p + imm + 4;
            const bool jcc = (j[0] >= 0x70 && j[0] <= 0x7F) || (j[0] == 0x0F && (j[1] & 0xF0) == 0x80);
            if (!jcc) continue;
            const uint32_t v = rd32(p + imm);
            if (counts[v]++ == 0) order.push_back(v);
        }
    }
    if (order.empty()) return std::nullopt;
    uint32_t best = order.front();
    for (uint32_t v : order) {
        if (counts[v] > counts[best]) best = v;
    }
    return best;
}

// Calls `visit` for each function containing a `lea reg, [rip+X]` to the string `needle` in
// .rdata, lazily, until `visit` returns true.
template <typename Visit>
void for_each_function_referencing(const Image& pe, const Section& text, const Section& rdata,
                                   std::string_view needle, Visit visit) {
    std::vector<uint64_t> seen;
    for (size_t hit : find_subsequence(pe.get_raw_data(), rdata.file_offset, rdata.file_size, needle)) {
        const uint64_t str_va = pe.get_image_base() + rdata.virtual_address + (hit - rdata.file_offset);
        for (uint64_t site = find_next_lea_to_target_va(pe, text, str_va); site != 0;
             site = find_next_lea_to_target_va(pe, text, str_va, site)) {
            const auto fn = function_of(pe, site);
            if (fn.empty() || std::find(seen.begin(), seen.end(), fn.front().begin_va) != seen.end()) continue;
            seen.push_back(fn.front().begin_va);
            if (visit(fn)) return;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// A tiny x86-64 evaluator for Godot-Secure's derivation loop body:
//     token_key.write[i] = (uint8_t)(<random mix of key_ptr[i], Security::TOKEN[i], consts>);
// It starts at the `lea reg, [rip+TOKEN]`, follows straight-line code (fall-through on
// conditional branches; Win64 calls clobber volatile registers) and stops at the byte store of
// a value computed from token[i] and key[i]. Anything it doesn't understand aborts the run.
//
// Data bytes are evaluated concretely (one run per i). Pointers are tracked as linear forms over
// symbols (the unknown entry value of each register, loaded pointers, ...), so both addressing
// styles resolve: GCC's `TOKEN + idx` and MSVC's strength-reduced `(TOKEN - key) + key_cursor`.
// A byte load whose address has constant part TOKEN is token[i]; one whose address is purely
// symbolic (no constant part, not the stack) is key[i].
// ---------------------------------------------------------------------------------------------

constexpr int RSP = 4;

using Terms = std::vector<std::pair<int, int64_t>>; // (symbol, coefficient), sorted by symbol

struct Val {
    uint64_t v = 0;     // concrete value, or the constant part of a linear form
    unsigned known = 0; // known low bits of v (concrete values only)
    Terms terms;        // non-empty: v + sum(coef * symbol), exact
    bool taint = false; // computed from token[i] / key[i]
    std::string expr;   // for display, when tainted
};

uint64_t width_mask(int w) {
    return w == 64 ? ~0ull : ((1ull << w) - 1);
}

Val constant(uint64_t v) {
    Val r;
    r.v = v;
    r.known = 64;
    return r;
}

Val symbol(int id) {
    Val r;
    r.terms = {{id, 1}};
    return r;
}

// True if `a` is an exactly known address: a constant or a linear form.
bool exact(const Val& a) {
    return !a.taint && (!a.terms.empty() || a.known >= 64);
}

Terms merge_terms(const Terms& a, const Terms& b, int64_t b_sign) {
    std::map<int, int64_t> m;
    for (const auto& [s, c] : a) m[s] += c;
    for (const auto& [s, c] : b) m[s] += b_sign * c;
    Terms out;
    for (const auto& [s, c] : m) {
        if (c != 0) out.emplace_back(s, c);
    }
    return out;
}

// a + sign*b on 64-bit exact values; nullopt if either is not exact.
std::optional<Val> linear_add(const Val& a, const Val& b, int64_t sign) {
    if (!exact(a) || !exact(b)) return std::nullopt;
    Val r;
    r.v = a.v + static_cast<uint64_t>(sign) * b.v;
    r.terms = merge_terms(a.terms, b.terms, sign);
    r.known = r.terms.empty() ? 64 : 0;
    return r;
}

std::optional<Val> linear_scale(const Val& a, int64_t k) {
    if (!exact(a)) return std::nullopt;
    Val r = a;
    r.v = a.v * static_cast<uint64_t>(k);
    for (auto& t : r.terms) t.second *= k;
    return r;
}

std::string show(const Val& a) {
    if (a.taint) return a.expr;
    if (a.terms.empty() && a.known >= 8) {
        std::ostringstream ss;
        ss << "0x" << std::hex << std::uppercase << a.v;
        return ss.str();
    }
    return "?";
}

struct ModRM {
    int mod = 0, reg = 0, rm = 0;
    bool mem = false, rip = false;
    int base = -1, index = -1, scale = 1;
    int64_t disp = 0;
};

class DerivationEmulator {
public:
    DerivationEmulator(const Image& pe, uint64_t token_va, uint8_t token_byte, uint8_t key_byte)
        : pe_(pe), token_va_(token_va), t_(token_byte), k_(key_byte), abi_(pe.abi()) {
        for (int r = 0; r < 16; ++r) regs_[r] = symbol(r); // unknown entry values
    }

    // Conditional branches can't be decided (flags are unknown), so the fall-through is tried
    // first and, if that path dies (a noreturn error call ending in int3, ret, unsupported code),
    // the most recent untried branch is resumed: a depth-first search under a total step budget.
    // MSVC places e.g. Vector::write's bounds and copy-on-write checks so that the fall-through
    // is the error path.
    std::optional<uint8_t> run(uint64_t start_va) {
        struct Fork { DerivationEmulator state; uint64_t va; };
        std::vector<Fork> forks;
        forks.push_back({*this, start_va});
        int budget = kStepBudget;
        while (!forks.empty() && budget > 0) {
            Fork f = std::move(forks.back());
            forks.pop_back();
            if (const auto r = f.state.walk(f.va, forks, budget)) {
                formula_ = f.state.formula_;
                return r;
            }
        }
        return std::nullopt;
    }

    const std::string& formula() const { return formula_; }

private:
    static constexpr int kPathSteps = 128;   // per path, from the start
    static constexpr int kStepBudget = 2048; // over all paths of one run
    static constexpr size_t kMaxForks = 32;

    template <typename Forks>
    std::optional<uint8_t> walk(uint64_t va, Forks& forks, int& budget) {
        while (path_steps_ < kPathSteps && budget > 0) {
            ++path_steps_;
            --budget;
            const uint8_t* code = bytes_at(pe_, va, 16);
            if (!code) return std::nullopt;
            code_ = code;
            p_ = 0;
            branch_target_.reset();
            const auto next = step(va);
            if (done_) return result_;
            if (!next) return std::nullopt;
            if (branch_target_ && forks.size() < kMaxForks) {
                DerivationEmulator taken = *this;
                taken.branch_target_.reset();
                forks.push_back({std::move(taken), *branch_target_});
            }
            va = *next;
        }
        return std::nullopt;
    }

    // --- decoding helpers ---
    uint8_t byte() { return code_[p_++]; }
    int32_t imm32() { const int32_t v = static_cast<int32_t>(rd32(code_ + p_)); p_ += 4; return v; }
    int8_t imm8() { return static_cast<int8_t>(code_[p_++]); }
    int16_t imm16() { int16_t v; std::memcpy(&v, code_ + p_, 2); p_ += 2; return v; }

    ModRM modrm() {
        ModRM m;
        const uint8_t b = byte();
        m.mod = b >> 6;
        m.reg = ((b >> 3) & 7) | (rex_r_ ? 8 : 0);
        const int rm = b & 7;
        if (m.mod == 3) {
            m.rm = rm | (rex_b_ ? 8 : 0);
            return m;
        }
        m.mem = true;
        if (rm == 4) {
            const uint8_t sib = byte();
            const int idx = ((sib >> 3) & 7) | (rex_x_ ? 8 : 0);
            m.scale = 1 << (sib >> 6);
            m.index = idx == 4 ? -1 : idx;
            if ((sib & 7) == 5 && m.mod == 0) {
                m.disp = imm32();
            } else {
                m.base = (sib & 7) | (rex_b_ ? 8 : 0);
            }
        } else if (rm == 5 && m.mod == 0) {
            m.rip = true;
            m.disp = imm32();
        } else {
            m.base = rm | (rex_b_ ? 8 : 0);
        }
        if (m.mod == 1) m.disp = imm8();
        else if (m.mod == 2) m.disp = imm32();
        return m;
    }

    Val fresh() { return symbol(next_symbol_++); }

    // --- register file ---
    Val get(int reg, int w) const {
        if (w == 8 && !rex_ && reg >= 4 && reg < 8) { // AH, CH, DH, BH
            const Val& r = regs_[reg - 4];
            Val out;
            out.v = (r.v >> 8) & 0xFF;
            out.known = r.terms.empty() ? (r.known >= 16 ? 8 : (r.known > 8 ? r.known - 8 : 0)) : 0;
            out.taint = r.taint;
            out.expr = r.expr;
            return out;
        }
        const Val& r = regs_[reg];
        if (w == 64) return r;
        if (!r.terms.empty()) return Val{}; // part of a symbolic pointer: opaque
        Val out = r;
        out.v &= width_mask(w);
        out.known = std::min<unsigned>(out.known, w);
        return out;
    }

    void set(int reg, int w, Val v) {
        // An unknown full-width value gets its own symbol, so it can still take part in address
        // arithmetic (e.g. a loop index zeroed before the derivation starts).
        if (w >= 32 && !v.taint) {
            const bool concrete = v.terms.empty() && v.known >= static_cast<unsigned>(w);
            if (!concrete && (w == 32 || v.terms.empty())) {
                regs_[reg] = fresh();
                return;
            }
        }
        if (w == 64) {
            regs_[reg] = std::move(v);
            return;
        }
        if (!v.terms.empty()) v = Val{}; // truncated pointer: opaque
        v.v &= width_mask(w);
        v.known = std::min<unsigned>(v.known, w);
        if (w == 8 && !rex_ && reg >= 4 && reg < 8) {
            Val& r = regs_[reg - 4];
            if (!r.terms.empty()) r = Val{};
            r.v = (r.v & ~0xFF00ull) | (v.v << 8);
            r.known = r.known < 8 ? r.known : (v.known < 8 ? 8 : std::max(r.known, 16u));
            r.taint = r.taint || v.taint;
            if (v.taint) r.expr = v.expr;
            return;
        }
        Val& r = regs_[reg];
        if (w == 32) {
            r = v;
            r.known = v.known >= 32 ? 64 : v.known;
            return;
        }
        // 8 / 16: merge into the low bits
        if (!r.terms.empty()) r = Val{};
        const uint64_t m = width_mask(w);
        const unsigned kw = static_cast<unsigned>(w);
        r.v = (r.v & ~m) | v.v;
        r.known = v.known < kw ? v.known : std::max(r.known, kw);
        r.taint = r.taint || v.taint;
        if (v.taint) r.expr = v.expr;
    }

    void call_clobber() {
        if (abi_ == Abi::Win64) {
            for (int reg : {0, 1, 2, 8, 9, 10, 11}) regs_[reg] = fresh();  // volatile registers
            for (auto it = stack_.begin(); it != stack_.end();) {          // callee may use home space
                it = (it->first < 0x20) ? stack_.erase(it) : std::next(it);
            }
        } else {
            for (int reg : {0, 1, 2, 6, 7, 8, 9, 10, 11}) regs_[reg] = fresh(); // SysV caller-saved
        }
    }

    // --- memory ---
    std::optional<Val> address(const ModRM& m, uint64_t insn_end) const {
        if (m.rip) return constant(insn_end + m.disp);
        std::optional<Val> a = constant(static_cast<uint64_t>(m.disp));
        if (m.base >= 0) a = linear_add(*a, regs_[m.base], 1);
        if (a && m.index >= 0) {
            auto x = linear_scale(regs_[m.index], m.scale);
            a = x ? linear_add(*a, *x, 1) : std::nullopt;
        }
        return a;
    }

    static bool is_stack(const Val& a) {
        return a.terms.size() == 1 && a.terms[0].first == RSP && a.terms[0].second == 1;
    }

    std::optional<Val> read_mem(const ModRM& m, int w, uint64_t insn_end) {
        const auto a = address(m, insn_end);
        if (!a) return Val{};
        if (is_stack(*a)) {
            auto it = stack_.find(static_cast<int64_t>(a->v));
            if (it == stack_.end()) return w == 64 ? fresh() : Val{};
            Val out = it->second;
            if (w != 64) {
                if (!out.terms.empty()) return Val{};
                out.v &= width_mask(w);
                out.known = std::min<unsigned>(out.known, w);
            }
            return out;
        }
        if (w == 8 && a->v == token_va_) { // Security::TOKEN[i]
            read_t_ = true;
            Val t = constant(t_);
            t.taint = true;
            t.expr = "token[i]";
            return t;
        }
        if (w == 8 && a->v == 0 && !a->terms.empty()) { // key_ptr[i]
            read_k_ = true;
            Val k = constant(k_);
            k.taint = true;
            k.expr = "key[i]";
            return k;
        }
        if (a->terms.empty()) { // constant address: read the image (e.g. masks in .rdata)
            if (w == 64) {
                if (const auto v = pe_.read_pointer_va(a->v)) return constant(*v);
            } else if (const uint8_t* p = bytes_at(pe_, a->v, w / 8)) {
                uint64_t v = 0;
                std::memcpy(&v, p, w / 8);
                return constant(v);
            }
        }
        return w == 64 ? fresh() : Val{};
    }

    // Returns false if the store ends the run with an error.
    bool write_mem(const ModRM& m, int w, const Val& v, uint64_t insn_end) {
        const auto a = address(m, insn_end);
        if (a && is_stack(*a)) {
            Val slot = v;
            if (w != 64) {
                if (!slot.terms.empty()) slot = Val{};
                slot.known = std::min<unsigned>(slot.known, w);
            }
            stack_[static_cast<int64_t>(a->v)] = slot;
            return true;
        }
        if (w == 8 && v.taint) { // token_key.write[i] = ...
            if (v.known < 8 || !read_t_ || !read_k_) return false;
            result_ = static_cast<uint8_t>(v.v);
            formula_ = v.expr;
            done_ = true;
        }
        return true;
    }

    std::optional<Val> read_rm(const ModRM& m, int w, uint64_t insn_end) {
        if (m.mem) return read_mem(m, w, insn_end);
        return get(m.rm, w);
    }

    bool write_rm(const ModRM& m, int w, const Val& v, uint64_t insn_end) {
        if (m.mem) return write_mem(m, w, v, insn_end);
        set(m.rm, w, v);
        return true;
    }

    // --- arithmetic ---
    static Val alu(int op, const Val& a, const Val& b, int w, bool same_reg) {
        if (same_reg && (op == 5 || op == 6)) return constant(0); // sub/xor reg, reg
        if (!a.terms.empty() || !b.terms.empty()) { // pointer arithmetic
            if (w == 64 && (op == 0 || op == 5)) {
                if (auto r = linear_add(a, b, op == 0 ? 1 : -1)) return *r;
            }
            return Val{};
        }
        Val r;
        const char* sym = "?";
        switch (op) {
            case 0: r.v = a.v + b.v; sym = "+"; break;
            case 1: r.v = a.v | b.v; sym = "|"; break;
            case 4: r.v = a.v & b.v; sym = "&"; break;
            case 5: r.v = a.v - b.v; sym = "-"; break;
            case 6: r.v = a.v ^ b.v; sym = "^"; break;
            default: break;
        }
        r.v &= width_mask(w);
        r.known = std::min({a.known, b.known, static_cast<unsigned>(w)});
        r.taint = a.taint || b.taint;
        if (r.taint) r.expr = "(" + show(a) + " " + sym + " " + show(b) + ")";
        return r;
    }

    static Val shift(int op, const Val& a, unsigned n, int w) {
        if (!a.terms.empty()) return Val{};
        Val r;
        const unsigned uw = static_cast<unsigned>(w);
        n &= (w == 64 ? 63 : 31);
        const uint64_t m = width_mask(w);
        const uint64_t v = a.v & m;
        const unsigned rn = n % uw;
        std::string name;
        switch (op) {
            case 0: r.v = rn ? ((v << rn) | (v >> (uw - rn))) : v; r.known = a.known >= uw ? uw : 0; name = "rol"; break;
            case 1: r.v = rn ? ((v >> rn) | (v << (uw - rn))) : v; r.known = a.known >= uw ? uw : 0; name = "ror"; break;
            case 4: case 6:
                r.v = n >= uw ? 0 : v << n; r.known = std::min(uw, a.known + n); name = "shl"; break;
            case 5:
                r.v = n >= uw ? 0 : v >> n; r.known = a.known >= uw ? uw : (a.known > n ? a.known - n : 0); name = "shr"; break;
            case 7: {
                const int64_t sv = static_cast<int64_t>(v << (64 - uw)) >> (64 - uw);
                r.v = static_cast<uint64_t>(sv >> std::min(n, 63u));
                r.known = a.known >= uw ? uw : (a.known > n ? a.known - n : 0);
                name = "sar";
                break;
            }
            default: return Val{};
        }
        r.v &= m;
        r.taint = a.taint;
        if (r.taint) r.expr = name + std::to_string(w) + "(" + a.expr + ", " + std::to_string(n) + ")";
        return r;
    }

    // Executes one instruction at `va`; returns the next VA, or nullopt to abort.
    std::optional<uint64_t> step(uint64_t va) {
        bool o16 = false;
        rex_ = 0;
        for (int i = 0; i < 4; ++i) {
            const uint8_t b = code_[p_];
            if (b == 0x66) { o16 = true; ++p_; }
            else if (b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65) ++p_;
            else break;
        }
        if ((code_[p_] & 0xF0) == 0x40) rex_ = code_[p_++];
        rex_r_ = rex_ & 4; rex_x_ = rex_ & 2; rex_b_ = rex_ & 1;
        const int osz = (rex_ & 8) ? 64 : (o16 ? 16 : 32);
        auto end_va = [&] { return va + p_; };

        const uint8_t op = byte();

        // ALU r/m,r | r,r/m | acc,imm : add/or/and/sub/xor/cmp
        if (op < 0x40 && (op & 7) <= 5) {
            const int alu_op = op >> 3, form = op & 7;
            if (alu_op == 2 || alu_op == 3) return std::nullopt; // adc / sbb
            const int w = (form == 0 || form == 2 || form == 4) ? 8 : osz;
            if (form >= 4) {
                const Val imm = constant(form == 4 ? static_cast<uint64_t>(static_cast<uint8_t>(imm8()))
                                         : (w == 16 ? static_cast<uint64_t>(static_cast<int64_t>(imm16()))
                                                    : static_cast<uint64_t>(static_cast<int64_t>(imm32()))));
                if (alu_op != 7) set(0, w, alu(alu_op, get(0, w), imm, w, false));
                return end_va();
            }
            const ModRM m = modrm();
            const bool rm_is_dst = form <= 1;
            auto rm_val = read_rm(m, w, end_va());
            if (!rm_val) return std::nullopt;
            const Val reg_val = get(m.reg, w);
            const bool same = !m.mem && m.rm == m.reg;
            if (alu_op == 7) return end_va(); // cmp
            if (rm_is_dst) {
                if (!write_rm(m, w, alu(alu_op, *rm_val, reg_val, w, same), end_va())) return std::nullopt;
            } else {
                set(m.reg, w, alu(alu_op, reg_val, *rm_val, w, same));
            }
            return end_va();
        }

        switch (op) {
            case 0x80: case 0x81: case 0x83: { // ALU r/m, imm
                const int w = op == 0x80 ? 8 : osz;
                const ModRM m = modrm();
                int64_t imm;
                if (op == 0x81) imm = (w == 16) ? imm16() : imm32();
                else imm = imm8();
                const int alu_op = m.reg & 7;
                if (alu_op == 2 || alu_op == 3) return std::nullopt;
                if (alu_op == 7) return end_va();
                auto a = read_rm(m, w, end_va());
                if (!a) return std::nullopt;
                const Val immv = constant(static_cast<uint64_t>(imm) & width_mask(w));
                if (!write_rm(m, w, alu(alu_op, *a, immv, w, false), end_va())) return std::nullopt;
                return end_va();
            }
            case 0x84: case 0x85: modrm(); return end_va();                      // test
            case 0xA8: imm8(); return end_va();                                  // test al, imm8
            case 0xA9: (o16 ? (void)imm16() : (void)imm32()); return end_va();   // test eax, imm
            case 0x88: case 0x89: {                                              // mov r/m, r
                const int w = op == 0x88 ? 8 : osz;
                const ModRM m = modrm();
                if (!write_rm(m, w, get(m.reg, w), end_va())) return std::nullopt;
                return end_va();
            }
            case 0x8A: case 0x8B: {                                              // mov r, r/m
                const int w = op == 0x8A ? 8 : osz;
                const ModRM m = modrm();
                auto v = read_rm(m, w, end_va());
                if (!v) return std::nullopt;
                set(m.reg, w, *v);
                return end_va();
            }
            case 0x63: {                                                         // movsxd
                const ModRM m = modrm();
                auto v = read_rm(m, 32, end_va());
                if (!v) return std::nullopt;
                Val r = *v;
                r.v = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(r.v)));
                r.known = r.known >= 32 ? 64 : r.known;
                set(m.reg, osz, r);
                return end_va();
            }
            case 0x8D: {                                                         // lea
                const ModRM m = modrm();
                if (!m.mem) return std::nullopt;
                if (m.rip) {
                    set(m.reg, osz, constant(end_va() + m.disp));
                    return end_va();
                }
                // base + index*scale + disp (compilers also use lea for plain additions)
                std::optional<Val> acc;
                if (m.base >= 0) acc = regs_[m.base];
                if (m.index >= 0) {
                    Val x = regs_[m.index];
                    if (m.scale > 1) {
                        const unsigned sh = m.scale == 2 ? 1 : (m.scale == 4 ? 2 : 3);
                        x = x.terms.empty() ? shift(4, x, sh, 64) : linear_scale(x, m.scale).value_or(Val{});
                    }
                    acc = acc ? alu(0, *acc, x, 64, false) : x;
                }
                if (m.disp != 0 || !acc) {
                    const Val d = constant(static_cast<uint64_t>(m.disp));
                    acc = acc ? alu(0, *acc, d, 64, false) : d;
                }
                set(m.reg, osz, *acc);
                return end_va();
            }
            case 0xC6: case 0xC7: {                                              // mov r/m, imm
                const int w = op == 0xC6 ? 8 : osz;
                const ModRM m = modrm();
                if ((m.reg & 7) != 0) return std::nullopt;
                const int64_t imm = w == 8 ? imm8() : (w == 16 ? imm16() : imm32());
                if (!write_rm(m, w, constant(static_cast<uint64_t>(imm)), end_va())) return std::nullopt;
                return end_va();
            }
            case 0xC0: case 0xC1: case 0xD0: case 0xD1: case 0xD2: case 0xD3: { // shifts/rotates
                const int w = (op & 1) ? osz : 8;
                const ModRM m = modrm();
                unsigned n = 1;
                if (op == 0xC0 || op == 0xC1) n = static_cast<uint8_t>(imm8());
                else if (op == 0xD2 || op == 0xD3) {
                    const Val cl = get(1, 8);
                    if (cl.known < 8) return std::nullopt;
                    n = static_cast<unsigned>(cl.v);
                }
                const int sop = m.reg & 7;
                if (sop == 2 || sop == 3) return std::nullopt; // rcl / rcr
                auto a = read_rm(m, w, end_va());
                if (!a) return std::nullopt;
                if (!write_rm(m, w, shift(sop, *a, n, w), end_va())) return std::nullopt;
                return end_va();
            }
            case 0xF6: case 0xF7: {                                              // test/not/neg
                const int w = op == 0xF6 ? 8 : osz;
                const ModRM m = modrm();
                const int sub = m.reg & 7;
                if (sub == 0 || sub == 1) {
                    (w == 8) ? (void)imm8() : (w == 16 ? (void)imm16() : (void)imm32());
                    return end_va();
                }
                if (sub != 2 && sub != 3) return std::nullopt;
                auto a = read_rm(m, w, end_va());
                if (!a) return std::nullopt;
                Val r;
                if (a->terms.empty()) {
                    r = *a;
                    r.v = (sub == 2 ? ~a->v : (0 - a->v)) & width_mask(w);
                    if (r.taint) r.expr = std::string(sub == 2 ? "~" : "-") + a->expr;
                }
                if (!write_rm(m, w, r, end_va())) return std::nullopt;
                return end_va();
            }
            case 0xFE: case 0xFF: {                                              // inc/dec/call
                const int w = op == 0xFE ? 8 : osz;
                const ModRM m = modrm();
                const int sub = m.reg & 7;
                if (sub == 2 && op == 0xFF) { call_clobber(); return end_va(); }
                if (sub > 1) return std::nullopt;
                auto a = read_rm(m, w, end_va());
                if (!a) return std::nullopt;
                if (!write_rm(m, w, alu(sub == 0 ? 0 : 5, *a, constant(1), w, false), end_va())) return std::nullopt;
                return end_va();
            }
            case 0xE8: { imm32(); call_clobber(); return end_va(); }
            case 0xE9: { const int32_t rel = imm32(); return end_va() + rel; }
            case 0xEB: { const int8_t rel = imm8(); return end_va() + rel; }
            case 0x90: return end_va();
            case 0x98: regs_[0] = Val{}; return end_va();                        // cdqe
            case 0x99: regs_[2] = Val{}; return end_va();                        // cdq/cqo
            default: break;
        }
        if (op >= 0x70 && op <= 0x7F) {                                          // jcc short
            const int8_t rel = imm8();
            branch_target_ = end_va() + rel;
            return end_va();
        }
        if (op >= 0xB0 && op <= 0xB7) {                                          // mov r8, imm8
            set((op & 7) | (rex_b_ ? 8 : 0), 8, constant(static_cast<uint8_t>(imm8())));
            return end_va();
        }
        if (op >= 0xB8 && op <= 0xBF) {                                          // mov r, imm
            const int reg = (op & 7) | (rex_b_ ? 8 : 0);
            uint64_t imm;
            if (osz == 64) { std::memcpy(&imm, code_ + p_, 8); p_ += 8; }
            else if (osz == 16) imm = static_cast<uint16_t>(imm16());
            else imm = static_cast<uint32_t>(imm32());
            set(reg, osz, constant(imm));
            return end_va();
        }
        if (op == 0x0F) {
            const uint8_t op2 = byte();
            if (op2 >= 0x80 && op2 <= 0x8F) {                                    // jcc near
                const int32_t rel = imm32();
                branch_target_ = end_va() + rel;
                return end_va();
            }
            if (op2 == 0x1F) { modrm(); return end_va(); }                       // nop r/m
            if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {      // movzx / movsx
                const int sw = (op2 & 1) ? 16 : 8;
                const ModRM m = modrm();
                auto v = read_rm(m, sw, end_va());
                if (!v) return std::nullopt;
                Val r = *v;
                if (op2 >= 0xBE) {
                    const uint64_t sign = 1ull << (sw - 1);
                    r.v = (r.v ^ sign) - sign;
                }
                r.known = r.known >= static_cast<unsigned>(sw) ? 64 : r.known;
                set(m.reg, osz, r);
                return end_va();
            }
            if (op2 >= 0x40 && op2 <= 0x4F) {                                    // cmovcc
                const ModRM m = modrm();
                regs_[m.reg] = Val{};
                return end_va();
            }
            if (op2 >= 0x90 && op2 <= 0x9F) {                                    // setcc
                const ModRM m = modrm();
                if (!m.mem) set(m.rm, 8, Val{});
                return end_va();
            }
        }
        DBG("[GODOT_SECURE] Unsupported opcode 0x", std::hex, static_cast<int>(op), " at VA=0x", va, std::dec);
        return std::nullopt;
    }

    const Image& pe_;
    const uint64_t token_va_;
    const uint8_t t_, k_;
    const Abi abi_;

    const uint8_t* code_ = nullptr;
    size_t p_ = 0;
    uint8_t rex_ = 0;
    bool rex_r_ = false, rex_x_ = false, rex_b_ = false;

    std::array<Val, 16> regs_{};
    std::map<int64_t, Val> stack_;
    int next_symbol_ = 100;
    bool read_t_ = false, read_k_ = false;

    int path_steps_ = 0;
    std::optional<uint64_t> branch_target_;
    bool done_ = false;
    std::optional<uint8_t> result_;
    std::string formula_;
};

// Targets of backward branches (jcc / jmp, rel8 or rel32) found in the 0x100 bytes after text
// offset `ref` that land in the 0x100 bytes before it: candidate heads of a loop around `ref`,
// closest first. Byte-level decoding may yield bogus targets; the caller verifies by emulation.
std::vector<uint64_t> loop_heads_around(const uint8_t* p, size_t n, uint64_t base_va, size_t ref) {
    std::vector<uint64_t> heads;
    const uint64_t ref_va = base_va + ref;
    const uint64_t lowest = ref_va > 0x100 ? ref_va - 0x100 : 0;
    for (size_t k = ref + 1; k < n && k <= ref + 0x100; ++k) {
        uint64_t target = 0;
        if ((p[k] >= 0x70 && p[k] <= 0x7F) || p[k] == 0xEB) {
            if (k + 2 > n) continue;
            target = base_va + k + 2 + static_cast<int64_t>(static_cast<int8_t>(p[k + 1]));
        } else if (p[k] == 0x0F && k + 6 <= n && p[k + 1] >= 0x80 && p[k + 1] <= 0x8F) {
            target = base_va + k + 6 + static_cast<int64_t>(static_cast<int32_t>(rd32(p + k + 2)));
        } else {
            continue;
        }
        if (target <= ref_va && target >= lowest &&
            std::find(heads.begin(), heads.end(), target) == heads.end()) {
            heads.push_back(target);
        }
    }
    std::sort(heads.begin(), heads.end(), std::greater<>());
    if (heads.size() > 4) heads.resize(4);
    return heads;
}

// Runs the derivation from `start_va` for all 32 bytes with the token at `token_va`; on success
// fills token, formula and effective_key.
bool try_derivation(const Image& pe, uint64_t start_va, uint64_t token_va,
                    std::span<const uint8_t, 32> key, GodotSecureInfo& info) {
    const uint8_t* tok = bytes_at(pe, token_va, 32);
    if (!tok) return false;
    DerivationEmulator first(pe, token_va, tok[0], key[0]);
    if (!first.run(start_va)) return false;

    std::array<uint8_t, 32> effective{};
    for (size_t j = 0; j < 32; ++j) {
        DerivationEmulator e(pe, token_va, tok[j], key[j]);
        const auto b = e.run(start_va);
        if (!b) return false;
        effective[j] = *b;
    }
    DBG("[GODOT_SECURE] Derivation starts at VA=0x", std::hex, start_va, " token at 0x", token_va, std::dec);
    std::array<uint8_t, 32> token{};
    std::copy(tok, tok + 32, token.begin());
    info.token = token;
    info.token_va = token_va;
    info.formula = first.formula();
    info.effective_key = effective;
    return true;
}

// Finds the token reference in `fn` whose loop derives a byte from token[i] and key[i] and fills
// token, formula and effective_key. Returns the derivation start VA, or 0. The token is found
// as `lea reg, [rip+TOKEN]` (the evaluation starts there) or, in non-PIE code, as an absolute
// displacement `[reg+TOKEN]` (the evaluation starts at the head of the loop around it).
uint64_t recover_derivation(const Image& pe, const Section& rdata, const std::vector<CodeRange>& fn,
                            std::span<const uint8_t, 32> key, GodotSecureInfo& info) {
    for (const auto& r : fn) {
        const size_t n = static_cast<size_t>(r.end_va - r.begin_va);
        const uint8_t* p = bytes_at(pe, r.begin_va, n);
        if (!p) continue;
        for (size_t i = 0; i + 7 <= n; ++i) {
            if ((p[i] & 0xF8) != 0x48 || p[i + 1] != 0x8D || (p[i + 2] & 0xC7) != 0x05) continue;
            const uint64_t lea_va = r.begin_va + i;
            const uint64_t target = lea_va + 7 + static_cast<int32_t>(rd32(p + i + 3));
            if (!in_section(pe, rdata, target, 32)) continue;
            if (try_derivation(pe, lea_va, target, key, info)) return lea_va;
        }
    }
    if (!pe.code_uses_absolute_addresses()) return 0;
    for (const auto& r : fn) {
        const size_t n = static_cast<size_t>(r.end_va - r.begin_va);
        const uint8_t* p = bytes_at(pe, r.begin_va, n);
        if (!p) continue;
        for (size_t i = 1; i + 4 <= n; ++i) {
            // disp32 after a ModRM with mod=10 and a base register, or after its SIB byte.
            const bool modrm_disp32 = (p[i - 1] & 0xC0) == 0x80 && (p[i - 1] & 7) != 4;
            const bool sib_disp32 = i >= 2 && (p[i - 2] & 0xC7) == 0x84;
            if (!modrm_disp32 && !sib_disp32) continue;
            const uint64_t target = rd32(p + i);
            if (target > 0x7FFFFFFF || !in_section(pe, rdata, target, 32)) continue;
            for (const uint64_t head : loop_heads_around(p, n, r.begin_va, i)) {
                if (try_derivation(pe, head, target, key, info)) return head;
            }
        }
    }
    return 0;
}

// True if code in `fn` refers (RIP-relative) to [lo, hi).
bool references_range(const Image& pe, const CodeRange& fn, uint64_t lo, uint64_t hi) {
    const size_t n = static_cast<size_t>(fn.end_va - fn.begin_va);
    const uint8_t* p = bytes_at(pe, fn.begin_va, n);
    if (!p) return false;
    for (size_t j = 0; j + 4 <= n; ++j) {
        const int32_t disp = static_cast<int32_t>(rd32(p + j));
        for (size_t imm : {0, 1, 4}) { // disp32 followed by no / imm8 / imm32 immediate
            const uint64_t target = fn.begin_va + j + 4 + imm + disp;
            if (target >= lo && target < hi) return true;
        }
    }
    return false;
}

// Godot-Secure's Camellia build keys mbedTLS Camellia instead of AES. Its key schedule reads
// SIGMA_CHARS (a table in MSVC builds; GCC may fold it into immediates) and the S-box tables.
// Follows the `set_encode_key(token_key, 256)` call after the derivation and looks for references
// to any of them; absence is reported as AES-256. Verified on an MSVC-built Camellia editor.
std::string detect_cipher(const Image& pe, const Section& text, const Section& rdata, uint64_t derivation_va) {
    struct Table { uint8_t head[8]; uint64_t size; };
    static constexpr Table kCamelliaTables[] = {
        {{0xA0, 0x9E, 0x66, 0x7F, 0x3B, 0xCC, 0x90, 0x8B}, 48},  // SIGMA_CHARS
        {{0x70, 0x82, 0x2C, 0xEC, 0xB3, 0x27, 0xC0, 0xE5}, 256}, // SBOX1
        {{0xE0, 0x05, 0x58, 0xD9, 0x67, 0x4E, 0x81, 0xCB}, 256}, // SBOX2
        {{0x38, 0x41, 0x16, 0x76, 0xD9, 0x93, 0x60, 0xF2}, 256}, // SBOX3
        {{0x70, 0x2C, 0xB3, 0xC0, 0xE4, 0x57, 0xEA, 0xAE}, 256}, // SBOX4
    };
    std::vector<CodeRange> tables;
    for (const auto& t : kCamelliaTables) {
        const std::string_view head(reinterpret_cast<const char*>(t.head), 8);
        for (size_t hit : find_subsequence(pe.get_raw_data(), rdata.file_offset, rdata.file_size, head)) {
            const uint64_t va = pe.get_image_base() + rdata.virtual_address + (hit - rdata.file_offset);
            tables.push_back({va, va + t.size});
        }
    }
    if (tables.empty()) return "AES-256";

    // `mov r8d, 100h` (256-bit key) followed by a call: the cipher's set-key.
    const uint8_t* p = bytes_at(pe, derivation_va, 0x200);
    uint64_t setkey = 0;
    for (size_t i = 0; p && i + 6 <= 0x200 && !setkey; ++i) {
        if (!(p[i] == 0x41 && p[i + 1] == 0xB8 && rd32(p + i + 2) == 0x100)) continue;
        for (size_t j = i + 6; j + 5 <= std::min<size_t>(i + 0x40, 0x200); ++j) {
            if (p[j] == 0xE8 || p[j] == 0xE9) {
                const uint64_t t = derivation_va + j + 5 + static_cast<int32_t>(rd32(p + j + 1));
                if (in_section(pe, text, t)) { setkey = t; break; }
            }
        }
    }
    if (!setkey) return "AES-256";
    DBG("[GODOT_SECURE] set-key call target VA=0x", std::hex, setkey, std::dec);

    // Breadth-first over the set-key function and its callees, three levels deep.
    std::vector<std::pair<uint64_t, int>> queue{{setkey, 0}};
    std::vector<uint64_t> visited;
    for (size_t q = 0; q < queue.size() && visited.size() < 24; ++q) {
        const auto [entry, depth] = queue[q];
        const auto fn = function_of(pe, entry);
        if (fn.empty() || std::find(visited.begin(), visited.end(), fn.front().begin_va) != visited.end()) continue;
        visited.push_back(fn.front().begin_va);
        for (const auto& t : tables) {
            if (references_range(pe, fn.front(), t.begin_va, t.end_va)) return "Camellia-256";
        }
        if (depth >= 2) continue;
        const size_t n = static_cast<size_t>(fn.front().end_va - fn.front().begin_va);
        const uint8_t* c = bytes_at(pe, fn.front().begin_va, n);
        for (size_t j = 0; c && j + 5 <= n; ++j) {
            if (c[j] != 0xE8 && c[j] != 0xE9) continue;
            const uint64_t t = fn.front().begin_va + j + 5 + static_cast<int32_t>(rd32(c + j + 1));
            const auto callee = function_of(pe, t);
            if (!callee.empty() && callee.front().begin_va == t) queue.push_back({t, depth + 1}); // real entry
        }
    }
    return "AES-256";
}

} // namespace

bool GodotSecureInfo::detected() const {
    return version_marker ||
           (pack_magic && *pack_magic != kStockPackMagic) ||
           (encrypted_magic && *encrypted_magic != kStockEncryptedMagic);
}

std::string magic_to_string(uint32_t magic) {
    std::string s(4, '\0');
    std::memcpy(s.data(), &magic, 4);
    return s;
}

GodotSecureInfo analyze_godot_secure(const Image& pe, uint64_t pack_site_va,
                                     std::span<const uint8_t, 32> key) {
    Timer timer("analyze_godot_secure");
    GodotSecureInfo info;
    if (!pe.code_section() || !pe.rodata_section()) return info;
    const Section& text = *pe.code_section();
    const Section& rdata = *pe.rodata_section();

    info.version_marker = !find_subsequence(pe.get_raw_data(), rdata.file_offset, rdata.file_size,
                                            "(With Godot Secure)").empty();
    info.pack_magic = find_magic_compare(pe, function_of(pe, pack_site_va));
    DBG("[GODOT_SECURE] version marker=", info.version_marker, " pack magic=",
        info.pack_magic ? magic_to_string(*info.pack_magic) : std::string("?"));
    if (!info.detected()) return info; // stock engine: nothing more to do

    // FileAccessEncrypted::open_and_parse holds the derivation and the encrypted-file magic.
    for_each_function_referencing(pe, text, rdata, "Condition \"p_key.size() != 32\"",
                                  [&](const std::vector<CodeRange>& fn) {
        DBG("[GODOT_SECURE] open_and_parse candidate at VA=0x", std::hex, fn.front().begin_va, std::dec);
        if (!info.encrypted_magic) info.encrypted_magic = find_magic_compare(pe, fn);
        if (!info.effective_key) {
            if (const uint64_t start = recover_derivation(pe, rdata, fn, key, info)) {
                info.cipher = detect_cipher(pe, text, rdata, start);
            }
        }
        return info.effective_key.has_value() && info.encrypted_magic.has_value();
    });
    return info;
}
