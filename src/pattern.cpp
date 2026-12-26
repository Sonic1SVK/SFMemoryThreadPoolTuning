#include "pattern.h"

#include "log.h"

#include <Windows.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <format>

namespace sf::patch {
namespace {

[[nodiscard]] std::optional<std::uint8_t> hex_nibble(char c) noexcept
{
    if (c >= '0' && c <= '9')
        return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f')
        return static_cast<std::uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return static_cast<std::uint8_t>(c - 'A' + 10);
    return std::nullopt;
}

struct TextRange
{
    std::uintptr_t base{}; // VA of .text
    const std::uint8_t* data{};
    std::size_t size{};
};

[[nodiscard]] std::optional<TextRange> get_text_range() noexcept
{
    const HMODULE module = GetModuleHandleW(nullptr);
    if (!module) {
        log::error("GetModuleHandleW(nullptr) failed");
        return std::nullopt;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        log::error("invalid DOS signature");
        return std::nullopt;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        reinterpret_cast<const std::uint8_t*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        log::error("invalid PE32+ headers");
        return std::nullopt;
    }

    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (std::uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if (std::string_view(reinterpret_cast<const char*>(section->Name), 8).starts_with(".text")) {
            return TextRange{
                .base = reinterpret_cast<std::uintptr_t>(module) + section->VirtualAddress,
                .data = reinterpret_cast<const std::uint8_t*>(module) + section->VirtualAddress,
                .size = section->Misc.VirtualSize,
            };
        }
    }
    log::error("could not locate .text section");
    return std::nullopt;
}

[[nodiscard]] std::size_t count_matches(const TextRange& range, const Pattern& pattern) noexcept
{
    if (pattern.size() > range.size)
        return 0;
    std::size_t found = 0;
    const std::size_t last = range.size - pattern.size();
    for (std::size_t i = 0; i <= last; ++i) {
        bool match = true;
        for (std::size_t j = 0; j < pattern.size(); ++j) {
            if (pattern.mask[j] && pattern.bytes[j] != range.data[i + j]) {
                match = false;
                break;
            }
        }
        if (match && ++found >= 2)
            return found;
    }
    return found;
}

// Describes common x64 hotpatch / detour stubs written by other SFSE plugins.
[[nodiscard]] std::string_view describe_hook(const std::uint8_t* p, std::size_t n) noexcept
{
    if (n >= 5 && p[0] == 0xE9)
        return "0xE9 near rel32 jmp";
    if (n >= 6 && p[0] == 0xFF && p[1] == 0x25)
        return "0xFF 0x25 RIP-relative jmp";
    if (n >= 2 && p[0] == 0xEB)
        return "0xEB short jmp";
    if (n >= 12 && p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0)
        return "mov rax, imm64; jmp rax (64-bit detour)";
    if (n >= 2 && p[0] == 0xFF && (p[1] == 0xE0 || p[1] == 0xE1))
        return "0xFF register indirect jmp";
    if (n >= 6 && p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC)
        return "foreign prologue (sub rsp, imm8)";
    return {};
}

} // namespace

std::string hex_bytes(std::span<const std::uint8_t> bytes)
{
    std::string out;
    out.reserve(bytes.size() * 3);
    char buf[4]{};
    for (const auto b : bytes) {
        std::snprintf(buf, sizeof(buf), "%02X ", b);
        out += buf;
    }
    if (!out.empty())
        out.pop_back();
    return out;
}

std::optional<Pattern> Pattern::parse(std::string_view aob)
{
    Pattern result;
    // Accept both "48 C7 05 ?? ..." and "48C705??..." formats.
    std::vector<std::string_view> tokens;
    for (std::size_t i = 0; i < aob.size();) {
        if (aob[i] == ' ' || aob[i] == '\t' || aob[i] == '\n' || aob[i] == '\r') {
            ++i;
            continue;
        }
        const std::size_t start = i;
        while (i < aob.size() && !std::isspace(static_cast<unsigned char>(aob[i])))
            ++i;
        std::string_view tok = aob.substr(start, i - start);
        if (tok.size() > 2 && tok.find('?') == std::string_view::npos) {
            if (tok.size() % 2 != 0)
                return std::nullopt;
            for (std::size_t j = 0; j < tok.size(); j += 2)
                tokens.push_back(tok.substr(j, 2));
        } else {
            tokens.push_back(tok);
        }
    }

    for (const auto tok : tokens) {
        if (tok.size() != 2)
            return std::nullopt;
        if (tok == "??" || tok == "?" || tok == "*") {
            result.bytes.push_back(0);
            result.mask.push_back(false);
            continue;
        }
        const auto hi = hex_nibble(tok[0]);
        const auto lo = hex_nibble(tok[1]);
        if (!hi || !lo)
            return std::nullopt;
        result.bytes.push_back(static_cast<std::uint8_t>((*hi << 4) | *lo));
        result.mask.push_back(true);
    }
    return result.bytes.empty() ? std::nullopt : std::optional<Pattern>{ std::move(result) };
}

std::size_t count_text(const Pattern& pattern) noexcept
{
    const auto range = get_text_range();
    return range ? count_matches(*range, pattern) : 0;
}

std::optional<std::uintptr_t> find_text(const Pattern& pattern) noexcept
{
    const auto range = get_text_range();
    if (!range)
        return std::nullopt;
    if (count_matches(*range, pattern) != 1)
        return std::nullopt; // require unique AOB — never patch an ambiguous match

    const std::size_t last = range->size - pattern.size();
    for (std::size_t i = 0; i <= last; ++i) {
        bool match = true;
        for (std::size_t j = 0; j < pattern.size(); ++j) {
            if (pattern.mask[j] && pattern.bytes[j] != range->data[i + j]) {
                match = false;
                break;
            }
        }
        if (match)
            return range->base + i;
    }
    return std::nullopt;
}

SiteCheck inspect(std::uintptr_t va,
                  std::span<const std::uint8_t> expected,
                  std::span<const std::uint8_t> ours) noexcept
{
    SiteCheck result;
    result.address = va;
    const std::size_t need = std::max({ expected.size(), ours.size(), std::size_t{ 16 } });

    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<const void*>(va), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT ||
        mbi.Protect == PAGE_NOACCESS ||
        mbi.Protect == PAGE_GUARD) {
        result.state = SiteState::Unreadable;
        return result;
    }

    const auto* base = static_cast<const std::uint8_t*>(mbi.BaseAddress);
    const auto* ptr = reinterpret_cast<const std::uint8_t*>(va);
    const std::size_t available = static_cast<std::size_t>(mbi.RegionSize) - static_cast<std::size_t>(ptr - base);
    const std::size_t window = std::min(need, available);
    if (window < std::max(expected.size(), ours.size())) {
        result.state = SiteState::Unreadable;
        return result;
    }

    const std::span<const std::uint8_t> cur(ptr, window);
    result.windowBytes = hex_bytes(cur);
    const std::size_t patchLen = std::max(expected.size(), ours.size());
    result.currentBytes = hex_bytes(cur.first(patchLen));

    if (!expected.empty() && cur.size() >= expected.size() &&
        std::equal(expected.begin(), expected.end(), cur.begin())) {
        result.state = SiteState::Clean;
    } else if (!ours.empty() && cur.size() >= ours.size() &&
               std::equal(ours.begin(), ours.end(), cur.begin())) {
        result.state = SiteState::AlreadyPatched;
    } else {
        const auto hook = describe_hook(cur.data(), cur.size());
        result.state = hook.empty() ? SiteState::UnknownBytes : SiteState::ForeignHook;
        result.note = hook.empty() ? "non-original bytes (foreign patch?)" : std::string(hook);
    }

    // A detour placed up to 14 bytes *before* the immediate can bypass our patch even when
    // the immediate itself still has original bytes. Report it for diagnostics.
    constexpr std::uintptr_t kMaxHookStub = 14;
    if (va >= kMaxHookStub) {
        std::array<std::uint8_t, kMaxHookStub> before{};
        const std::size_t back = std::min(static_cast<std::size_t>(kMaxHookStub),
                                          static_cast<std::size_t>(ptr - base));
        std::memcpy(before.data(), ptr - back, back);
        for (std::size_t k = 0; k + 6 <= back; ++k) {
            const auto up = describe_hook(before.data() + k, back - k);
            if (!up.empty() && (up == "0xE9 near rel32 jmp" || up == "0xFF 0x25 RIP-relative jmp" ||
                                up.starts_with("mov rax, imm64"))) {
                const std::string note = std::format("upstream {} at 0x{:X}",
                                                     up, va - back + k);
                if (result.note.empty())
                    result.note = note;
                else
                    result.note += "; " + note;
                if (result.state == SiteState::UnknownBytes)
                    result.state = SiteState::ForeignHook;
                break;
            }
        }
    }

    return result;
}

bool apply(std::uintptr_t va,
           std::span<const std::uint8_t> patch,
           std::span<const std::uint8_t> expected,
           std::string_view label) noexcept
{
    if (patch.empty())
        return true;

    // TOCTOU guard: re-verify the exact expected bytes while holding PAGE_EXECUTE_READWRITE.
    DWORD oldProtect{};
    if (!VirtualProtect(reinterpret_cast<void*>(va), patch.size(), PAGE_EXECUTE_READWRITE, &oldProtect)) {
        log::error("{}: VirtualProtect failed (GetLastError={})", label, GetLastError());
        return false;
    }

    bool ok = true;
    if (!expected.empty()) {
        if (expected.size() != patch.size() ||
            !std::equal(expected.begin(), expected.end(), reinterpret_cast<const std::uint8_t*>(va))) {
            log::compat("{}: site at 0x{:X} changed during patch ({}), refusing to write",
                        label, va, hex_bytes({ reinterpret_cast<const std::uint8_t*>(va), patch.size() }));
            ok = false;
        }
    }

    if (ok)
        std::memcpy(reinterpret_cast<void*>(va), patch.data(), patch.size());

    DWORD dummy{};
    if (!VirtualProtect(reinterpret_cast<void*>(va), patch.size(), oldProtect, &dummy))
        log::warn("{}: failed to restore protection at 0x{:X}", label, va);

    if (ok) {
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<const void*>(va), patch.size());
        log::info("{}: patched 0x{:X} ({} bytes)", label, va, patch.size());
    }
    return ok;
}

} // namespace sf::patch
