#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sf::patch {

struct Pattern
{
    std::vector<std::uint8_t> bytes;
    std::vector<bool> mask; // true = must match, false = wildcard

    [[nodiscard]] std::size_t size() const noexcept { return bytes.size(); }
    [[nodiscard]] static std::optional<Pattern> parse(std::string_view aob);
};

// Returns the VA of the first match inside the main executable's .text section.
[[nodiscard]] std::optional<std::uintptr_t> find_text(const Pattern& pattern) noexcept;

// Counts matches in .text (stops at 2: enough to detect ambiguity).
[[nodiscard]] std::size_t count_text(const Pattern& pattern) noexcept;

// Non-destructive inspection of a patch site BEFORE any write.
enum class SiteState
{
    Clean,         // exact expected original bytes
    AlreadyPatched, // exact bytes written by this plugin (idempotent / double load)
    ForeignHook,   // 0xE9 / 0xFF 0x25 / equivalent trampoline present
    UnknownBytes,  // somebody changed the bytes without a recognizable trampoline
    Unreadable,
};

struct SiteCheck
{
    SiteState state{ SiteState::Unreadable };
    std::uintptr_t address{};
    std::string currentBytes;  // hex of the patch-length window
    std::string windowBytes;   // hex of the wider inspection window
    std::string note;          // trampoline description / upstream hook address
};

[[nodiscard]] SiteCheck inspect(std::uintptr_t va,
                                std::span<const std::uint8_t> expected,
                                std::span<const std::uint8_t> ours) noexcept;

// Patches `patch.size()` bytes at `va` after verifying `expected`.
// Returns false without writing if the bytes changed between inspect() and apply().
[[nodiscard]] bool apply(std::uintptr_t va,
                         std::span<const std::uint8_t> patch,
                         std::span<const std::uint8_t> expected,
                         std::string_view label) noexcept;

[[nodiscard]] std::string hex_bytes(std::span<const std::uint8_t> bytes);

} // namespace sf::patch
