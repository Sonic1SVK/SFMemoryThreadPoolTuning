#pragma once

#include "config.h"

#include <cstddef>
#include <string_view>

namespace sf {

struct PatchOutcome
{
    std::size_t applied{ 0 };
    std::size_t skipped{ 0 };
    std::size_t alreadyPatched{ 0 };
};

// Non-destructively verifies every site (unique AOB + exact original bytes + trampoline check)
// before applying any in-memory patch. Never overwrites a foreign hook when
// cfg.respectExistingHooks is true (and never overwrites E9 / FF 25 detours at all).
[[nodiscard]] PatchOutcome apply_patches(const Config& cfg);

// Called on SFSE kPostLoad: re-checks our applied sites without writing, logging [COMPAT]
// if a later-loaded plugin replaced or reverted any of them.
void verify_patches(const Config& cfg);

// True if the named patch is in place (applied or already present).
[[nodiscard]] bool patch_applied(std::string_view name);

} // namespace sf
