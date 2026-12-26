#include "patches.h"

#include "log.h"
#include "pattern.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sf {
namespace {

struct PatchSpec
{
    std::string_view name;
    std::string_view aob;
    std::size_t patchOffset;
    std::vector<std::uint8_t> replacement;
    // Optional second site that must change together with the first (all or nothing).
    // Offset is from the AOB start and may lie past its end; `companionExpected` is verified at runtime.
    std::size_t companionOffset{};
    std::vector<std::uint8_t> companionExpected{};
    std::vector<std::uint8_t> companionReplacement{};
};

std::mutex g_applyMutex;
// AOB start addresses. The AOBs contain the original bytes, so they cannot be rescanned after patching.
std::vector<std::pair<std::string, std::uintptr_t>> g_located;
std::mutex g_appliedMutex;
std::vector<std::pair<std::string, std::uintptr_t>> g_applied;

[[nodiscard]] std::vector<std::uint8_t> u32_le(std::uint32_t v)
{
    return { static_cast<std::uint8_t>(v & 0xFFu),
             static_cast<std::uint8_t>((v >> 8) & 0xFFu),
             static_cast<std::uint8_t>((v >> 16) & 0xFFu),
             static_cast<std::uint8_t>((v >> 24) & 0xFFu) };
}

// Every AOB was verified unique in Starfield.exe 1.16.244.0 (SHA-256
// 7e9adb1414a8e1b325e5e1f097b9b17b78deb7eebeda37a333351a43a60f9d28).
// Addresses are RVAs from ImageBase 0x140000000; see ANALYSIS.md for full disassembly.

// P1: ScrapHeap::ScrapHeap @ RVA 0x22C894E (VA 0x1422C894E), imm32 at +0x16 (VA 0x1422C8964)
//     "mov edx, 0x04000000" (64 MiB hard cap) -> configurable max size.
constexpr std::string_view kScrapHeapAob =
    "48 C7 44 24 28 00 00 01 00 48 8D 05 02 04 A9 02 "
    "48 89 44 24 20 BA 00 00 00 04 41 B9 00 00 01 00 "
    "41 B8 00 00 02 00 48 8B CF E8 84 96 00 00";

// P2: BSTaskletManager::Initialize @ RVA 0x28F6FFE (VA 0x1428F6FFE), imm32 at +0x0E (VA 0x1428F700C)
//     "mov [0x14852CE38], 6" -> configurable worker count (safe max 12).
constexpr std::string_view kTaskletWorkersAob =
    "48 89 2D 2B 5E C3 05 48 C7 05 28 5E C3 05 "
    "06 00 00 00 40 88 2D 71 5E C3 05";

// P3: "File Heap" constructor @ RVA 0x186F10C (VA 0x14186F10C), imm32 at +0x12 (VA 0x14186F11E)
//     "mov edx, 0x01000000" (16 MiB) -> configurable cap.
constexpr std::string_view kFileHeapAob =
    "C6 44 24 40 01 48 8D 05 28 1D 44 03 C6 44 24 38 01 "
    "BA 00 00 00 01 C6 44 24 30 01 41 B9 00 00 20 00 "
    "48 C7 44 24 28 00 00 01 00 41 B8 00 00 01 00 "
    "48 8B CE 48 89 44 24 20 E8 B7 2E A6 00";

// P4: BSSystemFileStreamer::Streamer @ RVA 0x28DA9E5 (VA 0x1428DA9E5), imm32 at +0x0A (VA 0x1428DA9EF)
//     "mov edx, 0x40000000" (1 GiB reserve) -> configurable reserve.
constexpr std::string_view kStreamerAob =
    "40 84 ED 0F 84 BE 02 00 00 BA 00 00 00 40 "
    "33 C9 44 8D 49 04 41 B8 00 20 00 00 FF 15 0B 58 16 01";

// P5: tasklet affinity gate @ RVA 0x28F71E9 (VA 0x1428F71E9), branch at +0x07 (VA 0x1428F71F0)
//     "je +0x13" -> "jmp +0x13" (always skip SetThreadAffinityMask(1 << index)).
constexpr std::string_view kAffinityAob =
    "40 38 2D D6 E5 57 03 74 13 8B CB BA 01 00 00 00 "
    "48 D3 E2 48 8B C8 FF 15 43 90 14 01";

[[nodiscard]] std::vector<PatchSpec> build_specs(const Config& cfg)
{
    std::vector<PatchSpec> specs{
        { "P1 ScrapHeapMaxSize", kScrapHeapAob, 0x16, u32_le(cfg.scrapHeapMaxMB << 20) },
        { "P2 TaskletWorkerCount", kTaskletWorkersAob, 0x0E, u32_le(cfg.taskletWorkers) },
        { "P3 FileHeapMaxSize", kFileHeapAob, 0x12, u32_le(cfg.fileHeapMaxMB << 20) },
    };

    // P4: "mov edx, size" at VA 0x1428DA9EE and "add rax, size" at VA 0x1428DAA1C must agree.
    // add rax, imm32 sign-extends, so the size is capped at 0x7FF00000 (2047 MiB).
    const auto streamer = std::min(cfg.streamerBufferMB, 2047u) << 20;
    std::vector<std::uint8_t> add{ 0x48, 0x05 };
    const auto imm = u32_le(streamer);
    add.insert(add.end(), imm.begin(), imm.end());
    specs.push_back({ "P4 StreamerBufferSize", kStreamerAob, 0x0A, u32_le(streamer), 0x37,
                      { 0x48, 0x05, 0x00, 0x00, 0x00, 0x40 }, std::move(add) });

    // 6 is the game's own value: nothing to write.
    if (cfg.taskletWorkers == 6)
        std::erase_if(specs, [](const PatchSpec& s) { return s.name.starts_with("P2"); });
    if (cfg.forceSkipAffinity)
        specs.push_back({ "P5 TaskletAffinitySkip", kAffinityAob, 0x07, { 0xEB, 0x13 } });
    return specs;
}

struct Located
{
    std::optional<patch::Pattern> pattern;
    std::uintptr_t target{};
    std::uintptr_t companion{};
};

[[nodiscard]] Located locate(const PatchSpec& spec)
{
    Located out;
    out.pattern = patch::Pattern::parse(spec.aob);
    if (!out.pattern) {
        log::error("{}: malformed AOB", spec.name);
        return out;
    }
    if (spec.patchOffset + spec.replacement.size() > out.pattern->size()) {
        log::error("{}: patch offset out of AOB bounds", spec.name);
        out.pattern.reset();
        return out;
    }

    std::uintptr_t start{};
    for (const auto& [name, va] : g_located) {
        if (name == spec.name)
            start = va;
    }
    if (start == 0) {
        const auto count = patch::count_text(*out.pattern);
        const auto va = count == 1 ? patch::find_text(*out.pattern) : std::nullopt;
        if (!va) {
            log::compat("{}: AOB matched {} locations (expected 1) — skipping", spec.name, count);
            out.pattern.reset();
            return out;
        }
        start = *va;
        g_located.emplace_back(std::string(spec.name), start);
    }
    out.target = start + spec.patchOffset;
    if (!spec.companionReplacement.empty())
        out.companion = start + spec.companionOffset;
    return out;
}

// Both sites must be clean or already ours before either is written; never forced.
void apply_pair(const PatchSpec& spec, const Located& loc, std::span<const std::uint8_t> expected,
                PatchOutcome& outcome);

void record_applied(std::string_view name, std::uintptr_t va)
{
    std::lock_guard lock(g_appliedMutex);
    if (std::any_of(g_applied.begin(), g_applied.end(), [&](const auto& p) { return p.first == name; }))
        return;
    g_applied.emplace_back(std::string(name), va);
}

[[nodiscard]] bool was_applied(std::string_view name)
{
    std::lock_guard lock(g_appliedMutex);
    return std::any_of(g_applied.begin(), g_applied.end(),
                       [&](const auto& p) { return p.first == name; });
}

void apply_pair(const PatchSpec& spec, const Located& loc, std::span<const std::uint8_t> expected,
                PatchOutcome& outcome)
{
    const auto first = patch::inspect(loc.target, expected, spec.replacement);
    const auto second = patch::inspect(loc.companion, spec.companionExpected, spec.companionReplacement);
    const auto usable = [](patch::SiteState s) {
        return s == patch::SiteState::Clean || s == patch::SiteState::AlreadyPatched;
    };
    if (!usable(first.state) || !usable(second.state)) {
        log::compat("{}: SKIPPED both sites — 0x{:X} holds [{}], 0x{:X} holds [{}]", spec.name,
                    loc.target, first.currentBytes, loc.companion, second.currentBytes);
        ++outcome.skipped;
        return;
    }
    const bool writeFirst = first.state == patch::SiteState::Clean;
    const bool writeSecond = second.state == patch::SiteState::Clean;
    if (writeFirst && !patch::apply(loc.target, spec.replacement, expected, spec.name)) {
        ++outcome.skipped;
        return;
    }
    if (writeSecond &&
        !patch::apply(loc.companion, spec.companionReplacement, spec.companionExpected, spec.name)) {
        if (writeFirst && !patch::apply(loc.target, expected, spec.replacement, spec.name))
            log::error("{}: rollback FAILED at 0x{:X}", spec.name, loc.target);
        ++outcome.skipped;
        return;
    }
    record_applied(spec.name, loc.target);
    ++((writeFirst || writeSecond) ? outcome.applied : outcome.alreadyPatched);
}

} // namespace

bool patch_applied(std::string_view name)
{
    return was_applied(name);
}

PatchOutcome apply_patches(const Config& cfg)
{
    std::lock_guard applyLock(g_applyMutex);
    PatchOutcome outcome;
    if (!cfg.enabled) {
        log::info("patches disabled by config");
        return outcome;
    }

    for (const auto& spec : build_specs(cfg)) {
        const auto loc = locate(spec);
        if (!loc.pattern) {
            ++outcome.skipped;
            continue;
        }

        // Non-destructive verification BEFORE any VirtualProtect / write.
        const std::span<const std::uint8_t> expected(loc.pattern->bytes.data() + spec.patchOffset,
                                                      spec.replacement.size());
        if (!spec.companionReplacement.empty()) {
            apply_pair(spec, loc, expected, outcome);
            continue;
        }
        const auto check = patch::inspect(loc.target, expected, spec.replacement);
        if (check.state == patch::SiteState::Unreadable) {
            log::compat("{}: target 0x{:X} is not readable/committed — skipping", spec.name, loc.target);
            ++outcome.skipped;
            continue;
        }
        if (!check.note.empty()) {
            log::compat("{}: notice at 0x{:X}: {}", spec.name, loc.target, check.note);
        }

        switch (check.state) {
        case patch::SiteState::Clean:
            if (patch::apply(loc.target, spec.replacement, expected, spec.name)) {
                record_applied(spec.name, loc.target);
                ++outcome.applied;
            } else {
                ++outcome.skipped;
            }
            break;

        case patch::SiteState::AlreadyPatched:
            log::compat("{}: our patch already present at 0x{:X} ({}), leaving untouched",
                        spec.name, loc.target, check.currentBytes);
            record_applied(spec.name, loc.target);
            ++outcome.alreadyPatched;
            break;

        case patch::SiteState::ForeignHook:
            // Hard safety rule: never overwrite E9 / FF 25 / mov-rax-jmp detours, regardless of config.
            log::compat("{}: SKIPPED at 0x{:X} — foreign hook detected ({}) ; existing bytes [{}] ; "
                        "refusing to overwrite foreign code",
                        spec.name, loc.target, check.note, check.windowBytes);
            ++outcome.skipped;
            break;

        case patch::SiteState::UnknownBytes:
            if (cfg.respectExistingHooks) {
                log::compat("{}: SKIPPED at 0x{:X} — original bytes changed (expected [{}], found [{}]) ; "
                            "bRespectExistingHooks=true, possible foreign patch",
                            spec.name, loc.target, patch::hex_bytes(expected), check.currentBytes);
                ++outcome.skipped;
            } else {
                log::compat("{}: bRespectExistingHooks=false — forcing patch at 0x{:X} over unknown bytes [{}] "
                            "(no trampoline detected)",
                            spec.name, loc.target, check.currentBytes);
                if (patch::apply(loc.target, spec.replacement, {}, spec.name)) {
                    record_applied(spec.name, loc.target);
                    ++outcome.applied;
                } else {
                    ++outcome.skipped;
                }
            }
            break;

        case patch::SiteState::Unreadable:
            ++outcome.skipped;
            break;
        }
    }

    log::info("patch summary: applied={} alreadyPatched={} skipped={}",
              outcome.applied, outcome.alreadyPatched, outcome.skipped);
    return outcome;
}

void verify_patches(const Config& cfg)
{
    std::lock_guard applyLock(g_applyMutex);
    log::compat("kPostLoad: re-verifying patched sites (read-only, no re-patching)");
    for (const auto& spec : build_specs(cfg)) {
        if (!was_applied(spec.name))
            continue;
        const auto loc = locate(spec);
        if (!loc.pattern)
            continue;
        const std::span<const std::uint8_t> expected(loc.pattern->bytes.data() + spec.patchOffset,
                                                      spec.replacement.size());
        if (!spec.companionReplacement.empty()) {
            const auto pair = patch::inspect(loc.companion, spec.companionExpected, spec.companionReplacement);
            if (pair.state != patch::SiteState::AlreadyPatched)
                log::compat("{}: companion at 0x{:X} CHANGED ; bytes [{}]", spec.name, loc.companion,
                            pair.currentBytes);
        }
        const auto check = patch::inspect(loc.target, expected, spec.replacement);
        if (check.state == patch::SiteState::AlreadyPatched) {
            log::compat("{}: intact at 0x{:X}", spec.name, loc.target);
        } else if (check.state == patch::SiteState::Clean) {
            log::compat("{}: our patch at 0x{:X} was REVERTED (original bytes restored by another plugin)",
                        spec.name, loc.target);
        } else if (check.state == patch::SiteState::ForeignHook) {
            log::compat("{}: our patch at 0x{:X} was OVERWRITTEN by a foreign hook ({}) ; bytes [{}]",
                        spec.name, loc.target, check.note, check.windowBytes);
        } else {
            log::compat("{}: our patch at 0x{:X} was MODIFIED by another plugin ; bytes [{}]",
                        spec.name, loc.target, check.currentBytes);
        }
    }
}

} // namespace sf
