#include "config.h"

#include "log.h"

#include <Windows.h>
#include <algorithm>
#include <thread>

namespace sf {

namespace {

[[nodiscard]] std::uint32_t read_u32(const std::string& path,
                                     std::string_view section,
                                     std::string_view key,
                                     std::uint32_t fallback)
{
    const auto value = GetPrivateProfileIntW(
        std::wstring(section.begin(), section.end()).c_str(),
        std::wstring(key.begin(), key.end()).c_str(),
        static_cast<INT>(fallback),
        std::wstring(path.begin(), path.end()).c_str());
    return value < 0 ? fallback : static_cast<std::uint32_t>(value);
}

[[nodiscard]] bool read_bool(const std::string& path,
                             std::string_view section,
                             std::string_view key,
                             bool fallback)
{
    return read_u32(path, section, key, fallback ? 1u : 0u) != 0;
}

} // namespace

Config load_config(const std::string& iniPath)
{
    Config cfg;
    cfg.iniPath = iniPath;

    const DWORD attrs = GetFileAttributesW(std::wstring(iniPath.begin(), iniPath.end()).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        log::warn("config not found ({}), using defaults; a template INI is shipped next to the DLL", iniPath);
    }

    cfg.enabled = read_bool(iniPath, "General", "bEnablePatches", true);
    cfg.scrapHeapMaxMB = std::clamp(read_u32(iniPath, "Memory", "uScrapHeapMaxMB", 1024u), 64u, 4096u);
    cfg.fileHeapMaxMB = std::clamp(read_u32(iniPath, "Memory", "uFileHeapMaxMB", 256u), 16u, 4096u);
    cfg.streamerBufferMB = std::clamp(read_u32(iniPath, "Memory", "uStreamerBufferMB", 2048u), 1024u, 4096u);
    cfg.forceSkipAffinity = read_bool(iniPath, "CPU", "bForceSkipAffinity", true);

    cfg.respectExistingHooks = read_bool(iniPath, "Compatibility", "bRespectExistingHooks", true);
    cfg.detectMemoryFixes = read_bool(iniPath, "Compatibility", "bDetectMemoryFixes", true);
    cfg.memoryFixesSafeScrapHeapMB =
        std::clamp(read_u32(iniPath, "Compatibility", "uMemoryFixesSafeScrapHeapMB", 512u), 64u, 4096u);

    const auto hw = std::thread::hardware_concurrency();
    const std::uint32_t autoWorkers = std::clamp(hw == 0 ? 10u : hw, 6u, 10u);
    cfg.taskletWorkers = std::clamp(read_u32(iniPath, "CPU", "uTaskletWorkers", autoWorkers), 1u, 12u);

    log::info("config: enabled={} ScrapHeapMax={}MB FileHeapMax={}MB StreamerBuffer={}MB "
              "TaskletWorkers={} ForceSkipAffinity={}",
              cfg.enabled, cfg.scrapHeapMaxMB, cfg.fileHeapMaxMB, cfg.streamerBufferMB,
              cfg.taskletWorkers, cfg.forceSkipAffinity);
    log::compat("config: bRespectExistingHooks={} bDetectMemoryFixes={} uMemoryFixesSafeScrapHeapMB={}MB",
                cfg.respectExistingHooks, cfg.detectMemoryFixes, cfg.memoryFixesSafeScrapHeapMB);
    return cfg;
}

} // namespace sf
