#pragma once

#include <cstdint>
#include <string>

namespace sf {

struct Config
{
    bool enabled{ true };

    // Memory pools (MiB, power-of-two friendly)
    std::uint32_t scrapHeapMaxMB{ 1024 };   // was 64 MiB (0x04000000)
    std::uint32_t fileHeapMaxMB{ 256 };     // was 16 MiB (0x01000000)
    std::uint32_t streamerBufferMB{ 2048 }; // was 1024 MiB (0x40000000)

    // CPU tasklet pool
    std::uint32_t taskletWorkers{ 0 }; // 0 = auto: min(10, hardware_concurrency), min 6
    bool forceSkipAffinity{ true };

    // Compatibility with other SFSE plugins (#14925 / #14902)
    bool respectExistingHooks{ true };
    bool detectMemoryFixes{ true };
    std::uint32_t memoryFixesSafeScrapHeapMB{ 512 };

    std::string iniPath;
};

[[nodiscard]] Config load_config(const std::string& iniPath);

} // namespace sf
