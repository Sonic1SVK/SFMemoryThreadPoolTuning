#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace sf::compat {

struct IniSettings
{
    std::optional<std::int32_t> iNumHWThreads;
    std::optional<std::int32_t> bUseBackgroundLoad;
    std::optional<std::uint32_t> uMaxPrimaryJobThreads;
    std::optional<std::uint32_t> uMaxSecondaryJobThreads;

    [[nodiscard]] bool any() const noexcept
    {
        return iNumHWThreads.has_value() || bUseBackgroundLoad.has_value() ||
               uMaxPrimaryJobThreads.has_value() || uMaxSecondaryJobThreads.has_value();
    }
};

struct Detection
{
    bool memoryFixesModule{ false };
    bool memoryFixesFile{ false };
    std::wstring memoryFixesModulePath;
    std::wstring memoryFixesIniPath;
    bool stqcModule{ false };
    bool stqcFile{ false };
    std::wstring stqcModulePath;
    std::wstring stqcIniPath;
    std::vector<std::string> enginePluginDlls; // GTS / Engine Fixes / similar
    std::size_t otherPluginDlls{ 0 };
    std::vector<std::pair<std::wstring, IniSettings>> iniFindings;
    IniSettings effectiveIni;
};

[[nodiscard]] Detection detect(const std::filesystem::path& pluginDir,
                               const std::filesystem::path& gameDir);

void log_detection(const Detection& d);

} // namespace sf::compat
