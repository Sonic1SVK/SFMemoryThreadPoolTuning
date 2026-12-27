#include "compat.h"

#include "log.h"

#include <Windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cwctype>
#include <fstream>
#include <sstream>

namespace sf::compat {
namespace {

[[nodiscard]] std::wstring lower(std::wstring s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return std::towlower(c); });
    return s;
}

[[nodiscard]] std::string narrow(std::wstring_view s)
{
    std::string out;
    out.reserve(s.size());
    for (const wchar_t c : s)
        out.push_back(c < 128 ? static_cast<char>(c) : '?');
    return out;
}

[[nodiscard]] bool contains_ci(std::wstring_view haystack, std::wstring_view needle)
{
    return lower(std::wstring(haystack)).find(lower(std::wstring(needle))) != std::wstring::npos;
}

[[nodiscard]] bool is_engine_tweak_name(std::wstring_view name)
{
    return contains_ci(name, L"enginefixes") ||
           contains_ci(name, L"gatetostars") ||
           contains_ci(name, L"gts") ||
           contains_ci(name, L"memorytweaks") ||
           contains_ci(name, L"ini");
}

[[nodiscard]] bool is_stqc_dll_name(std::wstring_view name)
{
    return lower(std::wstring(name)) == L"stqc.dll";
}

[[nodiscard]] std::string trim(std::string s)
{
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos)
        return {};
    const auto last = s.find_last_not_of(" \t\r\n");
    std::string out = s.substr(first, last - first + 1);
    if (!out.empty() && static_cast<unsigned char>(out[0]) == 0xEF &&
        out.size() >= 3 && static_cast<unsigned char>(out[1]) == 0xBB &&
        static_cast<unsigned char>(out[2]) == 0xBF)
        out.erase(0, 3);
    return out;
}

[[nodiscard]] std::string lower_ascii(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

[[nodiscard]] IniSettings parse_ini(const std::filesystem::path& path)
{
    IniSettings out;
    std::ifstream in(path);
    if (!in)
        return out;

    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '#' || line[0] == '[')
            continue;
        const auto eq = line.find('=');
        if (eq == std::string::npos)
            continue;
        const auto key = lower_ascii(trim(line.substr(0, eq)));
        std::string val = trim(line.substr(eq + 1));
        const auto comment = val.find_first_of(";#");
        if (comment != std::string::npos)
            val = trim(val.substr(0, comment));

        if (key == "inumhwthreads") {
            try { out.iNumHWThreads = static_cast<std::int32_t>(std::stoll(val)); }
            catch (...) {}
        } else if (key == "busebackgroundload") {
            const auto lv = lower_ascii(val);
            if (lv == "1" || lv == "true" || lv == "on")
                out.bUseBackgroundLoad = 1;
            else if (lv == "0" || lv == "false" || lv == "off")
                out.bUseBackgroundLoad = 0;
        } else if (key == "umaxprimaryjobthreads") {
            try { out.uMaxPrimaryJobThreads = static_cast<std::uint32_t>(std::stoul(val)); }
            catch (...) {}
        } else if (key == "umaxsecondaryjobthreads") {
            try { out.uMaxSecondaryJobThreads = static_cast<std::uint32_t>(std::stoul(val)); }
            catch (...) {}
        }
    }
    return out;
}

void scan_loaded_modules(Detection& d)
{
    const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE)
        return;

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Module32FirstW(snap, &entry)) {
        do {
            const std::wstring_view mod = entry.szModule;
            const std::wstring_view path = entry.szExePath;
            if (contains_ci(mod, L"memoryfixes") || contains_ci(path, L"memoryfixes")) {
                d.memoryFixesModule = true;
                d.memoryFixesModulePath = path;
            } else if (is_stqc_dll_name(mod)) {
                d.stqcModule = true;
                d.stqcModulePath = path;
            } else if (contains_ci(mod, L"starfield.exe")) {
                // main executable, not an engine-tweak plugin
            } else if (is_engine_tweak_name(mod)) {
                d.enginePluginDlls.push_back(narrow(mod));
            }
        } while (Module32NextW(snap, &entry));
    }
    CloseHandle(snap);
}

void scan_plugin_dir(const std::filesystem::path& dir, Detection& d)
{
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec))
        return;

    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec))
            continue;
        const auto name = e.path().filename().wstring();
        const auto ext = lower(e.path().extension().wstring());
        if (ext != L".dll" && ext != L".ini")
            continue;

        if (contains_ci(name, L"memoryfixes")) {
            d.memoryFixesFile = true;
            if (ext == L".ini")
                d.memoryFixesIniPath = e.path().wstring();
        } else if (ext == L".dll" && is_stqc_dll_name(name)) {
            d.stqcFile = true;
        } else if (ext == L".ini" && lower(name) == L"stqc.ini") {
            d.stqcFile = true;
            d.stqcIniPath = e.path().wstring();
        } else if (ext == L".dll") {
            ++d.otherPluginDlls;
            if (is_engine_tweak_name(name))
                d.enginePluginDlls.push_back(narrow(name));
        }
    }
}

[[nodiscard]] std::filesystem::path documents_starfield_dir()
{
    wchar_t profile[MAX_PATH]{};
    const DWORD len = GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
    if (len == 0 || len >= MAX_PATH)
        return {};
    return std::filesystem::path(profile) / "Documents" / "My Games" / "Starfield";
}

void scan_game_ini(const std::filesystem::path& path, Detection& d)
{
    std::error_code ec;
    if (path.empty() || !std::filesystem::is_regular_file(path, ec))
        return;
    const auto settings = parse_ini(path);
    if (settings.any()) {
        d.iniFindings.emplace_back(path.wstring(), settings);
        // Later entries override earlier ones (priority: base -> custom -> plugin-local custom).
        if (settings.iNumHWThreads)
            d.effectiveIni.iNumHWThreads = settings.iNumHWThreads;
        if (settings.bUseBackgroundLoad)
            d.effectiveIni.bUseBackgroundLoad = settings.bUseBackgroundLoad;
        if (settings.uMaxPrimaryJobThreads)
            d.effectiveIni.uMaxPrimaryJobThreads = settings.uMaxPrimaryJobThreads;
        if (settings.uMaxSecondaryJobThreads)
            d.effectiveIni.uMaxSecondaryJobThreads = settings.uMaxSecondaryJobThreads;
    }
}

} // namespace

Detection detect(const std::filesystem::path& pluginDir, const std::filesystem::path& gameDir)
{
    Detection d;
    scan_loaded_modules(d);
    scan_plugin_dir(pluginDir, d);

    // Priority order: game base -> documents base -> documents custom -> game custom -> plugin custom.
    const auto docs = documents_starfield_dir();
    scan_game_ini(gameDir / "Starfield.ini", d);
    if (!docs.empty())
        scan_game_ini(docs / "Starfield.ini", d);
    if (!docs.empty())
        scan_game_ini(docs / "StarfieldCustom.ini", d);
    scan_game_ini(gameDir / "StarfieldCustom.ini", d);
    scan_game_ini(pluginDir / "StarfieldCustom.ini", d);

    std::sort(d.enginePluginDlls.begin(), d.enginePluginDlls.end());
    d.enginePluginDlls.erase(std::unique(d.enginePluginDlls.begin(), d.enginePluginDlls.end()),
                             d.enginePluginDlls.end());
    return d;
}

void log_detection(const Detection& d)
{
    const bool mf = d.memoryFixesModule || d.memoryFixesFile;
    if (mf) {
        log::compat("Starfield Memory Fixes (Nexus #14925, checker90) DETECTED: "
                    "loadedModule={} ({}) ; pluginFile={} ({})",
                    d.memoryFixesModule, narrow(d.memoryFixesModulePath),
                    d.memoryFixesFile, narrow(d.memoryFixesIniPath));
        log::compat("Memory Fixes periodically trims the working set via SetProcessWorkingSetSize; "
                    "keeping virtual reservations balanced avoids trim/reservation thrashing.");
    } else {
        log::compat("Starfield Memory Fixes (Nexus #14925): not detected (standalone mode).");
    }

    if (d.stqcModule || d.stqcFile) {
        log::compat("STQC - Starfield Texture Quality Control DETECTED: "
                    "loadedModule={} ({}) ; pluginFile={} ({})",
                    d.stqcModule, narrow(d.stqcModulePath),
                    d.stqcFile, narrow(d.stqcIniPath));
        log::compat("STQC compatibility: no instruction overlap with P1-P5 and no shared heap/tasklet state; "
                    "STQC writes runtime engine INI texture/VRAM settings and uses Windows threadpool workers. "
                    "No auto-adjustment applied.");
    }

    if (!d.enginePluginDlls.empty()) {
        std::string list;
        for (const auto& n : d.enginePluginDlls) {
            if (!list.empty())
                list += ", ";
            list += n;
        }
        log::compat("Co-installed engine/GTS-style plugin DLLs: {} (other SFSE DLLs: {})",
                    list, d.otherPluginDlls);
    } else {
        log::compat("No GTS/engine-tweak plugin DLL markers detected (other SFSE DLLs: {})",
                    d.otherPluginDlls);
    }

    if (d.effectiveIni.any()) {
        log::compat("StarfieldCustom.ini / Starfield.ini effective overrides: "
                    "iNumHWThreads={} bUseBackgroundLoad={} uMaxPrimaryJobThreads={} uMaxSecondaryJobThreads={}",
                    d.effectiveIni.iNumHWThreads ? std::to_string(*d.effectiveIni.iNumHWThreads) : "unset",
                    d.effectiveIni.bUseBackgroundLoad ? std::to_string(*d.effectiveIni.bUseBackgroundLoad) : "unset",
                    d.effectiveIni.uMaxPrimaryJobThreads ? std::to_string(*d.effectiveIni.uMaxPrimaryJobThreads) : "unset",
                    d.effectiveIni.uMaxSecondaryJobThreads ? std::to_string(*d.effectiveIni.uMaxSecondaryJobThreads) : "unset");
        for (const auto& [path, s] : d.iniFindings) {
            if (s.any())
                log::compat("  INI {}: iNumHWThreads={} bUseBackgroundLoad={}",
                            narrow(path),
                            s.iNumHWThreads ? std::to_string(*s.iNumHWThreads) : "unset",
                            s.bUseBackgroundLoad ? std::to_string(*s.bUseBackgroundLoad) : "unset");
        }
    } else {
        log::compat("StarfieldCustom.ini / Starfield.ini: no iNumHWThreads / bUseBackgroundLoad "
                    "overrides found (Gate To Stars #14902 engine INI tweaks not active).");
    }
}

} // namespace sf::compat
