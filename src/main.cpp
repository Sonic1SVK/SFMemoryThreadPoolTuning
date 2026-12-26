#include "compat.h"
#include "config.h"
#include "log.h"
#include "patches.h"
#include "sfse_abi.h"

#include <Windows.h>
#include <algorithm>
#include <filesystem>
#include <string>

namespace {

HMODULE g_thisModule = nullptr;
sfse::PluginHandle g_pluginHandle = 0;
sf::Config g_activeConfig;

[[nodiscard]] std::wstring module_path(HMODULE module)
{
    if (!module)
        return {};
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD len = GetModuleFileNameW(module, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0)
            return {};
        if (len < buf.size()) {
            buf.resize(len);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

[[nodiscard]] std::filesystem::path plugin_directory()
{
    const auto self = module_path(g_thisModule);
    if (!self.empty())
        return std::filesystem::path(self).parent_path();
    return std::filesystem::current_path() / "SFSE" / "Plugins";
}

[[nodiscard]] std::filesystem::path game_directory()
{
    const auto exe = module_path(GetModuleHandleW(nullptr));
    if (!exe.empty())
        return std::filesystem::path(exe).parent_path();
    return {};
}

void on_post_load() noexcept
{
    try {
        const auto detection = sf::compat::detect(plugin_directory(), game_directory());
        sf::compat::log_detection(detection);
        sf::verify_patches(g_activeConfig);
    } catch (...) {
        sf::log::write("ERROR", "kPostLoad re-check failed with an exception");
    }
}

} // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) noexcept
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_thisModule = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}

// SFSE reads this from the export table before it calls any plugin code.
// Signature scanning + no game structs = version independent, so no runtime list is needed.
extern "C" {
__declspec(dllexport) constinit sfse::PluginVersionData SFSEPlugin_Version{
    .pluginVersion = sfse::pack_version(1, 1, 1, 0),
    .pluginName = "SFMemoryThreadPoolTuning",
    .author = "CE2 RE runtime tuning",
    .addressIndependence = sfse::PluginVersionData::kAddressIndependenceSignatures,
    .structureCompatibility = sfse::PluginVersionData::kStructureIndependenceNoStructs,
    .compatibleVersions = { 0 },
    .xseMinimum = 0,
};
}

extern "C" __declspec(dllexport) bool SFSEPlugin_Load(const sfse::LoadInterface* lf)
{
    if (!lf)
        return false;

    // Exceptions must not reach SFSE.
    try {
        g_pluginHandle = lf->GetPluginHandle ? lf->GetPluginHandle() : 0;

        const auto dir = plugin_directory();
        const auto logPath = (dir / "SFMemoryThreadPoolTuning.log").string();
        const auto iniPath = (dir / "SFMemoryThreadPoolTuning.ini").string();

        sf::log::open(logPath.c_str());
        sf::log::info("SFMemoryThreadPoolTuning 1.1.1 — SFSE runtime={:#x}, interface={:#x}",
                      lf->runtimeVersion, lf->interfaceVersion);

        auto cfg = sf::load_config(iniPath);
        const auto detection = sf::compat::detect(dir, game_directory());
        sf::compat::log_detection(detection);

        const bool memoryFixesActive =
            cfg.detectMemoryFixes && (detection.memoryFixesModule || detection.memoryFixesFile);
        if (memoryFixesActive) {
            cfg.scrapHeapMaxMB = std::min(cfg.scrapHeapMaxMB, cfg.memoryFixesSafeScrapHeapMB);
            sf::log::compat("Memory Fixes (#14925) active: capping P1 ScrapHeap reservation to {}MB "
                            "(uMemoryFixesSafeScrapHeapMB) to balance virtual reservation with periodic "
                            "working-set trimming",
                            cfg.scrapHeapMaxMB);
        } else {
            sf::log::compat("Standalone mode: P1 ScrapHeap reservation stays at {}MB", cfg.scrapHeapMaxMB);
        }

        g_activeConfig = cfg;
        const auto outcome = sf::apply_patches(cfg);
        if (outcome.applied == 0 && outcome.alreadyPatched == 0)
            sf::log::warn("no patches applied — check game version (expected 1.16.244.0) or competing hooks");

        const auto* messaging = static_cast<const sfse::MessagingInterface*>(
            lf->QueryInterface ? lf->QueryInterface(sfse::kMessaging) : nullptr);
        if (messaging && messaging->interfaceVersion <= sfse::MessagingInterface::kVersion &&
            messaging->RegisterListener) {
            const bool registered = messaging->RegisterListener(
                g_pluginHandle, "SFSE",
                reinterpret_cast<void*>(+[](sfse::MessagingInterface::Message* msg) {
                    if (msg && msg->type == sfse::MessagingInterface::kPostLoad)
                        on_post_load();
                }));
            sf::log::compat("SFSE kPostLoad listener registered={} (late compat/INI re-check)",
                            registered);
        } else {
            sf::log::warn("SFSE MessagingInterface unavailable; kPostLoad compat re-check skipped");
        }
    } catch (...) {
        sf::log::write("ERROR", "plugin load failed with an exception");
    }

    return true; // non-fatal: tuning plugin must never prevent the game from starting
}
