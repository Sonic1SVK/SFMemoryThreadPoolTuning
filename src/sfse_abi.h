#pragma once

// Minimal, self-contained SFSE 2.x plugin ABI.
// Layouts match CommonLibSF/include/SFSE/Interfaces.h (SFSEPlugin_Load is the exported entry point).
#include <cstddef>
#include <cstdint>

namespace sfse {

using PluginHandle = std::uint32_t;

struct LoadInterface
{
    std::uint32_t sfseVersion;
    std::uint32_t runtimeVersion;
    std::uint32_t interfaceVersion;
    void* (*QueryInterface)(std::uint32_t);
    PluginHandle (*GetPluginHandle)();
    const void* (*GetPluginInfo)(const char*);
};

enum InterfaceType : std::uint32_t
{
    kInvalid = 0,
    kMessaging = 1,
    kTrampoline = 2,
    kMenu = 3,
    kTask = 4,
};

struct MessagingInterface
{
    enum : std::uint32_t
    {
        kVersion = 1
    };

    enum MessageType : std::uint32_t
    {
        kPostLoad,
        kPostPostLoad,
        kPostDataLoad,
        kPostPostDataLoad,
    };

    struct Message
    {
        const char* sender;
        std::uint32_t type;
        std::uint32_t dataLen;
        void* data;
    };

    std::uint32_t interfaceVersion;
    bool (*RegisterListener)(PluginHandle, const char*, void*);
    bool (*Dispatch)(PluginHandle, std::uint32_t, void*, std::uint32_t, const char*);
};

struct PluginVersionData
{
    enum : std::uint32_t
    {
        kVersion = 1,
        kAddressIndependenceSignatures = 1u << 0,
        kAddressIndependenceAddressLibrary = 1u << 1,
        kAddressIndependenceAddressLibraryV2 = 1u << 2,
        kStructureIndependenceNoStructs = 1u << 0,
        kStructureIndependenceInitialLayout = 1u << 1,
        kStructureIndependence1_8_86_Layout = 1u << 2,
        kStructureIndependence1_14_70_Layout = 1u << 3,
    };

    const std::uint32_t dataVersion{ kVersion };
    std::uint32_t pluginVersion{ 0 };
    char pluginName[256]{};
    char author[256]{};
    std::uint32_t addressIndependence{ kAddressIndependenceSignatures };
    std::uint32_t structureCompatibility{ kStructureIndependenceNoStructs };
    std::uint32_t compatibleVersions[16]{};
    std::uint32_t xseMinimum{ 0 };
    const std::uint32_t reservedNonBreaking{ 0 };
    const std::uint32_t reservedBreaking{ 0 };
};

static_assert(sizeof(MessagingInterface) == 0x18);
static_assert(offsetof(PluginVersionData, dataVersion) == 0x000);
static_assert(offsetof(PluginVersionData, pluginVersion) == 0x004);
static_assert(offsetof(PluginVersionData, pluginName) == 0x008);
static_assert(offsetof(PluginVersionData, author) == 0x108);
static_assert(offsetof(PluginVersionData, addressIndependence) == 0x208);
static_assert(offsetof(PluginVersionData, structureCompatibility) == 0x20C);
static_assert(offsetof(PluginVersionData, compatibleVersions) == 0x210);
static_assert(offsetof(PluginVersionData, xseMinimum) == 0x250);
static_assert(offsetof(PluginVersionData, reservedNonBreaking) == 0x254);
static_assert(offsetof(PluginVersionData, reservedBreaking) == 0x258);
static_assert(sizeof(PluginVersionData) == 0x25C);

[[nodiscard]] constexpr std::uint32_t pack_version(std::uint16_t major,
                                                  std::uint16_t minor,
                                                  std::uint16_t build,
                                                  std::uint16_t revision) noexcept
{
    return (static_cast<std::uint32_t>(major & 0xFFu) << 24) |
           (static_cast<std::uint32_t>(minor & 0xFFu) << 16) |
           (static_cast<std::uint32_t>(build & 0xFFFu) << 4) |
           (static_cast<std::uint32_t>(revision & 0xFu));
}

} // namespace sfse

extern "C" [[maybe_unused]] __declspec(dllexport) bool SFSEPlugin_Load(const sfse::LoadInterface* lf);
