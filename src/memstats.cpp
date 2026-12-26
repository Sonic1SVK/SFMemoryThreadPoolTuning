#include "memstats.h"

#include "log.h"

#include <Windows.h>
#define PSAPI_VERSION 2 // GetProcessMemoryInfo -> K32GetProcessMemoryInfo (kernel32)
#include <psapi.h>

#include <atomic>
#include <cstdio>

namespace sf::mem {
namespace {

struct Snapshot
{
    long long ram{};
    long long peak{};
    long long commit{};
    long long va{}; // reserved + committed address space
};

Snapshot g_baseline;
std::atomic<bool> g_haveBaseline{ false };
std::atomic<bool> g_samplerStarted{ false };

[[nodiscard]] bool take(Snapshot& out) noexcept
{
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    MEMORYSTATUSEX status{};
    status.dwLength = sizeof(status);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                              sizeof(pmc)) ||
        !GlobalMemoryStatusEx(&status))
        return false;
    constexpr unsigned long long kMiB = 1024ull * 1024ull;
    out.ram = static_cast<long long>(pmc.WorkingSetSize / kMiB);
    out.peak = static_cast<long long>(pmc.PeakWorkingSetSize / kMiB);
    out.commit = static_cast<long long>(pmc.PrivateUsage / kMiB);
    out.va = static_cast<long long>((status.ullTotalVirtual - status.ullAvailVirtual) / kMiB);
    return true;
}

DWORD WINAPI sampler(LPVOID) noexcept
{
    for (;;) {
        Sleep(60'000);
        log_usage("sample");
    }
}

} // namespace

void capture_baseline() noexcept
{
    if (!g_haveBaseline && take(g_baseline))
        g_haveBaseline = true;
}

void log_usage(const char* tag, bool atExit) noexcept
{
    Snapshot now;
    if (!g_haveBaseline || !take(now))
        return;
    char text[320]{};
    std::snprintf(text, sizeof(text),
                  "%s: RAM %lld MiB (%+lld), peak %lld MiB, commit %lld MiB (%+lld), "
                  "address space %lld MiB (%+lld) [(+/-) = change since plugin load]",
                  tag, now.ram, now.ram - g_baseline.ram, now.peak, now.commit,
                  now.commit - g_baseline.commit, now.va, now.va - g_baseline.va);
    (atExit ? sf::log::try_write : sf::log::write)("MEM", text);
}

void start_sampler() noexcept
{
    if (g_samplerStarted.exchange(true))
        return;
    // Pin the DLL: the thread's code must stay mapped for the life of the process.
    HMODULE self{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(&sampler), &self))
        return;
    if (const HANDLE thread = CreateThread(nullptr, 0, sampler, nullptr, 0, nullptr))
        CloseHandle(thread);
}

} // namespace sf::mem
