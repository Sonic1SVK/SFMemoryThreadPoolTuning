#include "log.h"

#include <Windows.h>
#include <algorithm>
#include <cstdio>

namespace sf::log {
namespace {

// Win32 only (no CRT streams), so a line can still be written during process exit.
SRWLOCK g_lock = SRWLOCK_INIT;
HANDLE g_file = INVALID_HANDLE_VALUE;

void write_locked(std::string_view level, std::string_view message) noexcept
{
    if (g_file == INVALID_HANDLE_VALUE)
        return;
    SYSTEMTIME t{};
    GetLocalTime(&t);
    char line[4096];
    const int n = std::snprintf(line, sizeof(line) - 2, "[%02u:%02u:%02u.%03u] [%.*s] %.*s",
                                static_cast<unsigned>(t.wHour), static_cast<unsigned>(t.wMinute),
                                static_cast<unsigned>(t.wSecond), static_cast<unsigned>(t.wMilliseconds),
                                static_cast<int>(level.size()), level.data(),
                                static_cast<int>(message.size()), message.data());
    if (n < 0)
        return;
    auto len = std::min(static_cast<std::size_t>(n), sizeof(line) - 3);
    line[len++] = '\r';
    line[len++] = '\n';
    DWORD written{};
    WriteFile(g_file, line, static_cast<DWORD>(len), &written, nullptr);
}

} // namespace

bool open(const std::filesystem::path& path) noexcept
{
    AcquireSRWLockExclusive(&g_lock);
    if (g_file != INVALID_HANDLE_VALUE)
        CloseHandle(g_file);
    g_file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool ok = g_file != INVALID_HANDLE_VALUE;
    if (ok) {
        SYSTEMTIME t{};
        GetLocalTime(&t);
        char date[64]{};
        std::snprintf(date, sizeof(date), "SFMemoryThreadPoolTuning log opened %04u-%02u-%02u",
                      static_cast<unsigned>(t.wYear), static_cast<unsigned>(t.wMonth),
                      static_cast<unsigned>(t.wDay));
        write_locked("INFO", date);
    }
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

void write(std::string_view level, std::string_view message) noexcept
{
    AcquireSRWLockExclusive(&g_lock);
    write_locked(level, message);
    ReleaseSRWLockExclusive(&g_lock);
}

void try_write(std::string_view level, std::string_view message) noexcept
{
    if (!TryAcquireSRWLockExclusive(&g_lock))
        return;
    write_locked(level, message);
    ReleaseSRWLockExclusive(&g_lock);
}

} // namespace sf::log
