#include "log.h"

#include <Windows.h>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <string>

namespace sf::log {
namespace {

std::mutex g_mutex;
std::FILE* g_file = nullptr;

} // namespace

void open(const char* path) noexcept
{
    std::lock_guard lock(g_mutex);
    if (g_file)
        std::fclose(g_file);
    g_file = std::fopen(path, "w");
    if (g_file) {
        const auto now = std::chrono::system_clock::now();
        const auto t = std::chrono::system_clock::to_time_t(now);
        char buf[32]{};
        std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", std::localtime(&t));
        std::fprintf(g_file, "SFMemoryThreadPoolTuning log opened %s\n", buf);
        std::fflush(g_file);
    }
}

void close() noexcept
{
    std::lock_guard lock(g_mutex);
    if (g_file) {
        std::fclose(g_file);
        g_file = nullptr;
    }
}

void write(std::string_view level, std::string_view message) noexcept
{
    std::lock_guard lock(g_mutex);
    if (!g_file)
        return;
    const auto now = std::chrono::system_clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    const auto t = std::chrono::system_clock::to_time_t(now);
    char buf[32]{};
    std::strftime(buf, sizeof(buf), "%H:%M:%S", std::localtime(&t));
    std::fprintf(g_file, "[%s.%03lld] [%.*s] %.*s\n",
                 buf, static_cast<long long>(ms.count()),
                 static_cast<int>(level.size()), level.data(),
                 static_cast<int>(message.size()), message.data());
    std::fflush(g_file);
}

} // namespace sf::log
