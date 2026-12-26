#pragma once

#include <filesystem>
#include <format>
#include <string_view>
#include <utility>

namespace sf::log {

[[nodiscard]] bool open(const std::filesystem::path& path) noexcept;
void write(std::string_view level, std::string_view message) noexcept;
// Never blocks: drops the line if the log is locked (safe for DLL_PROCESS_DETACH).
void try_write(std::string_view level, std::string_view message) noexcept;

template <class... Args>
void info(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    try {
        write("INFO", std::format(fmt, std::forward<Args>(args)...));
    } catch (...) {
    }
}

template <class... Args>
void warn(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    try {
        write("WARN", std::format(fmt, std::forward<Args>(args)...));
    } catch (...) {
    }
}

template <class... Args>
void error(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    try {
        write("ERROR", std::format(fmt, std::forward<Args>(args)...));
    } catch (...) {
    }
}

// Compatibility / conflict-detection messages are always tagged [COMPAT].
template <class... Args>
void compat(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    try {
        write("COMPAT", std::format(fmt, std::forward<Args>(args)...));
    } catch (...) {
    }
}

} // namespace sf::log
