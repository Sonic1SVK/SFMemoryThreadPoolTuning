#pragma once

#include <format>
#include <string_view>
#include <utility>

namespace sf::log {

void open(const char* path) noexcept;
void close() noexcept;
void write(std::string_view level, std::string_view message) noexcept;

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
