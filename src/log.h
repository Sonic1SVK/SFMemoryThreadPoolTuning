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
    write("INFO", std::format(fmt, std::forward<Args>(args)...));
}

template <class... Args>
void warn(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    write("WARN", std::format(fmt, std::forward<Args>(args)...));
}

template <class... Args>
void error(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    write("ERROR", std::format(fmt, std::forward<Args>(args)...));
}

// Compatibility / conflict-detection messages are always tagged [COMPAT].
template <class... Args>
void compat(std::format_string<Args...> fmt, Args&&... args) noexcept
{
    write("COMPAT", std::format(fmt, std::forward<Args>(args)...));
}

} // namespace sf::log
