#pragma once

namespace sf::mem {

// Call once, before any patch is applied.
void capture_baseline() noexcept;

// Logs one [MEM] line. atExit: never block (DllMain detach).
void log_usage(const char* tag, bool atExit = false) noexcept;

// Logs a line every 60 s until the process exits. Safe to call repeatedly.
void start_sampler() noexcept;

} // namespace sf::mem
