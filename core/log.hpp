#pragma once

#include <Windows.h>
#include <string_view>

namespace voidcord::log {

void init(HMODULE self_module);
void write(std::string_view message);
void writef(const char* fmt, ...);

} // namespace voidcord::log
