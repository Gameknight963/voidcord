#pragma once

#include <Windows.h>
#include <string_view>

namespace voidcord::Log {

void Init(HMODULE selfModule);
void Write(std::string_view message);
void Writef(const char* fmt, ...);

} // namespace voidcord::Log
