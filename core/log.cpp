#include "log.hpp"

#include <cstdarg>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>

namespace voidcord::Log {

namespace {

std::mutex g_mutex;
std::ofstream g_file;

} // namespace

void Init(HMODULE selfModule) {
    std::lock_guard<std::mutex> lock(g_mutex);
    wchar_t pathBuf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(selfModule, pathBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }

    std::filesystem::path logPath(pathBuf);
    logPath.replace_filename(L"voidcord.log");
    g_file.open(logPath, std::ios::out | std::ios::trunc);
}

void Write(std::string_view message) {
    std::lock_guard<std::mutex> lock(g_mutex);
    std::string line("[voidcord] ");
    line.append(message);
    line.push_back('\n');

    OutputDebugStringA(line.c_str());
    if (g_file.is_open()) {
        g_file.write(line.data(), static_cast<std::streamsize>(line.size()));
        g_file.flush();
    }
}

void Writef(const char* fmt, ...) {
    char buf[1024]{};
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    if (n > 0) {
        const std::size_t len = static_cast<std::size_t>(n) < sizeof(buf)
            ? static_cast<std::size_t>(n)
            : sizeof(buf) - 1;
        Write(std::string_view(buf, len));
    }
}

} // namespace voidcord::Log
