#include <Windows.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

namespace {

namespace fs = std::filesystem;

bool IsSpace(wchar_t ch) {
    return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n';
}

std::wstring Trim(std::wstring s) {
    while (!s.empty() && IsSpace(s.front())) {
        s.erase(s.begin());
    }
    while (!s.empty() && IsSpace(s.back())) {
        s.pop_back();
    }
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

std::optional<fs::path> GetSelfDir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return std::nullopt;
    }
    return fs::path(buf).parent_path();
}

std::optional<fs::path> ReadPathFile(const fs::path& filePath, const fs::path& baseDir) {
    std::ifstream in(filePath);
    if (!in.is_open()) {
        return std::nullopt;
    }
    std::string line;
    if (!std::getline(in, line) || line.empty()) {
        return std::nullopt;
    }
    const int wideLen = MultiByteToWideChar(
        CP_UTF8, 0, line.data(), static_cast<int>(line.size()), nullptr, 0);
    if (wideLen <= 0) {
        return std::nullopt;
    }
    std::wstring wide(static_cast<std::size_t>(wideLen), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, line.data(), static_cast<int>(line.size()), wide.data(), wideLen);
    wide = Trim(std::move(wide));
    if (wide.empty()) {
        return std::nullopt;
    }
    fs::path p(wide);
    if (p.is_relative()) {
        p = baseDir / p;
    }
    return fs::weakly_canonical(p);
}

std::wstring QuoteArg(const std::wstring& arg) {
    std::wstring out;
    out.push_back(L'"');
    out.append(arg);
    out.push_back(L'"');
    return out;
}

bool QueueDllLoad(HANDLE process, HANDLE thread, const fs::path& dllPath) {
    const std::wstring dllStr = dllPath.wstring();
    const std::size_t bytes = (dllStr.size() + 1) * sizeof(wchar_t);

    void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::fprintf(stderr, "VirtualAllocEx failed (err=%lu)\n", GetLastError());
        return false;
    }

    if (!WriteProcessMemory(process, remote, dllStr.c_str(), bytes, nullptr)) {
        std::fprintf(stderr, "WriteProcessMemory failed (err=%lu)\n", GetLastError());
        return false;
    }

    const HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    const PAPCFUNC loadLib = reinterpret_cast<PAPCFUNC>(GetProcAddress(k32, "LoadLibraryW"));
    if (!loadLib) {
        std::fprintf(stderr, "GetProcAddress(LoadLibraryW) failed (err=%lu)\n", GetLastError());
        return false;
    }

    if (QueueUserAPC(loadLib, thread, reinterpret_cast<ULONG_PTR>(remote)) == 0) {
        std::fprintf(stderr, "QueueUserAPC failed (err=%lu)\n", GetLastError());
        return false;
    }

    return true;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    const std::optional<fs::path> launcherDir = GetSelfDir();
    if (!launcherDir) {
        std::fprintf(stderr, "failed to resolve launcher directory\n");
        return 1;
    }

    std::optional<fs::path> targetExe;
    int forwardArgStart = 1;
    if (argc >= 2) {
        fs::path cliPath(argv[1]);
        if (cliPath.is_relative()) {
            cliPath = fs::current_path() / cliPath;
        }
        targetExe = fs::weakly_canonical(cliPath);
        forwardArgStart = 2;
    } else {
        targetExe = ReadPathFile(*launcherDir / L"phoenix.path", *launcherDir);
    }

    if (!targetExe || !fs::exists(*targetExe)) {
        std::fprintf(stderr, "Phoenix executable not found.\n");
        std::fprintf(stderr, "Pass its path as an argument, or create 'phoenix.path' next to voidcord.exe.\n");
        return 1;
    }

    const fs::path dllPath = *launcherDir / L"voidcord_core.dll";
    if (!fs::exists(dllPath)) {
        std::fprintf(stderr, "voidcord_core.dll not found next to voidcord.exe\n");
        return 1;
    }

    std::wstring cmdline = QuoteArg(targetExe->wstring());
    for (int i = forwardArgStart; i < argc; ++i) {
        cmdline.push_back(L' ');
        cmdline.append(QuoteArg(argv[i]));
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    const std::wstring exeStr = targetExe->wstring();
    const std::wstring workDir = targetExe->parent_path().wstring();

    if (!CreateProcessW(
            exeStr.c_str(),
            cmdline.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_SUSPENDED,
            nullptr,
            workDir.c_str(),
            &si,
            &pi)) {
        std::fprintf(stderr, "CreateProcessW failed (err=%lu)\n", GetLastError());
        return 1;
    }

    const bool ok = QueueDllLoad(pi.hProcess, pi.hThread, dllPath);
    if (!ok) {
        TerminateProcess(pi.hProcess, 1);
    } else {
        ResumeThread(pi.hThread);
        std::printf("started Phoenix (pid %lu) with %ls\n", pi.dwProcessId, dllPath.c_str());
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ok ? 0 : 1;
}
