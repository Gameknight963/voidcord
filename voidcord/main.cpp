#include <Windows.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

namespace {

namespace fs = std::filesystem;

bool is_space(wchar_t ch) {
    return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n';
}

std::wstring trim(std::wstring s) {
    while (!s.empty() && is_space(s.front())) {
        s.erase(s.begin());
    }
    while (!s.empty() && is_space(s.back())) {
        s.pop_back();
    }
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

std::optional<fs::path> self_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return std::nullopt;
    }
    return fs::path(buf).parent_path();
}

std::optional<fs::path> read_path_file(const fs::path& file_path, const fs::path& base_dir) {
    std::ifstream in(file_path);
    if (!in.is_open()) {
        return std::nullopt;
    }
    std::string line;
    if (!std::getline(in, line) || line.empty()) {
        return std::nullopt;
    }
    const int wide_len = MultiByteToWideChar(
        CP_UTF8, 0, line.data(), static_cast<int>(line.size()), nullptr, 0);
    if (wide_len <= 0) {
        return std::nullopt;
    }
    std::wstring wide(static_cast<std::size_t>(wide_len), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, line.data(), static_cast<int>(line.size()), wide.data(), wide_len);
    wide = trim(std::move(wide));
    if (wide.empty()) {
        return std::nullopt;
    }
    fs::path p(wide);
    if (p.is_relative()) {
        p = base_dir / p;
    }
    return fs::weakly_canonical(p);
}

std::wstring quote_arg(const std::wstring& arg) {
    std::wstring out;
    out.push_back(L'"');
    out.append(arg);
    out.push_back(L'"');
    return out;
}

bool queue_dll_load(HANDLE process, HANDLE thread, const fs::path& dll_path) {
    const std::wstring dll_str = dll_path.wstring();
    const std::size_t bytes = (dll_str.size() + 1) * sizeof(wchar_t);

    void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::fprintf(stderr, "VirtualAllocEx failed (err=%lu)\n", GetLastError());
        return false;
    }

    if (!WriteProcessMemory(process, remote, dll_str.c_str(), bytes, nullptr)) {
        std::fprintf(stderr, "WriteProcessMemory failed (err=%lu)\n", GetLastError());
        return false;
    }

    const HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    const PAPCFUNC load_lib = reinterpret_cast<PAPCFUNC>(GetProcAddress(k32, "LoadLibraryW"));
    if (!load_lib) {
        std::fprintf(stderr, "GetProcAddress(LoadLibraryW) failed (err=%lu)\n", GetLastError());
        return false;
    }

    if (QueueUserAPC(load_lib, thread, reinterpret_cast<ULONG_PTR>(remote)) == 0) {
        std::fprintf(stderr, "QueueUserAPC failed (err=%lu)\n", GetLastError());
        return false;
    }

    return true;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    const std::optional<fs::path> launcher_dir = self_dir();
    if (!launcher_dir) {
        std::fprintf(stderr, "failed to resolve launcher directory\n");
        return 1;
    }

    std::optional<fs::path> target_exe;
    int forward_arg_start = 1;
    if (argc >= 2) {
        fs::path cli_path(argv[1]);
        if (cli_path.is_relative()) {
            cli_path = fs::current_path() / cli_path;
        }
        target_exe = fs::weakly_canonical(cli_path);
        forward_arg_start = 2;
    } else {
        target_exe = read_path_file(*launcher_dir / L"phoenix.path", *launcher_dir);
    }

    if (!target_exe || !fs::exists(*target_exe)) {
        std::fprintf(stderr, "Phoenix executable not found.\n");
        std::fprintf(stderr, "Pass its path as an argument, or create 'phoenix.path' next to voidcord.exe.\n");
        return 1;
    }

    const fs::path dll_path = *launcher_dir / L"voidcord_core.dll";
    if (!fs::exists(dll_path)) {
        std::fprintf(stderr, "voidcord_core.dll not found next to voidcord.exe\n");
        return 1;
    }

    std::wstring cmdline = quote_arg(target_exe->wstring());
    for (int i = forward_arg_start; i < argc; ++i) {
        cmdline.push_back(L' ');
        cmdline.append(quote_arg(argv[i]));
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    const std::wstring exe_str = target_exe->wstring();
    const std::wstring work_dir = target_exe->parent_path().wstring();

    if (!CreateProcessW(
            exe_str.c_str(),
            cmdline.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_SUSPENDED,
            nullptr,
            work_dir.c_str(),
            &si,
            &pi)) {
        std::fprintf(stderr, "CreateProcessW failed (err=%lu)\n", GetLastError());
        return 1;
    }

    const bool ok = queue_dll_load(pi.hProcess, pi.hThread, dll_path);
    if (!ok) {
        TerminateProcess(pi.hProcess, 1);
    } else {
        ResumeThread(pi.hThread);
        std::printf("started Phoenix (pid %lu) with %ls\n", pi.dwProcessId, dll_path.c_str());
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ok ? 0 : 1;
}
