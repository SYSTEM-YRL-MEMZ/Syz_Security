// ============================================================================
//  Syz Security 0.5.2_test — log.cpp（日志驻留 log.exe）
//
//  [1] 命名管道服务端 \\.\pipe\SyzLog：接收各模块日志并落盘
//  [2] 按天切分：logs\syz-YYYY-MM-DD.log，自动清理 30 天前
//  [3] --dump 输出今日日志末尾，便于排障
//  [4] 常驻线程心跳，掉线自动重建管道
// ============================================================================
#include "shared.h"

#include <iostream>
#include <string>

using namespace syz;

static std::atomic<bool> g_run{ true };

// ------------------------------------------------------------ 追加一行 ----
static void AppendLine(const std::string& utf8Line)
{
    if (utf8Line.empty()) return;
    EnsureDir(LogDir());
    std::wstring file = PathJoin(LogDir(), L"syz-" + TodayFile() + L".log");

    std::wstring text = Utf8ToWide(utf8Line);
    if (text.find(L'\n') == std::wstring::npos) text += L"\r\n";

    HANDLE h = CreateFileW(file.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    std::string data = WideToUtf8(text);
    DWORD wrote = 0;
    SetFilePointer(h, 0, nullptr, FILE_END);
    WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
}

// --------------------------------------------------------- 清理旧日志 -----
static void CleanOldLogs()
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(PathJoin(LogDir(), L"syz-*.log").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;

    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER u;
    u.LowPart = now.dwLowDateTime;
    u.HighPart = now.dwHighDateTime;

    do {
        ULARGE_INTEGER f;
        f.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        f.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        // FILETIME 100ns；30 天 = 30*24*3600*10^7
        if (u.QuadPart > f.QuadPart && (u.QuadPart - f.QuadPart) > 30ULL * 24 * 3600 * 10000000ULL) {
            DeleteFileW(PathJoin(LogDir(), fd.cFileName).c_str());
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// ------------------------------------------------------ 处理一个连接 ------
static void ServeClient(HANDLE pipe)
{
    char buf[8192];
    std::string pending;

    for (;;) {
        DWORD got = 0;
        BOOL ok = ReadFile(pipe, buf, sizeof(buf) - 1, &got, nullptr);
        if (!ok || got == 0) break;
        pending.append(buf, got);

        size_t pos;
        while ((pos = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, pos);
            pending.erase(0, pos + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) AppendLine(line);
        }
        if (pending.size() > 64 * 1024) pending.clear();   // 防御异常客户端
    }
    if (!pending.empty()) AppendLine(pending);
}

// ------------------------------------------------------------ 管道服务 ----
static void PipeServer()
{
    while (g_run) {
        HANDLE pipe = CreateNamedPipeW(
            PIPE_LOG,
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            8192, 8192, 0, nullptr);

        if (pipe == INVALID_HANDLE_VALUE) {
            SleepMs(1000);
            continue;
        }

        BOOL connected = ConnectNamedPipe(pipe, nullptr);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) connected = TRUE;
        }

        if (connected) {
            ServeClient(pipe);
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }
}

// ------------------------------------------------------------ 日志输出 ----
static int DumpLog()
{
    std::wstring file = PathJoin(LogDir(), L"syz-" + TodayFile() + L".log");
    std::wstring text;
    if (!ReadTextFile(file, text)) {
        std::wcout << L"今日暂无日志：" << file << std::endl;
        return 1;
    }
    std::vector<std::wstring> lines = Split(text, L'\n');
    size_t start = lines.size() > 200 ? lines.size() - 200 : 0;
    for (size_t i = start; i < lines.size(); ++i) std::wcout << lines[i] << std::endl;
    return 0;
}

// --------------------------------------------------------------- 入口 ------
int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleW(L"Syz Security 日志服务");

    bool dump = false;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--dump") == 0) dump = true;
    }

    if (dump) return DumpLog();

    if (!SingleInstance(L"Log")) return 0;

    EnsureDir(LogDir());
    CleanOldLogs();
    LogInfo(L"Log", L"日志驻留服务启动，管道 " + std::wstring(PIPE_LOG));

    std::thread cleaner([] {
        while (g_run) {
            for (int i = 0; i < 6 * 3600 && g_run; ++i) SleepMs(1000);
            if (g_run) CleanOldLogs();
        }
    });

    PipeServer();          // 阻塞，直到进程结束

    g_run = false;
    if (cleaner.joinable()) cleaner.join();
    return 0;
}