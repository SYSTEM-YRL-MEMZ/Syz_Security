// ============================================================================
//  Syz Security 0.5.2_test — realtime.cpp（实时防护 RealtimeProtection.exe）
//
//  [1] 优先走内核驱动 SyzKernel.sys 的文件写事件（内核级权限）
//  [2] 驱动不可用时回退 ReadDirectoryChangesW 监视关键目录
//  [3] 全类型扫描：不限扩展名，任何落盘文件都做 SHA256 + 本地启发 + 360 云查
//  [4] 命中即隔离，并用原生 Toast 通知（标题 Syz's Studio.Syz Security）
//  [5] 自保护：定期补齐核心文件；开机自启独立注册
// ============================================================================
#include "shared.h"

using namespace syz;

// ---------------------------------------------------------------- 全局 ----
static std::atomic<bool> g_run{ true };
static std::mutex              g_qMutex;
static std::condition_variable g_qCv;
static std::deque<std::wstring> g_queue;

struct RecentHit { uint64_t size; uint64_t tick; };
static std::mutex g_recentMutex;
static std::map<std::wstring, RecentHit> g_recent;

static std::atomic<uint64_t> g_events{ 0 };
static std::atomic<uint64_t> g_scanned{ 0 };
static std::atomic<uint64_t> g_blocked{ 0 };

// ------------------------------------------------------------ 队列投递 -----
static void PushPath(const std::wstring& path)
{
    if (path.empty()) return;
    std::wstring low = ToLower(path);
    if (low.find(L"\\$recycle.bin") != std::wstring::npos) return;
    if (low.find(L"\\system volume information") != std::wstring::npos) return;
    if (low.find(ToLower(InstallDir())) == 0) return;               // 自身安装目录
    if (low.find(ToLower(DataDir())) == 0) return;                  // 自身数据目录
    if (low.find(ToLower(QUARANTINE_DIR)) == 0) return;            // 隔离区（避免反复扫描密文）
    if (low.find(L"\\system32\\drivers\\syz") != std::wstring::npos) return;
    if (low.size() > 4 && low.substr(low.size() - 5) == L".syzq") return;
    if (!FileExists(path)) return;

    {
        std::lock_guard<std::mutex> lock(g_qMutex);
        if (g_queue.size() > 5000) g_queue.pop_front();             // 限流，丢弃最旧
        g_queue.push_back(path);
    }
    g_qCv.notify_one();
    ++g_events;
}

// ------------------------------------------------------------ 重复抑制 -----
static bool ShouldSkip(const std::wstring& path, uint64_t size)
{
    std::lock_guard<std::mutex> lock(g_recentMutex);
    auto it = g_recent.find(path);
    uint64_t now = GetTickCount64();
    if (it != g_recent.end()) {
        if (it->second.size == size && now - it->second.tick < 60 * 1000) return true;
    }
    if (g_recent.size() > 20000) g_recent.clear();
    g_recent[path] = { size, now };
    return false;
}

// ------------------------------------------------------------- 判定处理 ----
static void HandleFile(const std::wstring& path)
{
    uint64_t size = FileSizeOf(path);
    if (size == 0 || size > 512ULL * 1024ULL * 1024ULL) return;
    if (ShouldSkip(path, size)) return;

    std::string hash;
    uint64_t sz = 0;
    if (!Sha256File(path, hash, &sz)) return;    // 文件正被占用 / 无权读取

    Config cfg = Config::Load();                 // 每次读取，配置变更即时生效
    Verdict v = AnalyzeFull(cfg, path, sz, hash);
    ++g_scanned;

    if (v.risk == Risk::Clean) return;

    std::wstring name = v.name.empty() ? L"Syz.Realtime.Generic" : v.name;
    std::wstring action = L"已拦截";

    if (v.risk == Risk::Malicious) {
        // 稍微等一下，避免与写入方争夺句柄
        SleepMs(120);
        std::wstring qpath;
        if (QuarantineFile(path, name, hash, qpath)) {
            action = L"已隔离";
            LogWarn(L"Realtime", L"已隔离：" + path + L" | " + name);
        } else {
            LogWarn(L"Realtime", L"拦截但隔离失败（文件可能被占用）：" + path);
        }
        ++g_blocked;
    } else {
        LogWarn(L"Realtime", L"可疑文件（未隔离）：" + path + L" | " + v.reason);
        return;   // 可疑只记录，不打扰用户
    }

    ShowThreatToast(path, action);
}

// ------------------------------------------------------------- 扫描线程 ----
static void ScanWorker()
{
    for (;;) {
        std::wstring path;
        {
            std::unique_lock<std::mutex> lock(g_qMutex);
            g_qCv.wait_for(lock, std::chrono::seconds(2), [] { return !g_queue.empty() || !g_run; });
            if (!g_run && g_queue.empty()) return;
            if (g_queue.empty()) continue;
            path = g_queue.front();
            g_queue.pop_front();
        }
        HandleFile(path);
    }
}

// -------------------------------------------------------- 内核事件线程 -----
static bool RunDriverLoop()
{
    HANDLE drv = OpenDriver();
    if (drv == INVALID_HANDLE_VALUE) return false;

    DriverSetPid(GetCurrentProcessId());
    LogInfo(L"Realtime", L"已连接 SyzKernel.sys，进入内核事件模式");

    while (g_run) {
        SyzEvent ev = { 0 };
        if (!DriverGetEvent(drv, ev, 1000)) continue;
        if (ev.path[0] == 0) continue;
        PushPath(ev.path);
    }
    CloseHandle(drv);
    return true;
}

// ------------------------------------------------------ 用户态目录监视 -----
struct WatchTarget {
    std::wstring dir;
    HANDLE       h = INVALID_HANDLE_VALUE;
};

static void WatchThread(std::wstring dir)
{
    HANDLE h = CreateFileW(dir.c_str(), FILE_LIST_DIRECTORY,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    std::vector<unsigned char> buf(64 * 1024);
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    while (g_run) {
        DWORD ret = 0;
        ResetEvent(ov.hEvent);
        BOOL ok = ReadDirectoryChangesW(h, buf.data(), (DWORD)buf.size(), TRUE,
                                        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE |
                                        FILE_NOTIFY_CHANGE_LAST_WRITE,
                                        &ret, &ov, nullptr);
        if (!ok) break;

        DWORD wait = WaitForSingleObject(ov.hEvent, 800);
        if (wait == WAIT_TIMEOUT) {
            CancelIoEx(h, &ov);
            WaitForSingleObject(ov.hEvent, 500);
            continue;
        }
        if (!GetOverlappedResult(h, &ov, &ret, FALSE)) continue;

        size_t off = 0;
        while (off < ret) {
            FILE_NOTIFY_INFORMATION* fni = (FILE_NOTIFY_INFORMATION*)(buf.data() + off);
            if (fni->FileNameLength > 0) {
                std::wstring name(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                PushPath(PathJoin(dir, name));
            }
            if (fni->NextEntryOffset == 0) break;
            off += fni->NextEntryOffset;
        }
    }

    CloseHandle(ov.hEvent);
    CloseHandle(h);
}

// --------------------------------------------------------- 维护线程 -------
static void MaintainThread()
{
    while (g_run) {
        // [修改点] 原为 30 秒，会在驱动无法加载时频繁拉起控制台子进程；
        // 改为 5 分钟一次，且仅在测试签名开启时才尝试加载驱动。
        for (int i = 0; i < 300 && g_run; ++i) SleepMs(1000);
        if (!g_run) break;

        // 自保护：核心文件被删自动补回
        RestoreCoreFiles();

        if (!DriverOnline() && IsTestSigningOn()) {
            std::wstring exe = PathJoin(ExeDir(), L"SyzService.exe");
            std::wstring drv = PathJoin(ExeDir(), L"SyzKernel.sys");
            if (FileExists(exe) && FileExists(drv)) {
                std::wstring cmd = L"\"" + exe + L"\" --load-driver";
                STARTUPINFOW si = { 0 };
                si.cb = sizeof(si);
                PROCESS_INFORMATION pi = { 0 };
                std::vector<wchar_t> buf(cmd.begin(), cmd.end());
                buf.push_back(0);
                if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                                   nullptr, ExeDir().c_str(), &si, &pi)) {
                    WaitForSingleObject(pi.hProcess, 15000);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
        }
    }
}

// ------------------------------------------------------------- 自启动 -----
static void RegisterRealtimeAutoStart()
{
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hk, nullptr) != ERROR_SUCCESS)
        return;
    std::wstring v = L"\"" + PathJoin(ExeDir(), L"RealtimeProtection.exe") + L"\" --silent";
    RegSetValueExW(hk, L"Syz Security Realtime", 0, REG_SZ, (const BYTE*)v.c_str(),
                   (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk);
}

// --------------------------------------------------------------- 入口 ------
int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR lpCmdLine, int)
{
    std::wstring args = lpCmdLine ? lpCmdLine : L"";

    // 手动停止：RealtimeProtection.exe --stop
    if (args.find(L"--stop") != std::wstring::npos) {
        KillProcessByName(L"RealtimeProtection.exe");
        ClearRealtimeState();
        return 0;
    }

    if (!SingleInstance(L"Realtime")) return 0;

    EnsureDir(DataDir());
    LogInfo(L"Realtime", L"实时防护启动");

    if (!IsElevated()) {
        if (RelaunchElevated(L"--silent", false)) return 0;
    }

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    RegisterRealtimeAutoStart();
    RestoreCoreFiles();
    BackupCoreFiles();
    RegisterAumid();                       // Toast 需要 AUMID 注册
    WriteRealtimeState(false);

    // 扫描工作线程
    std::vector<std::thread> workers;
    for (int i = 0; i < 2; ++i) workers.emplace_back(ScanWorker);

    // 内核驱动事件线程；失败则回退到目录监视
    std::thread drvThread([] {
        if (RunDriverLoop()) return;
        LogWarn(L"Realtime", L"驱动不可用，回退到用户态目录监视");

        std::vector<std::wstring> dirs = {
            KnownFolder(CSIDL_DESKTOPDIRECTORY),
            PathJoin(KnownFolder(CSIDL_PROFILE), L"Downloads"),
            PathJoin(KnownFolder(CSIDL_LOCAL_APPDATA), L"Temp"),
            PathJoin(KnownFolder(CSIDL_APPDATA), L"Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            PathJoin(KnownFolder(CSIDL_COMMON_APPDATA), L"Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            PathJoin(KnownFolder(CSIDL_WINDOWS), L"Temp")
        };
        for (const std::wstring& d : dirs) {
            if (DirExists(d)) std::thread(WatchThread, d).detach();
        }

        // 启动目录兜底全量扫描一次
        for (const std::wstring& d : dirs) {
            if (!DirExists(d)) continue;
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileW(PathJoin(d, L"*").c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE) continue;
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                PushPath(PathJoin(d, fd.cFileName));
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    });

    std::thread maintainer(MaintainThread);

    // 消息循环：保持进程存活，响应退出
    MSG msg;
    while (g_run && GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_run = false;
    g_qCv.notify_all();
    for (auto& t : workers) if (t.joinable()) t.join();
    if (drvThread.joinable()) drvThread.join();
    if (maintainer.joinable()) maintainer.join();

    ClearRealtimeState();
    LogInfo(L"Realtime", L"实时防护退出");
    return 0;
}