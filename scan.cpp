// ============================================================================
//  Syz Security 0.5.2_test — scan.cpp（手动扫描器 Scan.exe）
//
//  [1] 参数：--quick 快速扫描 / --full 全盘扫描 / --custom 自定义目录
//  [2] 目录枚举（跳过隔离区、安装目录、系统卷影、重解析点）
//  [3] 多线程流水线：SHA256 -> 本地特征 -> 启发式 -> 360 云查
//  [4] 命中处理：隔离 + 原生 Toast（Syz's Studio.Syz Security）
//  [5] 结束汇总：无威胁时弹“本次扫描未发现威胁”Toast + 结果对话框
// ============================================================================
#include "shared.h"

#include <conio.h>
#include <iostream>

using namespace syz;

// ---------------------------------------------------------------- 统计 ----
static std::atomic<uint64_t> g_scanned{ 0 };
static std::atomic<uint64_t> g_bytes{ 0 };
static std::atomic<int>      g_threats{ 0 };
static std::atomic<int>      g_quarantined{ 0 };
static std::atomic<uint64_t> g_skipped{ 0 };
static std::atomic<bool>     g_stop{ false };

struct Hit {
    std::wstring path;
    std::wstring name;
    std::wstring source;
    std::wstring reason;
    bool         quarantined = false;
};

static std::mutex        g_hitMutex;
static std::vector<Hit>  g_hits;
static std::mutex        g_outMutex;
static std::wstring      g_currentDir;

// ------------------------------------------------------------ 控制台输出 ---
// [修改点] WriteConsoleW 在输出被重定向（服务 / 管道 / 自动化）时直接失败，
// 日志会凭空消失；这里失败后回落到 WriteFile + UTF-8。
static void WriteOut(const std::wstring& s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD wrote = 0;
    if (WriteConsoleW(h, s.c_str(), (DWORD)s.size(), &wrote, nullptr) && wrote == s.size())
        return;
    std::string utf8 = WideToUtf8(s);
    WriteFile(h, utf8.data(), (DWORD)utf8.size(), &wrote, nullptr);
}

static void Say(const std::wstring& s, bool sameLine = false)
{
    std::lock_guard<std::mutex> lock(g_outMutex);
    WriteOut(s + (sameLine ? L"\r" : L"\r\n"));
}

static void SayColored(const std::wstring& s, WORD color)
{
    std::lock_guard<std::mutex> lock(g_outMutex);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info;
    WORD old = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
    if (GetConsoleScreenBufferInfo(h, &info)) old = info.wAttributes;
    SetConsoleTextAttribute(h, color);
    WriteOut(s + L"\r\n");
    SetConsoleTextAttribute(h, old);
}

// ----------------------------------------------------------- 是否跳过目录 --
static bool SkipDir(const std::wstring& dir)
{
    std::wstring low = ToLower(dir);
    if (low.find(L"c:\\隔离区") != std::wstring::npos) return true;
    if (low == ToLower(InstallDir())) return true;
    if (low.find(L"\\$recycle.bin") != std::wstring::npos) return true;
    if (low.find(L"\\system volume information") != std::wstring::npos) return true;
    if (low.find(L"\\windows\\winsxs") != std::wstring::npos) return true;
    if (low.find(L"\\windows\\servicing") != std::wstring::npos) return true;
    if (low.find(L"\\.git\\") != std::wstring::npos) return true;
    return false;
}

// 收集文件列表（宽度优先，内存可控：全盘时按目录分段处理）
static void CollectFiles(const std::wstring& root, std::vector<std::wstring>& out,
                         std::atomic<uint64_t>& count)
{
    std::deque<std::wstring> dirs;
    dirs.push_back(root);

    while (!dirs.empty() && !g_stop) {
        std::wstring dir = dirs.front();
        dirs.pop_front();
        if (SkipDir(dir)) continue;

        WIN32_FIND_DATAW fd;
        std::wstring pattern = PathJoin(dir, L"*");
        HANDLE h = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd,
                                    FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (h == INVALID_HANDLE_VALUE) continue;

        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring full = PathJoin(dir, fd.cFileName);

            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;  // 防循环
                dirs.push_back(full);
            } else {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                if (sz == 0) continue;
                out.push_back(full);
                ++count;
            }
        } while (FindNextFileW(h, &fd));

        FindClose(h);
        if (out.size() > 200000) return;      // 分批，避免内存爆掉
    }
}

// ------------------------------------------------------------- 单文件扫描 ---
static void ScanOne(const Config& cfg, const std::wstring& path, uint64_t size)
{
    if (g_stop) return;

    std::string hash;
    uint64_t sz = 0;
    if (!Sha256File(path, hash, &sz)) { ++g_skipped; return; }

    Verdict v = AnalyzeFull(cfg, path, sz, hash);
    ++g_scanned;
    g_bytes += sz;

    if (v.risk == Risk::Malicious || v.risk == Risk::Suspicious) {
        Hit hit;
        hit.path = path;
        hit.name = v.name.empty() ? (v.risk == Risk::Malicious ? L"Malware.Syz.Generic" : L"Suspicious.Syz.Generic")
                                  : v.name;
        hit.source = v.source;
        hit.reason = v.reason;

        // [修改点] 可疑文件不隔离，提示语不能写“已拦截”（实际未处置）
        std::wstring action = (v.risk == Risk::Malicious) ? L"已拦截" : L"可疑，未处置";
        if (v.risk == Risk::Malicious) {
            std::wstring qpath;
            if (QuarantineFile(path, hit.name, hash, qpath)) {
                hit.quarantined = true;
                action = L"已隔离";
                ++g_quarantined;
            } else {
                LogWarn(L"Scan", L"隔离失败：" + path);
            }
            ++g_threats;
            // [修改点] 仅对“恶意”弹 Toast；可疑文件只记录，避免一次全盘几百条通知
            ShowThreatToast(path, action);
        }
        {
            std::lock_guard<std::mutex> lock(g_hitMutex);
            g_hits.push_back(hit);
        }

        SayColored((v.risk == Risk::Malicious ? L"[威胁] " : L"[可疑] ") + path +
                   L"  → " + hit.name + L"（" + action + L"）",
                   v.risk == Risk::Malicious ? FOREGROUND_RED | FOREGROUND_INTENSITY
                                             : FOREGROUND_RED | FOREGROUND_GREEN);
        LogWarn(L"Scan", (v.risk == Risk::Malicious ? L"发现威胁：" : L"发现可疑：") +
                         path + L" | " + hit.name + L" | " + v.reason);
    }
}

// ------------------------------------------------------------ 工作线程 -----
static void Worker(const Config& cfg, std::vector<std::wstring>* files, size_t begin, size_t end)
{
    for (size_t i = begin; i < end && !g_stop; ++i) {
        const std::wstring& p = (*files)[i];
        uint64_t sz = FileSizeOf(p);
        if (sz == 0) continue;
        if (cfg.maxFileSizeMB > 0 && sz > cfg.maxFileSizeMB * 1024ULL * 1024ULL) { ++g_skipped; continue; }
        ScanOne(cfg, p, sz);

        if ((g_scanned.load() % 200) == 0) {
            std::wstring line = Fmt(L"已扫描 %llu 个文件，发现 %d 个威胁…",
                                    (unsigned long long)g_scanned.load(), g_threats.load());
            Say(line, true);
        }
    }
}

// ------------------------------------------------------------- 目录选择 ----
static std::wstring PickFolder()
{
    wchar_t buf[MAX_PATH] = { 0 };
    BROWSEINFOW bi = { 0 };
    bi.hwndOwner = GetConsoleWindow();
    bi.pszDisplayName = buf;
    bi.lpszTitle = L"选择要扫描的文件夹";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return L"";
    std::wstring out;
    if (SHGetPathFromIDListW(pidl, buf)) out = buf;
    CoTaskMemFree(pidl);
    return out;
}

// --------------------------------------------------------------- 入口 ------
int wmain(int argc, wchar_t** argv)
{
    // 控制台 UTF-16 输出，避免中文乱码
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleW(L"Syz Security 扫描器");
    // [修改点] SHBrowseForFolder 需要 COM 初始化，否则自定义扫描必然返回空
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    if (!IsElevated()) {
        // [修改点] 原写法把 L"--" 指针与 wstring 相加，编译不过；改为显式拼接
        std::wstring m = (argc > 1 && argv[1]) ? std::wstring(argv[1]) : std::wstring(L"--quick");
        if (m.rfind(L"--", 0) == 0) m = m.substr(2);
        if (RelaunchElevated(L"--" + m, false))
            return 0;
    }

    std::wstring mode = argc > 1 ? argv[1] : L"--quick";
    // [新增] --quiet：不弹结果对话框（自动化 / 服务调用场景）
    bool quiet = false;
    for (int i = 1; i < argc; ++i)
        if (_wcsicmp(argv[i], L"--quiet") == 0) quiet = true;
    Config cfg = Config::Load();

    std::vector<std::wstring> roots;
    std::wstring title;

    if (mode == L"--quick") {
        title = L"快速扫描";
        roots.push_back(PathJoin(KnownFolder(CSIDL_DESKTOPDIRECTORY), L""));
        roots.push_back(PathJoin(KnownFolder(CSIDL_PROFILE), L"Downloads"));
        roots.push_back(PathJoin(KnownFolder(CSIDL_LOCAL_APPDATA), L"Temp"));
        roots.push_back(PathJoin(KnownFolder(CSIDL_APPDATA), L"Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
        roots.push_back(PathJoin(KnownFolder(CSIDL_COMMON_APPDATA), L"Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
        roots.push_back(PathJoin(KnownFolder(CSIDL_WINDOWS), L"Temp"));
    } else if (mode == L"--full") {
        title = L"全盘扫描";
        wchar_t drives[512] = { 0 };
        DWORD n = GetLogicalDriveStringsW(511, drives);
        for (DWORD i = 0; i < n;) {
            std::wstring d = drives + i;
            i += (DWORD)d.size() + 1;
            if (d.size() < 2) continue;
            UINT type = GetDriveTypeW(d.c_str());
            if (type == DRIVE_FIXED || type == DRIVE_REMOVABLE) roots.push_back(d);
        }
    } else if (mode == L"--custom") {
        title = L"自定义扫描";
        std::wstring dir = PickFolder();
        if (dir.empty()) {
            Say(L"已取消自定义扫描。");
            return 0;
        }
        roots.push_back(dir);
    } else if (mode == L"--path" && argc > 2) {
        // [新增] 便于命令行/自动化直接指定目录，安装包与测试都用它
        title = L"指定路径扫描";
        roots.push_back(argv[2]);
    } else {
        Say(L"用法：Scan.exe --quick | --full | --custom");
        return 2;
    }

    SayColored(L"==============================================", FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    SayColored(L"  Syz Security " + std::wstring(APP_VERSION) + L"  " + title,
               FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    SayColored(L"==============================================", FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    if (!CloudReady(cfg)) {
        SayColored(L"[提示] 未配置 360 云服务，本次仅本地检测。", FOREGROUND_RED | FOREGROUND_GREEN);
    }
    if (DriverOnline()) Say(L"[内核] SyzKernel.sys 已加载，扫描具备内核级权限。");
    else               Say(L"[内核] 驱动未加载，本次以管理员权限扫描。");

    LogInfo(L"Scan", L"开始" + title);

    uint64_t started = GetTickCount64();
    unsigned hw = std::thread::hardware_concurrency();
    int threads = cfg.scanThreads > 0 ? cfg.scanThreads : (int)(hw ? hw : 4);
    if (threads > 16) threads = 16;
    if (threads < 1) threads = 1;

    std::atomic<uint64_t> discovered{ 0 };

    for (const std::wstring& root : roots) {
        if (!DirExists(root) && !FileExists(root)) continue;
        Say(L"正在扫描：" + root);

        if (FileExists(root)) {
            ScanOne(cfg, root, FileSizeOf(root));
            continue;
        }

        std::vector<std::wstring> files;
        CollectFiles(root, files, discovered);
        if (files.empty()) continue;

        size_t chunk = (files.size() + threads - 1) / (size_t)threads;
        std::vector<std::thread> pool;
        for (int t = 0; t < threads; ++t) {
            size_t b = (size_t)t * chunk;
            size_t e = std::min(files.size(), b + chunk);
            if (b >= e) break;
            pool.emplace_back(Worker, std::cref(cfg), &files, b, e);
        }
        for (auto& th : pool) th.join();
    }

    uint64_t cost = (GetTickCount64() - started) / 1000;

    std::wstring summary = Fmt(L"扫描完成：%llu 个文件，%0.1f MB，用时 %llu 秒，威胁 %d 个，隔离 %d 个。",
                               (unsigned long long)g_scanned.load(),
                               (double)g_bytes.load() / (1024.0 * 1024.0),
                               (unsigned long long)cost,
                               g_threats.load(), g_quarantined.load());

    SayColored(L"", FOREGROUND_INTENSITY);
    SayColored(summary, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    LogInfo(L"Scan", summary);

    if (g_threats.load() == 0) {
        ShowCleanScanToast(g_scanned.load());
    }

    // 汇总窗口（从主界面拉起时用户能看到结果）
    std::wstring box = summary;
    if (!g_hits.empty()) {
        box += L"\r\n\r\n最近发现的威胁：";
        int shown = 0;
        for (const Hit& h : g_hits) {
            if (shown++ >= 5) { box += L"\r\n…"; break; }
            box += L"\r\n· " + FileNameOf(h.path) + L"（" + h.name + L"）";
        }
    }
    if (!quiet)
        MessageBoxW(nullptr, box.c_str(), L"Syz Security 扫描结果",
                    MB_OK | (g_threats.load() > 0 ? MB_ICONWARNING : MB_ICONINFORMATION));

    return g_threats.load() > 0 ? 1 : 0;
}