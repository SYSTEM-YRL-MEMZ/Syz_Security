// ============================================================================
//  Syz Security 0.5.2_test — setup.cpp（安装 / 卸载：Syz Security_Setup.exe）
//
//  [1] 内嵌 RCDATA 释放到 %ProgramFiles%\Syz Security
//  [2] 安装/启动系统服务、加载内核驱动、注册安全中心、配置自启
//  [3] 写入卸载信息、桌面与开始菜单快捷方式
//  [4] --uninstall 完整清理；/S 静默模式
// ============================================================================
#include "shared.h"
#include "payload.h"

#include <shlobj.h>
#include <shobjidl.h>
#include <iostream>

using namespace syz;

struct PayloadItem { int id; std::wstring rel; };

static const std::vector<PayloadItem>& Payloads()
{
    static const std::vector<PayloadItem> list = {
#define X(id, rel) { id, rel },
        SYZ_PAYLOAD(X)
#undef X
    };
    return list;
}

// ------------------------------------------------------------ 进度输出 ----
static void Step(const std::wstring& s, bool ok = true)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info;
    WORD old = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
    if (GetConsoleScreenBufferInfo(h, &info)) old = info.wAttributes;
    SetConsoleTextAttribute(h, ok ? (FOREGROUND_GREEN | FOREGROUND_INTENSITY)
                                  : (FOREGROUND_RED | FOREGROUND_INTENSITY));
    std::wstring line = std::wstring(ok ? L"[ OK ] " : L"[FAIL] ") + s + L"\r\n";
    DWORD wrote = 0;
    WriteConsoleW(h, line.c_str(), (DWORD)line.size(), &wrote, nullptr);
    SetConsoleTextAttribute(h, old);
}

// --------------------------------------------------------- 释放单个资源 ----
static bool ExtractOne(HMODULE mod, int id, const std::wstring& dest)
{
    HRSRC res = FindResourceW(mod, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) return false;
    DWORD size = SizeofResource(mod, res);
    HGLOBAL glob = LoadResource(mod, res);
    if (!glob) return false;
    void* data = LockResource(glob);
    if (!data) return false;

    size_t pos = dest.find_last_of(L"\\/");
    if (pos != std::wstring::npos) EnsureDir(dest.substr(0, pos));

    HANDLE f = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;

    DWORD wrote = 0;
    BOOL ok = WriteFile(f, data, size, &wrote, nullptr);
    CloseHandle(f);
    return ok && wrote == size;
}

// --------------------------------------------------------- 快捷方式 -------
static void CreateShortcut(const std::wstring& linkPath, const std::wstring& target,
                           const std::wstring& workDir, const std::wstring& desc)
{
    IShellLinkW* link = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IShellLinkW, (void**)&link)))
        return;

    link->SetPath(target.c_str());
    link->SetWorkingDirectory(workDir.c_str());
    link->SetDescription(desc.c_str());
    link->SetIconLocation(PathJoin(workDir, L"icon\\main.ico").c_str(), 0);

    IPersistFile* file = nullptr;
    if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, (void**)&file))) {
        file->Save(linkPath.c_str(), TRUE);
        file->Release();
    }
    link->Release();
}

static void MakeShortcuts()
{
    std::wstring exe = PathJoin(InstallDir(), L"Syz Security.exe");
    std::wstring dir = InstallDir();

    std::wstring desktop = KnownFolder(CSIDL_DESKTOPDIRECTORY);
    if (!desktop.empty())
        CreateShortcut(PathJoin(desktop, L"Syz Security.lnk"), exe, dir, L"Syz Security 杀毒软件");

    std::wstring startMenu = PathJoin(KnownFolder(CSIDL_COMMON_PROGRAMS), L"Syz Security");
    if (EnsureDir(startMenu))
        CreateShortcut(PathJoin(startMenu, L"Syz Security.lnk"), exe, dir, L"Syz Security 杀毒软件");
}

static void RemoveShortcuts()
{
    DeleteFileQuiet(PathJoin(KnownFolder(CSIDL_DESKTOPDIRECTORY), L"Syz Security.lnk"));
    std::wstring startMenu = PathJoin(KnownFolder(CSIDL_COMMON_PROGRAMS), L"Syz Security");
    DeleteFileQuiet(PathJoin(startMenu, L"Syz Security.lnk"));
    RemoveDirectoryW(startMenu.c_str());
}

// ----------------------------------------------------------- 停止进程 -----
static void StopAll()
{
    KillProcessByName(L"RealtimeProtection.exe");
    KillProcessByName(L"Syz Security.exe");
    KillProcessByName(L"Scan.exe");
    KillProcessByName(L"log.exe");
    SleepMs(600);
}

// ----------------------------------------------------------- 安装流程 -----
static bool Install(bool silent)
{
    std::wstring dir = InstallDir();
    Step(L"安装目录：" + dir);

    StopAll();
    if (!EnsureDir(dir)) { Step(L"无法创建安装目录", false); return false; }

    // 释放资源
    HMODULE self = GetModuleHandleW(nullptr);
    int total = 0, okCount = 0;
    for (const PayloadItem& p : Payloads()) {
        ++total;
        std::wstring dest = PathJoin(dir, p.rel);
        if (ExtractOne(self, p.id, dest)) ++okCount;
        else Step(L"释放失败：" + p.rel, false);
    }
    Step(Fmt(L"已释放 %d/%d 个文件", okCount, total), okCount == total);
    if (okCount == 0) return false;

    // 安装程序自身留一份，供卸载使用
    {
        std::wstring dst = PathJoin(dir, L"Syz Security_Setup.exe");
        if (_wcsicmp(ExePath().c_str(), dst.c_str()) != 0)
            CopyFileW(ExePath().c_str(), dst.c_str(), FALSE);
    }

    // 服务
    {
        std::wstring svc = PathJoin(dir, L"SyzService.exe");
        std::wstring cmd = L"\"" + svc + L"\" --install";
        STARTUPINFOW si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = { 0 };
        std::vector<wchar_t> buf(cmd.begin(), cmd.end());
        buf.push_back(0);
        bool ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                                 nullptr, dir.c_str(), &si, &pi) != FALSE;
        if (ok) { WaitForSingleObject(pi.hProcess, 30000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        Step(L"安装 Syz Security 服务", ok);
    }

    // 驱动
    {
        std::wstring svc = PathJoin(dir, L"SyzService.exe");
        std::wstring cmd = L"\"" + svc + L"\" --load-driver";
        STARTUPINFOW si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = { 0 };
        std::vector<wchar_t> buf(cmd.begin(), cmd.end());
        buf.push_back(0);
        bool ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                                 nullptr, dir.c_str(), &si, &pi) != FALSE;
        if (ok) { WaitForSingleObject(pi.hProcess, 20000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        Step(ok ? L"加载内核驱动 SyzKernel.sys" : L"加载内核驱动（可稍后由服务重试）", ok);
    }

    // 测试签名 + 开机任务（每次开机自动关闭驱动强制签名）
    {
        std::wstring msg;
        bool changed = false;
        ApplyBootTestSigning(msg, changed);
        Step(msg, true);
        if (changed || !IsTestSigningOn()) EnsureBootTask();
    }

    // 安全中心接管
    {
        std::wstring svc = PathJoin(dir, L"SyzService.exe");
        std::wstring cmd = L"\"" + svc + L"\" --takeover";
        STARTUPINFOW si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = { 0 };
        std::vector<wchar_t> buf(cmd.begin(), cmd.end());
        buf.push_back(0);
        if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, dir.c_str(), &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 20000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Step(L"向 Windows 安全中心注册");
    }

    // 自启 + 卸载信息 + 快捷方式
    SetAutoStartApp(true, PathJoin(dir, L"Syz Security.exe"));
    RegisterUninstallInfo(PathJoin(dir, L"Syz Security_Setup.exe"));
    MakeShortcuts();
    Step(L"创建快捷方式与卸载信息");

    LogInfo(L"Setup", L"安装完成：" + dir);

    // 结束提示与启动主程序
    {
        std::wstring exe = PathJoin(dir, L"Syz Security.exe");
        if (FileExists(exe)) {
            STARTUPINFOW si = { 0 };
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi = { 0 };
            std::wstring cmd = L"\"" + exe + L"\"";
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, dir.c_str(), &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    if (!silent) {
        MessageBoxW(nullptr,
            L"Syz Security 安装完成。\n\n"
            L"提示：内核驱动需要“禁用驱动程序强制签名”才能加载。\n"
            L"安装程序已把该项设置为开机自动生效，首次安装请重启一次电脑。",
            L"Syz Security 安装程序", MB_OK | MB_ICONINFORMATION);
    }
    return true;
}

// ----------------------------------------------------------- 卸载流程 -----
static bool Uninstall(bool silent)
{
    if (!silent) {
        if (MessageBoxW(nullptr, L"确定要卸载 Syz Security 吗？", L"卸载确认",
                        MB_YESNO | MB_ICONWARNING) != IDYES)
            return false;
    }

    StopAll();
    KillProcessByName(L"SyzService.exe");

    std::wstring dir = InstallDir();
    std::wstring svc = PathJoin(dir, L"SyzService.exe");

    if (FileExists(svc)) {
        std::wstring cmd = L"\"" + svc + L"\" --uninstall";
        STARTUPINFOW si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = { 0 };
        std::vector<wchar_t> buf(cmd.begin(), cmd.end());
        buf.push_back(0);
        if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, dir.c_str(), &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 20000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Step(L"移除系统服务");

        std::wstring cmd2 = L"\"" + svc + L"\" --unload-driver";
        std::vector<wchar_t> buf2(cmd2.begin(), cmd2.end());
        buf2.push_back(0);
        if (CreateProcessW(nullptr, buf2.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, dir.c_str(), &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 15000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Step(L"卸载内核驱动");
    }

    SetAutoStartApp(false);
    RemoveUninstallInfo();
    RemoveBootTask();
    ReleaseSecurityProduct();
    RemoveShortcuts();

    // 删除安装目录（先尝试整体删除，失败的留下提示）
    {
        std::wstring pattern = PathJoin(dir, L"*");
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                std::wstring p = PathJoin(dir, fd.cFileName);
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    // Fonts / icon 子目录
                    std::wstring sub = PathJoin(p, L"*");
                    WIN32_FIND_DATAW sfd;
                    HANDLE sh = FindFirstFileW(sub.c_str(), &sfd);
                    if (sh != INVALID_HANDLE_VALUE) {
                        do {
                            if (wcscmp(sfd.cFileName, L".") == 0 || wcscmp(sfd.cFileName, L"..") == 0) continue;
                            DeleteFileQuiet(PathJoin(p, sfd.cFileName));
                        } while (FindNextFileW(sh, &sfd));
                        FindClose(sh);
                    }
                    RemoveDirectoryW(p.c_str());
                } else {
                    DeleteFileQuiet(p);
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(dir.c_str());
        // [修改点] 卸载程序自身若在安装目录内运行，无法立即删除，登记重启后删除
        MoveFileExW(ExePath().c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    Step(L"删除程序文件");

    if (!silent)
        MessageBoxW(nullptr, L"Syz Security 已卸载。\n隔离区 C:\\隔离区 内的文件已保留。",
                    L"Syz Security 安装程序", MB_OK | MB_ICONINFORMATION);
    return true;
}

// --------------------------------------------------------------- 入口 ------
int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleW(L"Syz Security 安装程序");

    bool silent = false, uninstall = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (_wcsicmp(a.c_str(), L"/S") == 0 || _wcsicmp(a.c_str(), L"--silent") == 0) silent = true;
        if (_wcsicmp(a.c_str(), L"--uninstall") == 0) uninstall = true;
    }

    if (!IsElevated()) {
        std::wstring params = uninstall ? L"--uninstall" : L"";
        if (silent) params += L" /S";
        if (RelaunchElevated(params, true)) return 0;
        std::wcout << L"需要管理员权限才能安装 Syz Security。" << std::endl;
        if (!silent) system("pause");
        return 1;
    }

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info;
    if (GetConsoleScreenBufferInfo(h, &info)) {
        SetConsoleTextAttribute(h, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        std::wstring title = std::wstring(L"Syz Security ") + APP_VERSION +
                             (uninstall ? L"  卸载程序" : L"  安装程序") + L"\r\n";
        DWORD wrote = 0;
        WriteConsoleW(h, title.c_str(), (DWORD)title.size(), &wrote, nullptr);
        SetConsoleTextAttribute(h, info.wAttributes);
    }

    bool ok = uninstall ? Uninstall(silent) : Install(silent);

    CoUninitialize();

    if (!silent) {
        std::wcout << (ok ? L"操作完成，按任意键退出…" : L"操作失败，按任意键退出…") << std::endl;
        system("pause >nul");
    }
    return ok ? 0 : 1;
}