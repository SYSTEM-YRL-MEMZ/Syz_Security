// ============================================================================
//  Syz Security 0.5.2_test — service.cpp（系统服务 SyzService.exe）
//
//  [1] --install / --uninstall：注册系统服务（开机自启、SYSTEM 权限）
//  [2] --run：服务主体，守护驱动 + 实时防护 + 自保护
//  [3] --load-driver / --unload-driver：加载内核驱动 SyzKernel.sys
//  [4] --boot-config：开机自动关闭驱动强制签名（testsigning + nointegritychecks）
//  [5] --takeover：接管 Windows 安全中心注册
// ============================================================================
#include "shared.h"

#include <iostream>

using namespace syz;

static SERVICE_STATUS_HANDLE g_ssHandle = nullptr;
static SERVICE_STATUS        g_ss = { 0 };
static HANDLE                g_stopEvent = nullptr;

// -------------------------------------------------------- 驱动装载/卸载 ----
static bool EnsureDriverFile(std::wstring& sysPath)
{
    wchar_t winDir[MAX_PATH] = { 0 };
    GetWindowsDirectoryW(winDir, MAX_PATH);
    sysPath = PathJoin(PathJoin(winDir, L"System32\\drivers"), L"SyzKernel.sys");

    std::wstring src = PathJoin(ExeDir(), L"SyzKernel.sys");
    if (!FileExists(src)) {
        LogError(L"Driver", L"安装目录缺少 SyzKernel.sys");
        return false;
    }
    if (FileExists(sysPath)) {
        uint64_t a = FileSizeOf(src), b = FileSizeOf(sysPath);
        if (a == b) return true;                 // 大小一致视为同一版本
        // 驱动可能正在使用，先停再覆盖
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (scm) {
            SC_HANDLE s = OpenServiceW(scm, DRIVER_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS);
            if (s) {
                SERVICE_STATUS st = { 0 };
                ControlService(s, SERVICE_CONTROL_STOP, &st);
                CloseServiceHandle(s);
            }
            CloseServiceHandle(scm);
        }
        SleepMs(500);
    }
    if (!CopyFileW(src.c_str(), sysPath.c_str(), FALSE)) {
        LogError(L"Driver", Fmt(L"复制驱动失败，错误码 %lu", GetLastError()));
        return false;
    }
    return true;
}

static bool LoadDriver(std::wstring& msg)
{
    std::wstring sysPath;
    if (!EnsureDriverFile(sysPath)) { msg = L"驱动文件准备失败"; return false; }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { msg = Fmt(L"打开服务管理器失败 %lu", GetLastError()); return false; }

    SC_HANDLE svc = CreateServiceW(
        scm, DRIVER_NAME, DRIVER_NAME,
        SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, sysPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);

    bool created = (svc != nullptr);
    if (!svc) {
        svc = OpenServiceW(scm, DRIVER_NAME, SERVICE_ALL_ACCESS);
        if (svc) {
            ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
                                 SERVICE_NO_CHANGE, sysPath.c_str(), nullptr, nullptr,
                                 nullptr, nullptr, nullptr, DRIVER_NAME);
        }
    }
    if (!svc) {
        msg = Fmt(L"创建/打开驱动服务失败 %lu", GetLastError());
        CloseServiceHandle(scm);
        return false;
    }

    bool ok = StartServiceW(svc, 0, nullptr) != FALSE;
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_ALREADY_RUNNING) {
            ok = true;
            msg = L"驱动已在运行";
        } else if (err == 577 || err == ERROR_INVALID_IMAGE_HASH) {
            msg = L"驱动签名校验失败（错误 577），需先开启测试签名并重启";
        } else if (err == 1275) {
            msg = L"驱动被系统策略阻止（错误 1275）";
        } else {
            msg = Fmt(L"启动驱动失败 %lu%s", err, created ? L"（新建）" : L"");
        }
    } else {
        msg = L"驱动已加载";
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (ok) {
        SleepMs(300);
        if (DriverPing()) {
            msg = L"驱动已加载并通过 PING 检测";
            LogInfo(L"Driver", msg);
            return true;
        }
        msg = L"驱动已启动但 IOCTL 无响应（可能是版本不匹配）";
        LogWarn(L"Driver", msg);
        return false;
    }
    LogWarn(L"Driver", msg);
    return false;
}

static bool UnloadDriver()
{
    bool ok = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, DRIVER_NAME, SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS st = { 0 };
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        ok = DeleteService(svc) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

// ------------------------------------------------------- 实时防护拉起 -------
static void EnsureRealtimeRunning()
{
    bool running = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = { 0 };
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, L"RealtimeProtection.exe") == 0) { running = true; break; }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    if (running) return;

    std::wstring exe = PathJoin(ExeDir(), L"RealtimeProtection.exe");
    if (!FileExists(exe)) return;

    std::wstring cmd = L"\"" + exe + L"\" --silent";
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                       nullptr, ExeDir().c_str(), &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        LogInfo(L"Service", L"已拉起实时防护");
    }
}

// ------------------------------------------------------------ 服务控制 ----
static DWORD WINAPI ServiceCtrl(DWORD ctrl, DWORD, LPVOID, LPVOID)
{
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        g_ss.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_ssHandle, &g_ss);
        if (g_stopEvent) SetEvent(g_stopEvent);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        SetServiceStatus(g_ssHandle, &g_ss);
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI ServiceMain(DWORD, LPWSTR*)
{
    g_ssHandle = RegisterServiceCtrlHandlerExW(SERVICE_NAME, ServiceCtrl, nullptr);
    if (!g_ssHandle) return;

    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = SERVICE_START_PENDING;
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    SetServiceStatus(g_ssHandle, &g_ss);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    EnsureDir(DataDir());
    LogInfo(L"Service", L"服务启动");

    // 开机自动关闭驱动强制签名（仅测试用途）
    {
        std::wstring msg;
        bool changed = false;
        ApplyBootTestSigning(msg, changed);
        LogInfo(L"Service", L"测试签名检查：" + msg);
        if (changed) EnsureBootTask();
    }

    {
        std::wstring msg;
        LoadDriver(msg);
        LogInfo(L"Service", L"驱动：" + msg);
    }

    RegisterSecurityProduct();
    BackupCoreFiles();
    EnsureRealtimeRunning();

    g_ss.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_ssHandle, &g_ss);

    // 守护循环
    while (WaitForSingleObject(g_stopEvent, 60 * 1000) == WAIT_TIMEOUT) {
        RestoreCoreFiles();
        if (!DriverOnline()) {
            std::wstring msg;
            LoadDriver(msg);
        }
        EnsureRealtimeRunning();
    }

    g_ss.dwCurrentState = SERVICE_STOP_PENDING;
    SetServiceStatus(g_ssHandle, &g_ss);
    LogInfo(L"Service", L"服务停止");
    CloseHandle(g_stopEvent);
    g_ss.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_ssHandle, &g_ss);
}

// ------------------------------------------------------ 安装 / 卸载服务 ----
static bool InstallService()
{
    wchar_t sys[MAX_PATH] = { 0 };
    GetWindowsDirectoryW(sys, MAX_PATH);
    std::wstring exe = PathJoin(ExeDir(), L"SyzService.exe");

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        std::wcout << L"打开服务管理器失败：" << GetLastError() << std::endl;
        return false;
    }

    SC_HANDLE svc = CreateServiceW(
        scm, SERVICE_NAME, L"Syz Security Service",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, exe.c_str(), nullptr, nullptr, nullptr,
        L"LocalSystem", nullptr);

    bool ok = false;
    if (svc) {
        SERVICE_DESCRIPTIONW desc = { (LPWSTR)L"Syz Security 内核级实时防护与自保护服务" };
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        SERVICE_FAILURE_ACTIONSW fa = { 0 };
        SC_ACTION acts[3] = { { SC_ACTION_RESTART, 5000 }, { SC_ACTION_RESTART, 10000 }, { SC_ACTION_RESTART, 30000 } };
        fa.dwResetPeriod = 86400;
        fa.cActions = 3;
        fa.lpsaActions = acts;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
        ok = true;
    } else {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
            if (svc) {
                ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                     exe.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
                ok = true;
            }
        }
    }

    if (svc) {
        StartServiceW(svc, 0, nullptr);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static bool UninstallService()
{
    bool ok = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS st = { 0 };
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        SleepMs(800);
        ok = DeleteService(svc) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

// --------------------------------------------------------------- 入口 ------
int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleW(L"Syz Security 服务管理");

    std::wstring cmd = argc > 1 ? argv[1] : L"--status";

    if (cmd == L"--run") {
        SERVICE_TABLE_ENTRYW table[] = { { (LPWSTR)SERVICE_NAME, ServiceMain }, { nullptr, nullptr } };
        StartServiceCtrlDispatcherW(table);
        return 0;
    }
    if (cmd == L"--install") {
        bool ok = InstallService();
        std::wcout << (ok ? L"服务安装成功。" : L"服务安装失败。") << std::endl;
        return ok ? 0 : 1;
    }
    if (cmd == L"--uninstall") {
        bool ok = UninstallService();
        std::wcout << (ok ? L"服务已卸载。" : L"服务卸载失败或不存在。") << std::endl;
        return ok ? 0 : 1;
    }
    if (cmd == L"--load-driver") {
        std::wstring msg;
        bool ok = LoadDriver(msg);
        std::wcout << msg << std::endl;
        return ok ? 0 : 1;
    }
    if (cmd == L"--unload-driver") {
        bool ok = UnloadDriver();
        std::wcout << (ok ? L"驱动已卸载。" : L"驱动卸载失败。") << std::endl;
        return ok ? 0 : 1;
    }
    if (cmd == L"--boot-config") {
        std::wstring msg;
        bool changed = false;
        bool ok = ApplyBootTestSigning(msg, changed);
        std::wcout << msg << std::endl;
        return ok ? 0 : 1;
    }
    if (cmd == L"--takeover") {
        RegisterSecurityProduct();
        std::wcout << L"已向 Windows 安全中心注册 Syz Security。" << std::endl;
        return 0;
    }
    if (cmd == L"--release") {
        ReleaseSecurityProduct();
        std::wcout << L"已撤销安全中心注册。" << std::endl;
        return 0;
    }

    // 默认状态
    std::wcout << L"Syz Security " << APP_VERSION << std::endl;
    std::wcout << L"驱动状态：" << (DriverPing() ? L"已加载" : L"未加载") << std::endl;
    std::wcout << L"实时防护：" << (FileExists(StateFile()) ? L"运行中" : L"未运行") << std::endl;
    std::wcout << L"测试签名：" << (IsTestSigningOn() ? L"已开启" : L"未开启") << std::endl;
    std::wcout << L"云服务：" << (CloudReady(Cfg()) ? L"已配置" : L"未配置") << std::endl;
    return 0;
}
