// ============================================================================
//  Syz Security 0.5.2_test  —  shared.h
//  公共头文件：五个 exe 共用（路径 / 日志 / 哈希 / HTTP / JSON / 配置 /
//  启发式 / 360 云查 / 隔离区 / Toast / 内核通道 / 安全中心 / 自保护 / 更新）
//
//  模块索引：
//    [1] 常量与基础工具        [2] 路径与文件
//    [3] 日志                  [4] 哈希（SHA256 / MD5）
//    [5] HTTP                  [6] JSON 极简解析
//    [7] 配置                  [8] 哈希缓存 / 本地特征
//    [9] 启发式分析            [10] 360 云查（网关签名）
//    [11] 隔离区               [12] Toast（原生 + 临时 ps1）
//    [13] 内核驱动通道         [14] Windows 安全中心
//    [15] 版本 / 自动更新      [16] 安装目录 / 自保护 / 自启 / 测试签名
// ============================================================================
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// [修改点] windows.h 的 min/max 宏会破坏 std::max/std::min（C2589），必须关闭
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <winioctl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propkey.h>
#include <propvarutil.h>
#include <shlwapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winsvc.h>
#include <winreg.h>

#include <string>
#include <vector>
#include <map>
#include <set>
#include <deque>
#include <mutex>
#include <atomic>
#include <thread>
#include <chrono>
#include <algorithm>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cwchar>
#include <sstream>

namespace syz {

// ============================================================ [1] 常量 ======
constexpr const wchar_t* APP_NAME    = L"Syz Security";
constexpr const wchar_t* APP_VERSION = L"0.5.2_test";
constexpr const wchar_t* APP_VENDOR  = L"Syz's Studio";
constexpr const wchar_t* APP_AUMID   = L"Syz's Studio.Syz Security";   // Toast 标题
constexpr const wchar_t* GITHUB_REPO = L"SYSTEM-YRL-MEMZ/Syz_Security";
constexpr const wchar_t* GITHUB_HOME = L"https://space.bilibili.com/3546663157238494";
constexpr const wchar_t* GITHUB_OWNER = L"Bilibili@SYSTEM-YRL-MEMZ";

constexpr const wchar_t* QUARANTINE_DIR   = L"C:\\\u9694\u79bb\u533a";      // C:\隔离区（不自动创建）
constexpr const wchar_t* PIPE_LOG         = L"\\\\.\\pipe\\SyzLog";
constexpr const wchar_t* DRIVER_LINK      = L"\\\\.\\SyzKernel";
constexpr const wchar_t* DRIVER_NAME      = L"SyzKernel";
constexpr const wchar_t* SERVICE_NAME     = L"SyzSecuritySvc";
constexpr const wchar_t* RUN_VALUE_NAME   = L"Syz Security";
constexpr const wchar_t* BOOT_TASK_NAME   = L"Syz Security Boot Config";
constexpr const wchar_t* CLOUD_DEFAULT_URL =
    L"https://api.f.360.cn/files/std/internal/v2/specimen_detail";

// ==================================================== [1] 基础小工具 ========
inline std::wstring Fmt(const wchar_t* fmt, ...)
{
    wchar_t buf[4096];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    return buf;
}

inline std::wstring ToLower(std::wstring s)
{
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

inline bool ContainsNoCase(const std::wstring& s, const std::wstring& sub)
{
    if (sub.empty()) return true;
    return ToLower(s).find(ToLower(sub)) != std::wstring::npos;
}

inline std::wstring Trim(const std::wstring& s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

inline std::vector<std::wstring> Split(const std::wstring& s, wchar_t sep)
{
    std::vector<std::wstring> out;
    std::wstring cur;
    for (wchar_t c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

inline std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

inline std::string WideToUtf8(const std::wstring& s)
{
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string a(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &a[0], n, nullptr, nullptr);
    return a;
}

inline uint64_t UnixNow()
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER li;
    li.LowPart = ft.dwLowDateTime;
    li.HighPart = ft.dwHighDateTime;
    return (uint64_t)((li.QuadPart - 116444736000000000ULL) / 10000000ULL);
}

inline std::wstring NowStamp()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    return Fmt(L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay,
               st.wHour, st.wMinute, st.wSecond);
}

inline std::wstring TodayFile()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    return Fmt(L"%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
}

inline void SleepMs(int ms) { Sleep((DWORD)ms); }

// ======================================================== [2] 路径 / 文件 ===
inline std::wstring PathJoin(const std::wstring& a, const std::wstring& b)
{
    if (a.empty()) return b;
    if (b.empty()) return a;
    wchar_t last = a[a.size() - 1];
    if (last == L'\\' || last == L'/') return a + b;
    return a + L"\\" + b;
}

inline std::wstring ExePath()
{
    wchar_t buf[MAX_PATH * 2] = { 0 };
    GetModuleFileNameW(nullptr, buf, _countof(buf));
    return buf;
}

inline std::wstring ExeDir()
{
    std::wstring p = ExePath();
    size_t pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? p : p.substr(0, pos);
}

// [修改点] 目录辅助函数此前定义在文件末尾 [16] 段，被 [3]/[7]/[8]/[11] 提前使用导致
// C3861，现上移到 [2] 段统一前置声明。
inline std::wstring KnownFolder(int csidl)
{
    wchar_t buf[MAX_PATH] = { 0 };
    if (FAILED(SHGetFolderPathW(nullptr, csidl, nullptr, SHGFP_TYPE_CURRENT, buf))) return L"";
    return buf;
}

inline std::wstring InstallDir()
{
    std::wstring pf = KnownFolder(CSIDL_PROGRAM_FILES);
    if (pf.empty()) pf = L"C:\\Program Files";
    return PathJoin(pf, L"Syz Security");
}

inline std::wstring DataDir()
{
    wchar_t buf[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH) > 0) return PathJoin(buf, L"Syz Security");
    return L"C:\\ProgramData\\Syz Security";
}

inline std::wstring LogDir()        { return PathJoin(DataDir(), L"logs"); }
inline std::wstring ConfigFile()    { return PathJoin(DataDir(), L"config.ini"); }
inline std::wstring StateFile()     { return PathJoin(DataDir(), L"realtime.state"); }
inline std::wstring HashCacheFile() { return PathJoin(DataDir(), L"hashcache.txt"); }
inline std::wstring SigFile()       { return PathJoin(DataDir(), L"signatures.txt"); }
inline std::wstring IconDir()       { return PathJoin(ExeDir(), L"icon"); }
inline std::wstring FontFile()      { return PathJoin(PathJoin(ExeDir(), L"Fonts"), L"Fonts.ttf"); }
inline std::wstring CoreBackupDir() { return PathJoin(DataDir(), L"core"); }

inline std::wstring FileNameOf(const std::wstring& p)
{
    size_t pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? p : p.substr(pos + 1);
}

inline std::wstring ExtOf(const std::wstring& p)
{
    std::wstring n = FileNameOf(p);
    size_t pos = n.find_last_of(L'.');
    if (pos == std::wstring::npos) return L"";
    return ToLower(n.substr(pos));
}

inline bool FileExists(const std::wstring& p)
{
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool DirExists(const std::wstring& p)
{
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

inline uint64_t FileSizeOf(const std::wstring& p)
{
    WIN32_FILE_ATTRIBUTE_DATA fd;
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fd)) return 0;
    return ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
}

inline bool EnsureDir(const std::wstring& dir)
{
    if (dir.empty()) return false;
    if (DirExists(dir)) return true;
    size_t pos = dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos && pos > 2) EnsureDir(dir.substr(0, pos));
    return CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

inline bool WriteTextFile(const std::wstring& path, const std::wstring& text, bool utf8)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    // [修改点] 原 std::string(text.begin(), text.end()) 会把 wchar_t 截断成 char
    //（C4244 + 非 ASCII 内容损坏），改为按系统 ANSI 代码页转换。
    std::string data;
    if (utf8) {
        data = WideToUtf8(text);
    } else {
        int need = WideCharToMultiByte(CP_ACP, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
        if (need > 0) {
            data.resize((size_t)need);
            WideCharToMultiByte(CP_ACP, 0, text.c_str(), (int)text.size(), &data[0], need, nullptr, nullptr);
        }
    }
    if (utf8) {
        const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        DWORD wrote = 0;
        WriteFile(f, bom, 3, &wrote, nullptr);
    }
    DWORD wrote = 0;
    BOOL ok = WriteFile(f, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(f);
    return ok != FALSE;
}

inline bool ReadTextFile(const std::wstring& path, std::wstring& out)
{
    out.clear();
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    std::string data;
    char buf[8192];
    DWORD got = 0;
    while (ReadFile(f, buf, sizeof(buf), &got, nullptr) && got > 0) data.append(buf, got);
    CloseHandle(f);
    if (data.size() >= 3 && (unsigned char)data[0] == 0xEF) data = data.substr(3);
    out = Utf8ToWide(data);
    return true;
}

inline bool DeleteFileQuiet(const std::wstring& p)
{
    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(p.c_str()) != FALSE;
}

// =============================================================== [3] 日志 ===
inline std::mutex& LogMutex() { static std::mutex m; return m; }

inline void LogWrite(const wchar_t* level, const wchar_t* comp, const std::wstring& msg)
{
    std::lock_guard<std::mutex> lock(LogMutex());
    EnsureDir(LogDir());
    std::wstring line = Fmt(L"%ls [%ls] [%ls] %ls\r\n", NowStamp().c_str(), level, comp, msg.c_str());
    std::wstring file = PathJoin(LogDir(), TodayFile() + L".log");
    HANDLE f = CreateFileW(file.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    std::string data = WideToUtf8(line);
    DWORD wrote = 0;
    WriteFile(f, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(f);
}

inline void LogInfo(const wchar_t* comp, const std::wstring& msg)  { LogWrite(L"INFO", comp, msg); }
inline void LogWarn(const wchar_t* comp, const std::wstring& msg)  { LogWrite(L"WARN", comp, msg); }
inline void LogError(const wchar_t* comp, const std::wstring& msg) { LogWrite(L"ERROR", comp, msg); }

// ============================================================= [4] 哈希 =====
inline std::string BytesToHex(const unsigned char* p, size_t n)
{
    static const char* hexd = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(hexd[(p[i] >> 4) & 0xF]);
        s.push_back(hexd[p[i] & 0xF]);
    }
    return s;
}

inline bool Sha256File(const std::wstring& path, std::string& hexOut, uint64_t* sizeOut = nullptr)
{
    hexOut.clear();
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<UCHAR> obj, hash, buf;
    bool ok = false;
    uint64_t total = 0;

    do {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) break;
        DWORD objLen = 0, cb = 0, hashLen = 0;
        if (!BCRYPT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0))) break;
        if (!BCRYPT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0))) break;
        obj.resize(objLen);
        hash.resize(hashLen);
        if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj.data(), objLen, nullptr, 0, 0))) break;

        buf.resize(1 << 20);
        bool readErr = false;
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(f, buf.data(), (DWORD)buf.size(), &got, nullptr)) { readErr = true; break; }
            if (got == 0) break;
            total += got;
            if (!BCRYPT_SUCCESS(BCryptHashData(hHash, buf.data(), got, 0))) { readErr = true; break; }
        }
        if (readErr) break;
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hHash, hash.data(), hashLen, 0))) break;
        hexOut = BytesToHex(hash.data(), hashLen);
        if (sizeOut) *sizeOut = total;
        ok = true;
    } while (false);

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    CloseHandle(f);
    return ok;
}

// 360 网关签名要 MD5(MD5(body)+key+nonce+ts+secret)[16:]，自带实现（不依赖 CNG 是否放开 MD5）
inline std::string Md5Hex(const std::string& in)
{
    static const uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
    static const int S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21 };

    std::vector<unsigned char> msg(in.begin(), in.end());
    uint64_t bitLen = (uint64_t)msg.size() * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    for (int i = 0; i < 8; ++i) msg.push_back((unsigned char)((bitLen >> (8 * i)) & 0xFF));

    uint32_t h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[16];
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t)msg[off + i * 4] | ((uint32_t)msg[off + i * 4 + 1] << 8) |
                   ((uint32_t)msg[off + i * 4 + 2] << 16) | ((uint32_t)msg[off + i * 4 + 3] << 24);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3;
        for (int i = 0; i < 64; ++i) {
            uint32_t f, g;
            if (i < 16)      { f = (b & c) | (~b & d); g = (uint32_t)i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (uint32_t)(5 * i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ d;          g = (uint32_t)(3 * i + 5) % 16; }
            else             { f = c ^ (b | ~d);       g = (uint32_t)(7 * i) % 16; }
            uint32_t sum = a + f + K[i] + w[g];
            uint32_t tmp = d;
            d = c;
            c = b;
            b = b + ((sum << S[i]) | (sum >> (32 - S[i])));
            a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d;
    }
    uint32_t hs[4] = { h0, h1, h2, h3 };
    unsigned char digest[16];
    for (int i = 0; i < 4; ++i)
        for (int b = 0; b < 4; ++b)
            digest[i * 4 + b] = (unsigned char)((hs[i] >> (8 * b)) & 0xFF);
    return BytesToHex(digest, 16);
}

// =============================================================== [5] HTTP ===
inline bool HttpRequest(const std::wstring& method, const std::wstring& url,
                        const std::string& body, const std::wstring& extraHeaders,
                        std::string& respOut, std::wstring& errOut,
                        const std::wstring& destFile = L"", DWORD* statusOut = nullptr)
{
    respOut.clear();
    errOut.clear();
    if (statusOut) *statusOut = 0;

    URL_COMPONENTS uc = { 0 };
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = { 0 };
    wchar_t path[4096] = { 0 };
    uc.lpszHostName = host;  uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;   uc.dwUrlPathLength = 4095;
    if (!WinHttpCrackUrl(url.c_str(), (DWORD)url.size(), 0, &uc)) {
        errOut = L"URL 解析失败";
        return false;
    }
    bool https = (uc.nScheme == INTERNET_SCHEME_HTTPS);

    HINTERNET s = WinHttpOpen(L"SyzSecurity/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) { errOut = L"WinHttpOpen 失败"; return false; }
    WinHttpSetTimeouts(s, 15000, 15000, 20000, 30000);

    // [修改点] 原实现不跟随 3xx，GitHub 下载地址会 302 到 objects.githubusercontent.com，
    // 导致更新包下载必然失败；这里打开自动重定向（最多 10 跳）。
    {
        DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        WinHttpSetOption(s, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));
    }

    bool ok = false;
    HINTERNET c = nullptr, r = nullptr;
    HANDLE fout = INVALID_HANDLE_VALUE;
    do {
        c = WinHttpConnect(s, host, uc.nPort ? uc.nPort : (https ? 443 : 80), 0);
        if (!c) { errOut = L"连接失败"; break; }

        std::wstring obj = path[0] ? path : L"/";
        r = WinHttpOpenRequest(c, method.c_str(), obj.c_str(), nullptr,
                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                               https ? WINHTTP_FLAG_SECURE : 0);
        if (!r) { errOut = L"创建请求失败"; break; }
        {   // 重定向策略必须设在请求句柄上
            DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
            WinHttpSetOption(r, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));
        }

        std::wstring headers = L"User-Agent: SyzSecurity/1.0\r\nAccept: application/json, */*\r\n";
        if (!extraHeaders.empty()) headers += extraHeaders + L"\r\n";

        BOOL sent = WinHttpSendRequest(r, headers.c_str(), (DWORD)-1L,
                                       body.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(),
                                       (DWORD)body.size(), (DWORD)body.size(), 0);
        if (!sent) { errOut = L"发送失败"; break; }
        if (!WinHttpReceiveResponse(r, nullptr)) { errOut = L"接收响应失败"; break; }

        DWORD code = 0, cb = sizeof(code);
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &code, &cb, WINHTTP_NO_HEADER_INDEX);
        if (statusOut) *statusOut = code;
        if (code < 200 || code >= 300) {
            errOut = Fmt(L"HTTP %lu", (unsigned long)code);
            break;
        }

        if (!destFile.empty()) {
            fout = CreateFileW(destFile.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (fout == INVALID_HANDLE_VALUE) { errOut = L"无法写入目标文件"; break; }
        }

        std::vector<char> buf(64 * 1024);
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(r, &avail)) { errOut = L"读取数据失败"; break; }
            if (avail == 0) { ok = true; break; }
            DWORD want = (DWORD)std::min<size_t>(avail, buf.size());
            DWORD got = 0;
            if (!WinHttpReadData(r, buf.data(), want, &got)) { errOut = L"读取数据失败"; break; }
            if (got == 0) { ok = true; break; }
            if (fout != INVALID_HANDLE_VALUE) {
                DWORD wrote = 0;
                WriteFile(fout, buf.data(), got, &wrote, nullptr);
            } else {
                respOut.append(buf.data(), got);
            }
        }
    } while (false);

    if (fout != INVALID_HANDLE_VALUE) CloseHandle(fout);
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return ok;
}

// =============================================================== [6] JSON ===
inline std::string JsonEscape(const std::string& s)
{
    std::string o;
    o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
        case '"':  o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n";  break;
        case '\r': o += "\\r";  break;
        case '\t': o += "\\t";  break;
        default:
            if ((unsigned char)c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", (unsigned)c); o += b; }
            else o.push_back(c);
        }
    }
    return o;
}

// 取 "key":"value" 的字符串值（支持 \" \\ \/ \n \uXXXX 的简化解码）
inline bool JsonFindString(const std::string& json, const std::string& key, std::wstring& out)
{
    std::string pat = "\"" + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return false;
    size_t colon = json.find(':', pos + pat.size());
    if (colon == std::string::npos) return false;
    size_t i = colon + 1;
    while (i < json.size() && (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n')) ++i;
    if (i >= json.size() || json[i] != '"') return false;
    ++i;
    std::string raw;
    for (; i < json.size(); ++i) {
        char c = json[i];
        if (c == '\\' && i + 1 < json.size()) {
            char n = json[i + 1];
            if (n == 'n') { raw.push_back('\n'); ++i; }
            else if (n == 'r') { raw.push_back('\r'); ++i; }
            else if (n == 't') { raw.push_back('\t'); ++i; }
            else if (n == 'u' && i + 5 < json.size()) {
                std::string hx = json.substr(i + 2, 4);
                unsigned cp = (unsigned)strtoul(hx.c_str(), nullptr, 16);
                if (cp < 0x80) raw.push_back((char)cp);
                else if (cp < 0x800) {
                    raw.push_back((char)(0xC0 | (cp >> 6)));
                    raw.push_back((char)(0x80 | (cp & 0x3F)));
                } else {
                    raw.push_back((char)(0xE0 | (cp >> 12)));
                    raw.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                    raw.push_back((char)(0x80 | (cp & 0x3F)));
                }
                i += 5;
            } else { raw.push_back(n); ++i; }
        } else if (c == '"') break;
        else raw.push_back(c);
    }
    out = Utf8ToWide(raw);
    return true;
}

inline bool JsonFindString(const std::string& json, const wchar_t* key, std::wstring& out)
{
    return JsonFindString(json, WideToUtf8(std::wstring(key)), out);
}

// 360 风险等级：10 纯白 / 20 白 / 30 灰白 / 40 未知 / 50-60 疑似 / 70 恶意
inline int JsonMaxLevel(const std::string& resp)
{
    int best = -1;
    const char* keys[] = { "\"level\"", "\"level_value\"" };
    for (const char* rawKey : keys) {
        std::string key(rawKey);
        size_t pos = 0;
        while ((pos = resp.find(key, pos)) != std::string::npos) {
            size_t colon = resp.find(':', pos + key.size());
            if (colon == std::string::npos) break;
            size_t i = colon + 1;
            while (i < resp.size() && (resp[i] == ' ' || resp[i] == '\t')) ++i;
            if (i < resp.size() && resp[i] == '"') ++i;
            int val = 0;
            bool any = false;
            while (i < resp.size() && resp[i] >= '0' && resp[i] <= '9') { val = val * 10 + (resp[i] - '0'); ++i; any = true; }
            if (any && val > best) best = val;
            pos = colon + 1;
        }
    }
    return best;
}

inline std::wstring JsonFirstVirusName(const std::string& resp)
{
    const char* keys[] = { "virus_name", "malware", "original_virus_name" };
    for (const char* k : keys) {
        std::wstring val;
        if (JsonFindString(resp, std::string(k), val) && !val.empty()) return val;
    }
    return L"";
}

// =============================================================== [7] 配置 ===
struct Config {
    bool         cloudEnabled  = false;      // 向导点“配置”后置 1
    bool         cloudAllFiles = true;       // 实时防护要全类型，默认每个文件都查云
    std::wstring cloudUrl      = CLOUD_DEFAULT_URL;
    std::wstring cloudKey      = L"";        // X-360-Key（AppID）
    std::wstring cloudSecret   = L"";        // SALT
    bool         autoUpdate    = true;
    int          cloudRate     = 8;
    int          scanThreads   = 0;
    uint64_t     maxFileSizeMB = 256;
    std::wstring quarantineDir = QUARANTINE_DIR;
    bool         realtimeEnabled = true;

    static Config Load()
    {
        Config c;
        std::wstring text;
        if (ReadTextFile(ConfigFile(), text)) {
            for (const std::wstring& raw : Split(text, L'\n')) {
                std::wstring line = Trim(raw);
                if (line.empty() || line[0] == L'#') continue;
                size_t eq = line.find(L'=');
                if (eq == std::wstring::npos) continue;
                std::wstring k = Trim(line.substr(0, eq));
                std::wstring v = Trim(line.substr(eq + 1));
                if (k == L"CloudEnabled")       c.cloudEnabled = (v == L"1");
                else if (k == L"CloudAllFiles") c.cloudAllFiles = (v == L"1");
                else if (k == L"CloudUrl" && !v.empty()) c.cloudUrl = v;
                else if (k == L"CloudKey")      c.cloudKey = v;
                else if (k == L"CloudSecret")   c.cloudSecret = v;
                else if (k == L"AutoUpdate")    c.autoUpdate = (v == L"1");
                else if (k == L"CloudRate")     c.cloudRate = std::max(1, _wtoi(v.c_str()));
                else if (k == L"ScanThreads")   c.scanThreads = _wtoi(v.c_str());
                else if (k == L"MaxFileSizeMB") { uint64_t m = (uint64_t)_wtoi64(v.c_str()); if (m > 0) c.maxFileSizeMB = m; }
                else if (k == L"QuarantineDir" && !v.empty()) c.quarantineDir = v;
                else if (k == L"RealtimeEnabled") c.realtimeEnabled = (v == L"1");
            }
        }
        if (c.cloudUrl.empty()) c.cloudUrl = CLOUD_DEFAULT_URL;
        return c;
    }

    void Save() const
    {
        std::wstring t;
        t += L"# Syz Security " + std::wstring(APP_VERSION) + L" \u914d\u7f6e\r\n";
        t += L"CloudEnabled="    + std::wstring(cloudEnabled ? L"1" : L"0") + L"\r\n";
        t += L"CloudAllFiles="   + std::wstring(cloudAllFiles ? L"1" : L"0") + L"\r\n";
        t += L"CloudUrl="        + cloudUrl + L"\r\n";
        t += L"CloudKey="        + cloudKey + L"\r\n";
        t += L"CloudSecret="     + cloudSecret + L"\r\n";
        t += L"AutoUpdate="      + std::wstring(autoUpdate ? L"1" : L"0") + L"\r\n";
        t += L"CloudRate="       + Fmt(L"%d", cloudRate) + L"\r\n";
        t += L"ScanThreads="     + Fmt(L"%d", scanThreads) + L"\r\n";
        t += L"MaxFileSizeMB="   + Fmt(L"%llu", (unsigned long long)maxFileSizeMB) + L"\r\n";
        t += L"QuarantineDir="   + quarantineDir + L"\r\n";
        t += L"RealtimeEnabled=" + std::wstring(realtimeEnabled ? L"1" : L"0") + L"\r\n";
        EnsureDir(DataDir());
        WriteTextFile(ConfigFile(), t, true);
    }
};

inline Config& Cfg()
{
    static Config c = Config::Load();
    return c;
}

inline void ReloadConfig() { Cfg() = Config::Load(); }

// 360 云查是否可用：开关 + 地址 + 凭据齐全
inline bool CloudReady(const Config& c)
{
    return c.cloudEnabled && !c.cloudUrl.empty() && !c.cloudKey.empty() && !c.cloudSecret.empty();
}

// ================================================= [8] 哈希缓存 / 特征库 ====
class HashCache {
public:
    void Load()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_map.clear();
        m_lines = 0;
        std::wstring text;
        if (!ReadTextFile(HashCacheFile(), text)) return;
        for (const std::wstring& raw : Split(text, L'\n')) {
            std::wstring line = Trim(raw);
            if (line.empty()) continue;
            size_t bar = line.find(L'|');
            if (bar == std::wstring::npos) continue;
            m_map[Trim(line.substr(0, bar))] = Trim(line.substr(bar + 1));
            ++m_lines;
        }
    }

    bool Get(const std::string& hash, std::wstring& val)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_map.find(Utf8ToWide(hash));
        if (it == m_map.end()) return false;
        val = it->second;
        return true;
    }

    void Put(const std::string& hash, const std::wstring& val, bool save = true)
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_map[Utf8ToWide(hash)] = val;
            if (!save) return;

            // [修改点] 原实现每次命中都把整张表重写一遍（O(n²)，文件涨到几万行会明显卡顿）；
            // 改为只追加一行，加载端本来就按行解析，语义不变。
            EnsureDir(DataDir());
            std::wstring line = Utf8ToWide(hash) + L"|" + val + L"\r\n";
            HANDLE f = CreateFileW(HashCacheFile().c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                                   nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (f == INVALID_HANDLE_VALUE) return;
            std::string data = WideToUtf8(line);
            DWORD wrote = 0;
            SetFilePointer(f, 0, nullptr, FILE_END);
            WriteFile(f, data.data(), (DWORD)data.size(), &wrote, nullptr);
            CloseHandle(f);

            // 追加到一定行数后压缩一次，防止文件无限膨胀
            if (++m_lines > 25000) {
                std::wstring t;
                for (auto& kv : m_map) t += kv.first + L"|" + kv.second + L"\r\n";
                WriteTextFile(HashCacheFile(), t, true);
                m_lines = m_map.size();
            }
        }
    }

private:
    std::mutex m_mutex;
    std::map<std::wstring, std::wstring> m_map;
    size_t m_lines = 0;
};

inline HashCache& Cache()
{
    static HashCache c;
    static std::once_flag once;
    std::call_once(once, [] { c.Load(); });
    return c;
}

// signatures.txt 每行： sha256|威胁名
inline bool LookupSignature(const std::string& hash, std::wstring& name)
{
    std::wstring text;
    if (!ReadTextFile(SigFile(), text)) return false;
    std::wstring key = Utf8ToWide(hash);
    for (const std::wstring& raw : Split(text, L'\n')) {
        std::wstring line = Trim(raw);
        if (line.empty() || line[0] == L'#') continue;
        size_t bar = line.find(L'|');
        if (bar == std::wstring::npos) continue;
        if (_wcsicmp(Trim(line.substr(0, bar)).c_str(), key.c_str()) == 0) {
            name = Trim(line.substr(bar + 1));
            if (name.empty()) name = L"Syz.Signature.Hit";
            return true;
        }
    }
    return false;
}

// ======================================================= [9] 启发式分析 =====
enum class Risk { Clean = 0, Suspicious = 1, Malicious = 2 };

struct Verdict {
    Risk         risk = Risk::Clean;
    std::wstring name;
    std::wstring reason;
    std::wstring source;
    bool         scanned = false;      // 是否真的分析过（用于“未发现威胁”统计）
};

inline std::vector<unsigned char> ReadFilePart(const std::wstring& path, size_t maxBytes)
{
    std::vector<unsigned char> out;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    out.resize(maxBytes);
    DWORD got = 0;
    if (!ReadFile(f, out.data(), (DWORD)maxBytes, &got, nullptr)) got = 0;
    out.resize(got);
    CloseHandle(f);
    return out;
}

inline bool IsPeFile(const std::vector<unsigned char>& d)
{
    if (d.size() < 0x40) return false;
    if (d[0] != 'M' || d[1] != 'Z') return false;
    DWORD peOff = *(const DWORD*)(d.data() + 0x3C);
    if (peOff + 4 > d.size()) return false;
    return d[peOff] == 'P' && d[peOff + 1] == 'E' && d[peOff + 2] == 0 && d[peOff + 3] == 0;
}

inline bool HasUtf16String(const std::vector<unsigned char>& d, const std::wstring& needle)
{
    if (needle.size() < 4) return false;
    std::string pat;
    for (wchar_t c : needle) { pat.push_back((char)(c & 0xFF)); pat.push_back(0); }
    if (pat.size() > d.size()) return false;
    return std::search(d.begin(), d.end(), pat.begin(), pat.end()) != d.end();
}

// 规则打分：>=60 恶意，>=30 可疑
inline Verdict AnalyzeLocal(const std::wstring& path, uint64_t size)
{
    Verdict v;
    v.source = L"本地启发式";
    v.scanned = true;

    static const std::set<std::wstring> riskyExt = {
        L".exe", L".dll", L".sys", L".scr", L".com", L".pif", L".cpl", L".ocx",
        L".ps1", L".bat", L".cmd", L".vbs", L".js", L".jse", L".wsf", L".hta",
        L".lnk", L".msi", L".jar", L".vbe", L".reg" };
    std::wstring ext = ExtOf(path);
    bool peLike = riskyExt.count(ext) > 0;

    int score = 0;
    std::vector<std::wstring> why;

    // 双扩展名（a.pdf.exe）
    std::wstring name = ToLower(FileNameOf(path));
    int dots = 0;
    for (wchar_t c : name) if (c == L'.') ++dots;
    if (dots >= 2 && peLike) { score += 25; why.push_back(L"双扩展名"); }

    // 隐藏/系统属性的可执行文件
    DWORD attr = GetFileAttributesW(path.c_str());
    if (peLike && attr != INVALID_FILE_ATTRIBUTES && (attr & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))) {
        score += 20; why.push_back(L"隐藏属性可执行文件");
    }

    // 高危目录里的可执行文件
    std::wstring low = ToLower(path);
    if (peLike && (low.find(L"\\temp\\") != std::wstring::npos ||
                   low.find(L"\\downloads\\") != std::wstring::npos ||
                   low.find(L"\\startup\\") != std::wstring::npos)) {
        score += 10; why.push_back(L"临时/下载/启动目录");
    }

    if (size > 0 && size <= (32ULL << 20)) {
        std::vector<unsigned char> head = ReadFilePart(path, 512 * 1024);
        if (!head.empty()) {
            bool pe = IsPeFile(head);
            if (pe) {
                score += 5;
                if (HasUtf16String(head, L"powershell -enc") ||
                    HasUtf16String(head, L"powershell -EncodedCommand")) { score += 35; why.push_back(L"PowerShell 编码执行"); }
                if (HasUtf16String(head, L"vssadmin delete shadows")) { score += 40; why.push_back(L"删除卷影副本"); }
                if (HasUtf16String(head, L"certutil -urlcache")) { score += 30; why.push_back(L"certutil 下载"); }
                if (HasUtf16String(head, L"regsvr32 /i:")) { score += 25; why.push_back(L"regsvr32 远程脚本"); }
                if (HasUtf16String(head, L"mshta http")) { score += 25; why.push_back(L"mshta 远程执行"); }
                if (HasUtf16String(head, L"\\CurrentVersion\\Run")) { score += 10; why.push_back(L"写自启动项"); }
            } else if (ext == L".ps1" || ext == L".bat" || ext == L".cmd" || ext == L".vbs" || ext == L".js") {
                std::string text((const char*)head.data(), head.size());
                std::string lower = text;
                for (auto& c : lower) c = (char)tolower((unsigned char)c);
                if (lower.find("frombase64string") != std::string::npos) { score += 30; why.push_back(L"Base64 解码执行"); }
                if (lower.find("invoke-webrequest") != std::string::npos ||
                    lower.find("downloadstring") != std::string::npos) { score += 30; why.push_back(L"脚本下载负载"); }
                if (lower.find("schtasks") != std::string::npos) { score += 15; why.push_back(L"脚本建计划任务"); }
                if (lower.find("http://") != std::string::npos || lower.find("https://") != std::string::npos) { score += 10; why.push_back(L"脚本内嵌 URL"); }
            }
        }
    }

    if (score >= 60) {
        v.risk = Risk::Malicious;
        v.name = L"Syz.Heur." + (why.empty() ? std::wstring(L"Generic") : why[0]);
        v.reason = Fmt(L"启发式评分 %d：%ls", score,
                       why.empty() ? L"多项可疑特征" : why[0].c_str());
    } else if (score >= 30) {
        v.risk = Risk::Suspicious;
        v.reason = Fmt(L"启发式评分 %d：%ls", score, why.empty() ? L"疑似" : why[0].c_str());
    } else {
        v.risk = Risk::Clean;
        v.reason = L"本地未发现可疑特征";
    }
    return v;
}

// ================================================= [10] 360 云查（签名） ==
inline std::mutex& CloudRateMutex() { static std::mutex m; return m; }
inline int64_t& CloudLastTick() { static int64_t t = 0; return t; }

inline void CloudRateWait(int perSecond)
{
    if (perSecond <= 0) perSecond = 8;
    int64_t interval = 1000 / perSecond;
    std::lock_guard<std::mutex> lock(CloudRateMutex());
    int64_t now = (int64_t)GetTickCount64();
    int64_t next = CloudLastTick() + interval;
    if (now < next) { SleepMs((int)(next - now)); now = (int64_t)GetTickCount64(); }
    CloudLastTick() = now;
}

inline Verdict CloudQuery(const Config& cfg, const std::string& hash)
{
    Verdict v;
    v.source = L"360云";
    if (!CloudReady(cfg) || hash.size() < 32) return v;   // 未配置：无云端结论
    v.scanned = true;

    static HashCache& cache = Cache();
    std::wstring cached;
    if (cache.Get(hash, cached)) {
        if (cached == L"clean") { v.risk = Risk::Clean; v.reason = L"云端已知安全"; }
        else { v.risk = Risk::Malicious; v.name = cached; v.reason = L"云端命中特征"; }
        return v;
    }

    CloudRateWait(cfg.cloudRate);

    const char* field = hash.size() == 32 ? "md5" : (hash.size() == 40 ? "sha1" : "sha256");
    std::string body = "{\"query\":{\"keywords\":[{\"field\":\"";
    body += field;
    body += "\",\"value\":\"" + JsonEscape(hash) + "\"},{\"field\":\"content_list\",\"value\":\"\"}]}}";

    std::string appid  = WideToUtf8(cfg.cloudKey);
    std::string secret = WideToUtf8(cfg.cloudSecret);

    char nonce[16] = { 0 };
    char stamp[32] = { 0 };
    sprintf_s(nonce, "%08llu",
              (unsigned long long)((GetTickCount64() ^ ((uint64_t)GetCurrentProcessId() * 7919ULL)) % 100000000ULL));
    sprintf_s(stamp, "%lld", (long long)UnixNow());

    std::string sig = Md5Hex(Md5Hex(body) + appid + std::string(nonce) + std::string(stamp) + secret).substr(16);

    std::wstring headers = L"Content-Type: application/json\r\n";
    headers += L"X-360-Key: " + cfg.cloudKey + L"\r\n";
    headers += L"X-360-Nonce: " + Utf8ToWide(std::string(nonce)) + L"\r\n";
    headers += L"X-360-Timestamp: " + Utf8ToWide(std::string(stamp)) + L"\r\n";
    headers += L"X-360-Signature: " + Utf8ToWide(sig) + L"\r\n";

    std::string resp;
    std::wstring err;
    DWORD status = 0;
    if (!HttpRequest(L"POST", cfg.cloudUrl, body, headers, resp, err, L"", &status)) {
        if (status == 401)      v.reason = L"360 云未授权（401）：API 密钥 / SALT 不匹配";
        else if (status == 429) v.reason = L"360 云限流（429）：稍后再试";
        else                    v.reason = L"云查询失败：" + err;
        return v;
    }

    std::wstring code, msg;
    JsonFindString(resp, L"code", code);
    if (!code.empty() && code != L"0") {
        JsonFindString(resp, L"msg", msg);
        v.reason = L"360 云返回错误 " + code + (msg.empty() ? L"" : (L"：" + msg));
        return v;
    }

    std::wstring name = JsonFirstVirusName(resp);
    int level = JsonMaxLevel(resp);
    if (level < 0) { v.reason = L"云端无记录"; return v; }

    if (level >= 70) {
        v.risk = Risk::Malicious;
        v.name = name.empty() ? L"Win32/Trojan.Syz.360" : name;
        v.reason = Fmt(L"360 云端判定恶意（level %d）", level);
        cache.Put(hash, v.name, true);
    } else if (level >= 50) {
        v.risk = Risk::Suspicious;
        v.name = name;
        v.reason = Fmt(L"360 云端判定疑似（level %d）", level);
    } else if (level <= 30) {
        v.risk = Risk::Clean;
        v.reason = Fmt(L"360 云端判定安全（level %d）", level);
        cache.Put(hash, L"clean", true);
    } else {
        v.reason = Fmt(L"360 云端无明确结论（level %d）", level);
    }
    return v;
}

// 完整判定：本地特征 -> 启发式 -> 360 云
inline Verdict AnalyzeFull(const Config& cfg, const std::wstring& path,
                           uint64_t size, const std::string& hash)
{
    Verdict v;
    v.source = L"本地特征库";
    std::wstring sigName;
    if (LookupSignature(hash, sigName)) {
        v.risk = Risk::Malicious;
        v.scanned = true;
        v.name = sigName;
        v.reason = L"命中本地特征库";
        return v;
    }

    v = AnalyzeLocal(path, size);

    if (CloudReady(cfg)) {
        Verdict cv = CloudQuery(cfg, hash);
        if (cv.risk == Risk::Malicious) return cv;
        if (cv.risk == Risk::Suspicious && v.risk == Risk::Clean) return cv;
        if (v.risk == Risk::Clean) {
            v.reason = cv.reason.empty() ? v.reason : cv.reason;
            v.source = cv.scanned ? L"本地 + 360云" : v.source;
        }
    }
    return v;
}

// ============================================================ [11] 隔离区 ===
struct QuarantineItem {
    std::wstring qpath;
    std::wstring original;
    std::wstring threat;
    uint64_t     size = 0;
    FILETIME     when = { 0, 0 };
};

inline std::wstring MakeQuarantinePath(const std::wstring& original, const std::string& hash)
{
    std::wstring tag = hash.empty() ? Fmt(L"%llu", (unsigned long long)UnixNow())
                                    : Utf8ToWide(hash.substr(0, 16));
    std::wstring base = FileNameOf(original);
    for (auto& c : base) {
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'|') c = L'_';
    }
    return PathJoin(QUARANTINE_DIR, tag + L"_" + base + L".syzq");
}

// 文件头：SYZQ1\0 + version(4) + seed(4) + size(8) + nameChars(4) + name(UTF16) + XOR 数据
inline bool QuarantineFile(const std::wstring& path, const std::wstring& threatName,
                           const std::string& hash, std::wstring& qpathOut)
{
    if (path.size() > 32767 || FileNameOf(path).empty()) return false;
    if (!EnsureDir(QUARANTINE_DIR)) {
        LogError(L"Quarantine", L"无法创建隔离区 " + std::wstring(QUARANTINE_DIR));
        return false;
    }

    HANDLE in = CreateFileW(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (in == INVALID_HANDLE_VALUE) return false;

    uint64_t size = FileSizeOf(path);
    uint32_t seed = (uint32_t)(GetTickCount64() ^ (size * 2654435761ULL));
    std::wstring qpath = MakeQuarantinePath(path, hash);

    HANDLE out = CreateFileW(qpath.c_str(), GENERIC_WRITE, 0, nullptr,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out == INVALID_HANDLE_VALUE) { CloseHandle(in); return false; }

    bool ok = false;
    do {
        DWORD wrote = 0;
        const unsigned char magic[6] = { 'S','Y','Z','Q','1',0 };
        uint32_t version = 1;
        uint32_t nameChars = (uint32_t)path.size();
        if (!WriteFile(out, magic, 6, &wrote, nullptr)) break;
        if (!WriteFile(out, &version, 4, &wrote, nullptr)) break;
        if (!WriteFile(out, &seed, 4, &wrote, nullptr)) break;
        if (!WriteFile(out, &size, 8, &wrote, nullptr)) break;
        if (!WriteFile(out, &nameChars, 4, &wrote, nullptr)) break;
        if (!WriteFile(out, path.data(), nameChars * 2, &wrote, nullptr)) break;

        std::vector<unsigned char> buf(256 * 1024);
        uint64_t off = 0;
        bool readErr = false;
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(in, buf.data(), (DWORD)buf.size(), &got, nullptr)) { readErr = true; break; }
            if (got == 0) break;
            for (DWORD i = 0; i < got; ++i) {
                uint64_t pos = off + i;
                uint32_t ks = seed ^ (uint32_t)(pos * 1103515245ULL + 12345ULL);
                buf[i] = (unsigned char)(buf[i] ^ (unsigned char)(ks >> 13));
            }
            off += got;
            if (!WriteFile(out, buf.data(), got, &wrote, nullptr)) { readErr = true; break; }
        }
        if (readErr) break;
        ok = true;
    } while (false);

    CloseHandle(out);
    CloseHandle(in);

    if (!ok) { DeleteFileQuiet(qpath); return false; }

    SetFileAttributesW(qpath.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY);
    qpathOut = qpath;

    // 记录元信息
    std::wstring meta = PathJoin(DataDir(), L"quarantine.txt");
    std::wstring all;
    ReadTextFile(meta, all);
    all += FileNameOf(qpath) + L"|" + path + L"|" + threatName + L"|" +
           Fmt(L"%llu", (unsigned long long)size) + L"|" + Fmt(L"%llu", (unsigned long long)UnixNow()) + L"\r\n";
    EnsureDir(DataDir());
    WriteTextFile(meta, all, true);

    DeleteFileQuiet(path);
    LogWarn(L"Quarantine", L"已隔离 " + path + L" -> " + qpath);
    return true;
}

inline void LoadQuarantineMeta(std::map<std::wstring, QuarantineItem>& items)
{
    std::wstring text;
    if (!ReadTextFile(PathJoin(DataDir(), L"quarantine.txt"), text)) return;
    for (const std::wstring& raw : Split(text, L'\n')) {
        std::wstring line = Trim(raw);
        if (line.empty()) continue;
        std::vector<std::wstring> f = Split(line, L'|');
        if (f.size() < 4) continue;
        QuarantineItem it;
        it.qpath = PathJoin(QUARANTINE_DIR, f[0]);
        it.original = f[1];
        it.threat = f[2];
        it.size = (uint64_t)_wtoi64(f[3].c_str());
        items[f[0]] = it;
    }
}

inline std::vector<QuarantineItem> ListQuarantine()
{
    std::vector<QuarantineItem> out;
    std::map<std::wstring, QuarantineItem> meta;
    LoadQuarantineMeta(meta);

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(PathJoin(QUARANTINE_DIR, L"*.syzq").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            QuarantineItem it;
            auto m = meta.find(fd.cFileName);
            if (m != meta.end()) it = m->second;
            else { it.qpath = PathJoin(QUARANTINE_DIR, fd.cFileName); it.original = L"(未知)"; it.threat = L"(未知)"; }
            it.qpath = PathJoin(QUARANTINE_DIR, fd.cFileName);
            it.size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            it.when = fd.ftCreationTime;
            out.push_back(it);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return out;
}

inline bool RestoreQuarantine(const std::wstring& qpath, std::wstring& originalOut, std::wstring& err)
{
    HANDLE in = CreateFileW(qpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (in == INVALID_HANDLE_VALUE) { err = L"打不开隔离文件"; return false; }

    bool ok = false;
    HANDLE out = INVALID_HANDLE_VALUE;
    do {
        unsigned char magic[6] = { 0 };
        DWORD got = 0;
        if (!ReadFile(in, magic, 6, &got, nullptr) || got != 6) { err = L"文件头损坏"; break; }
        if (memcmp(magic, "SYZQ1", 5) != 0) { err = L"不是隔离文件"; break; }

        uint32_t version = 0, seed = 0, nameChars = 0;
        uint64_t size = 0;
        if (!ReadFile(in, &version, 4, &got, nullptr) || got != 4) { err = L"头损坏"; break; }
        if (!ReadFile(in, &seed, 4, &got, nullptr) || got != 4) { err = L"头损坏"; break; }
        if (!ReadFile(in, &size, 8, &got, nullptr) || got != 8) { err = L"头损坏"; break; }
        if (!ReadFile(in, &nameChars, 4, &got, nullptr) || got != 4) { err = L"头损坏"; break; }
        if (nameChars == 0 || nameChars > 32767) { err = L"路径长度异常"; break; }

        std::wstring original(nameChars, 0);
        if (!ReadFile(in, &original[0], nameChars * 2, &got, nullptr) || got != nameChars * 2) {
            err = L"原路径读取失败";
            break;
        }
        originalOut = original;

        std::wstring dir = original;
        size_t pos = dir.find_last_of(L"\\/");
        if (pos != std::wstring::npos && pos > 2) EnsureDir(dir.substr(0, pos));

        out = CreateFileW(original.c_str(), GENERIC_WRITE, 0, nullptr,
                          CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (out == INVALID_HANDLE_VALUE) { err = L"无法写回原路径"; break; }

        std::vector<unsigned char> buf(256 * 1024);
        uint64_t off = 0;
        bool bad = false;
        for (;;) {
            if (!ReadFile(in, buf.data(), (DWORD)buf.size(), &got, nullptr)) { bad = true; break; }
            if (got == 0) break;
            for (DWORD i = 0; i < got; ++i) {
                uint64_t p = off + i;
                uint32_t ks = seed ^ (uint32_t)(p * 1103515245ULL + 12345ULL);
                buf[i] = (unsigned char)(buf[i] ^ (unsigned char)(ks >> 13));
            }
            off += got;
            DWORD wrote = 0;
            if (!WriteFile(out, buf.data(), got, &wrote, nullptr)) { bad = true; break; }
        }
        if (bad) { err = L"写回失败"; break; }
        ok = true;
    } while (false);

    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
    CloseHandle(in);

    if (!ok) {
        if (!originalOut.empty()) DeleteFileQuiet(originalOut);   // 清理半成品
        return false;
    }

    SetFileAttributesW(qpath.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(qpath.c_str());          // 还原后删副本，避免残留重复文件

    std::wstring meta = PathJoin(DataDir(), L"quarantine.txt");
    std::wstring text;
    if (ReadTextFile(meta, text)) {
        std::wstring keep;
        std::wstring target = FileNameOf(qpath);
        for (const std::wstring& raw : Split(text, L'\n')) {
            std::wstring line = Trim(raw);
            if (line.empty()) continue;
            size_t bar = line.find(L'|');
            if (bar != std::wstring::npos && line.substr(0, bar) == target) continue;
            keep += line + L"\r\n";
        }
        WriteTextFile(meta, keep, true);
    }
    return true;
}

// ============================================================ [12] Toast ====
inline std::wstring PsEscape(const std::wstring& s)
{
    std::wstring o;
    for (wchar_t c : s) {
        if (c == L'\'') o += L"''";
        else if (c == L'\r' || c == L'\n') o += L' ';
        else o += c;
    }
    return o;
}

inline std::wstring XmlEscape(const std::wstring& s)
{
    std::wstring o;
    for (wchar_t c : s) {
        switch (c) {
        case L'&': o += L"&amp;"; break;
        case L'<': o += L"&lt;"; break;
        case L'>': o += L"&gt;"; break;
        case L'"': o += L"&quot;"; break;
        case L'\'': o += L"&apos;"; break;
        default:
            if (c < 0x20 && c != L'\t') o += L' ';
            else o += c;
        }
    }
    return o;
}

inline void RegisterAumid()
{
    std::wstring key = std::wstring(L"Software\\Classes\\AppUserModelId\\") + APP_AUMID;
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS)
        return;
    std::wstring icon = PathJoin(IconDir(), L"main.ico");
    if (!FileExists(icon)) icon = ExePath();
    RegSetValueExW(hk, L"DisplayName", 0, REG_SZ, (const BYTE*)APP_AUMID,
                   (DWORD)((wcslen(APP_AUMID) + 1) * sizeof(wchar_t)));
    RegSetValueExW(hk, L"IconUri", 0, REG_SZ, (const BYTE*)icon.c_str(),
                   (DWORD)((icon.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk);

    // [修改点] 桌面应用要弹 Toast，必须在开始菜单里有一个带 AppUserModelID 的快捷方式，
    // 否则 ToastNotificationManager 会静默失败（只注册 AppUserModelId 注册表项不够）。
    wchar_t appData[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableW(L"APPDATA", appData, MAX_PATH) == 0) return;
    std::wstring progDir = PathJoin(appData, L"Microsoft\\Windows\\Start Menu\\Programs");
    std::wstring lnk = PathJoin(progDir, L"Syz Security.lnk");
    if (FileExists(lnk)) return;

    std::wstring target = PathJoin(InstallDir(), L"Syz Security.exe");
    if (!FileExists(target)) target = ExePath();

    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    IShellLinkW* link = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IShellLinkW, (void**)&link))) {
        link->SetPath(target.c_str());
        link->SetIconLocation(icon.c_str(), 0);

        IPropertyStore* store = nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_IPropertyStore, (void**)&store))) {
            PROPVARIANT pv;
            if (SUCCEEDED(InitPropVariantFromString(APP_AUMID, &pv))) {
                store->SetValue(PKEY_AppUserModel_ID, pv);
                store->Commit();
                PropVariantClear(&pv);
            }
            store->Release();
        }

        IPersistFile* pf = nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, (void**)&pf))) {
            pf->Save(lnk.c_str(), TRUE);
            pf->Release();
        }
        link->Release();
    }

    if (SUCCEEDED(hrCo)) CoUninitialize();
}

// 原生 Toast：写临时 xml + ps1，用 ToastNotificationManager 弹出，8 秒后清理
inline bool ShowToast(const std::wstring& title, const std::wstring& line1,
                      const std::wstring& line2)
{
    RegisterAumid();

    wchar_t tmp[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp);
    std::wstring base = PathJoin(tmp, Fmt(L"SyzToast_%lu_%llu",
                                          (unsigned long)GetCurrentProcessId(),
                                          (unsigned long long)GetTickCount64()));
    std::wstring xmlPath = base + L".xml";
    std::wstring psPath  = base + L".ps1";

    std::wstring xml = L"<toast activationType=\"foreground\">";
    xml += L"<visual><binding template=\"ToastGeneric\">";
    xml += L"<text>" + XmlEscape(title) + L"</text>";
    xml += L"<text>" + XmlEscape(line1) + L"</text>";
    if (!line2.empty()) xml += L"<text>" + XmlEscape(line2) + L"</text>";
    xml += L"</binding></visual><audio silent=\"true\"/></toast>";

    if (!WriteTextFile(xmlPath, xml, true)) return false;

    std::wstring ps;
    ps += L"$ErrorActionPreference='SilentlyContinue'\r\n";
    ps += L"[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]\r\n";
    ps += L"[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime]\r\n";
    ps += L"$t=[IO.File]::ReadAllText('" + PsEscape(xmlPath) + L"',[Text.Encoding]::UTF8)\r\n";
    ps += L"$d=[Windows.Data.Xml.Dom.XmlDocument]::new()\r\n";
    ps += L"$d.LoadXml($t)\r\n";
    ps += L"$n=[Windows.UI.Notifications.ToastNotification]::new($d)\r\n";
    ps += L"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('" + PsEscape(APP_AUMID) + L"').Show($n)\r\n";

    if (!WriteTextFile(psPath, ps, true)) { DeleteFileQuiet(xmlPath); return false; }

    wchar_t sysDir[MAX_PATH] = { 0 };
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring psExe = PathJoin(sysDir, L"WindowsPowerShell\\v1.0\\powershell.exe");
    if (!FileExists(psExe)) psExe = L"powershell.exe";

    std::wstring cmd = L"\"" + psExe + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + psPath + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (ok) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }

    std::wstring x = xmlPath, p = psPath;
    std::thread([x, p] {
        SleepMs(8000);
        DeleteFileQuiet(x);
        DeleteFileQuiet(p);
    }).detach();

    return ok != FALSE;
}

// 风险告警：标题固定 AUMID，正文=“检测到恶意文件，已隔离”，小字=路径
inline void ShowThreatToast(const std::wstring& path, const std::wstring& action)
{
    ShowToast(APP_AUMID, L"检测到恶意文件，" + action, path);
}

// 扫描完成（无威胁）：标题固定 AUMID，正文=“本次扫描未发现威胁”
inline void ShowCleanScanToast(uint64_t scanned)
{
    ShowToast(APP_AUMID, L"本次扫描未发现威胁", Fmt(L"共扫描 %llu 个文件", (unsigned long long)scanned));
}

// ======================================================= [13] 内核通道 ====
#define SYZ_IOCTL_PING      0x800
#define SYZ_IOCTL_SET_PID   0x801
#define SYZ_IOCTL_GET_EVENT 0x802

struct SyzEvent {
    ULONG  type;        // 1=写文件 2=进程创建
    ULONG  pid;
    WCHAR  path[512];
};

inline HANDLE OpenDriver()
{
    return CreateFileW(DRIVER_LINK, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
}

inline bool DriverOnline()
{
    HANDLE h = OpenDriver();
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

inline bool DriverPing()
{
    HANDLE h = OpenDriver();
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, SYZ_IOCTL_PING, nullptr, 0, nullptr, 0, &ret, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

inline bool DriverSetPid(DWORD pid)
{
    HANDLE h = OpenDriver();
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, SYZ_IOCTL_SET_PID, &pid, sizeof(pid), nullptr, 0, &ret, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

inline bool DriverGetEvent(HANDLE drv, SyzEvent& ev, DWORD timeoutMs = 1000)
{
    DWORD ret = 0;
    return DeviceIoControl(drv, SYZ_IOCTL_GET_EVENT, &timeoutMs, sizeof(timeoutMs),
                           &ev, sizeof(ev), &ret, nullptr) != FALSE;
}

// ===================================================== [14] 安全中心 WSC ==
inline void RegisterSecurityProduct()
{
    const wchar_t* key = L"SOFTWARE\\Syz's Studio\\Syz Security";
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, nullptr, 0,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hk, nullptr) != ERROR_SUCCESS) return;

    auto setSz = [&](const wchar_t* name, const std::wstring& v) {
        RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(),
                       (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    };
    auto setDw = [&](const wchar_t* name, DWORD v) {
        RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    };

    setSz(L"DisplayName", APP_NAME);
    setSz(L"ProductVersion", APP_VERSION);
    setSz(L"Publisher", APP_VENDOR);
    setSz(L"InstallPath", ExeDir());
    setSz(L"ExePath", ExePath());
    setDw(L"ProductState", 0x0000 | 0x1000 | 0x10);   // 启用 + 病毒库最新 + 实时防护开
    setDw(L"Enabled", 1);
    RegCloseKey(hk);

    HKEY pol = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Policies\\Microsoft\\Windows Defender", 0, nullptr, 0,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &pol, nullptr) == ERROR_SUCCESS) {
        DWORD one = 1;
        RegSetValueExW(pol, L"ForcePassiveMode", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
        RegCloseKey(pol);
    }

    // 让安全中心重新读取提供方
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    std::wstring cmd = L"cmd /c sc control wscsvc 206 >nul 2>&1";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 8000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    LogInfo(L"WSC", L"已注册安全产品并请求安全中心刷新");
}

inline void ReleaseSecurityProduct()
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Syz's Studio\\Syz Security");
    HKEY pol = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                      0, KEY_SET_VALUE | KEY_WOW64_64KEY, &pol) == ERROR_SUCCESS) {
        RegDeleteValueW(pol, L"ForcePassiveMode");
        RegCloseKey(pol);
    }
    LogInfo(L"WSC", L"已撤销安全中心注册");
}

// ======================================================== [15] 更新 ======
inline bool VersionGreater(const std::wstring& remote, const std::wstring& local)
{
    auto parse = [](const std::wstring& v) {
        std::vector<int> out;
        std::wstring cur;
        for (wchar_t c : v) {
            if (c >= L'0' && c <= L'9') cur.push_back(c);
            else if (c == L'.') { out.push_back(cur.empty() ? 0 : _wtoi(cur.c_str())); cur.clear(); }
            else if (!cur.empty()) { out.push_back(_wtoi(cur.c_str())); cur.clear(); }
        }
        if (!cur.empty()) out.push_back(_wtoi(cur.c_str()));
        while (out.size() < 3) out.push_back(0);
        return out;
    };
    std::vector<int> a = parse(remote), b = parse(local);
    size_t n = std::max(a.size(), b.size());
    a.resize(n, 0);
    b.resize(n, 0);
    return a > b;
}

struct UpdateInfo {
    bool         available = false;
    std::wstring version;
    std::wstring url;
    std::wstring error;
};

inline UpdateInfo CheckForUpdate()
{
    UpdateInfo info;
    std::string resp;
    std::wstring err;
    std::wstring api = std::wstring(L"https://api.github.com/repos/") + GITHUB_REPO + L"/releases/latest";

    if (HttpRequest(L"GET", api, std::string(), L"Accept: application/vnd.github+json\r\n", resp, err)) {
        std::wstring tag, dl;
        JsonFindString(resp, L"tag_name", tag);
        size_t pos = 0;
        while ((pos = resp.find("\"browser_download_url\"", pos)) != std::string::npos) {
            std::wstring u;
            if (JsonFindString(resp.substr(pos), "browser_download_url", u)) {
                if (ContainsNoCase(u, L"setup")) { dl = u; break; }
                if (dl.empty()) dl = u;
            }
            pos += 10;
        }
        if (!tag.empty()) {
            info.version = tag;
            info.available = VersionGreater(tag, APP_VERSION) && !dl.empty();
            info.url = dl.empty() ? (std::wstring(L"https://github.com/") + GITHUB_REPO +
                                     L"/releases/latest/download/Syz%20Security_Setup.exe") : dl;
            return info;
        }
    }

    // 回退：网页版 releases/latest 跟随 302 到 /releases/tag/vX.Y.Z
    std::wstring page = std::wstring(L"https://github.com/") + GITHUB_REPO + L"/releases/latest";
    std::string body;
    std::wstring perr;
    if (HttpRequest(L"GET", page, std::string(), L"", body, perr)) {
        // 未跟随重定向时拿不到 tag，交给调用方当作“无更新”
    }
    info.error = L"检查更新失败：" + (err.empty() ? perr : err);
    return info;
}

inline bool DownloadFile(const std::wstring& url, const std::wstring& dest, std::wstring& err)
{
    std::string dummy;
    return HttpRequest(L"GET", url, std::string(), L"", dummy, err, dest);
}

// ============================================ [16] 安装目录 / 自保护 ====
// [修改点] 目录辅助函数已上移至 [2] 段，此处只保留自保护逻辑。

inline const std::vector<std::wstring>& CoreFiles()
{
    static const std::vector<std::wstring> list = {
        L"Syz Security.exe", L"Scan.exe", L"RealtimeProtection.exe",
        L"log.exe", L"SyzService.exe", L"SyzKernel.sys"
    };
    return list;
}

inline void BackupCoreFiles()
{
    EnsureDir(CoreBackupDir());
    for (const std::wstring& f : CoreFiles()) {
        std::wstring src = PathJoin(ExeDir(), f);
        std::wstring dst = PathJoin(CoreBackupDir(), f);
        if (!FileExists(src)) continue;
        if (FileExists(dst)) continue;               // 已有备份不覆盖，避免把坏文件写进去
        CopyFileW(src.c_str(), dst.c_str(), FALSE);
    }
}

inline int RestoreCoreFiles()
{
    int n = 0;
    for (const std::wstring& f : CoreFiles()) {
        std::wstring dst = PathJoin(ExeDir(), f);
        std::wstring src = PathJoin(CoreBackupDir(), f);
        if (FileExists(dst)) continue;
        if (!FileExists(src)) continue;
        if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
            LogWarn(L"Protect", L"核心文件缺失，已从备份恢复：" + f);
            ++n;
        }
    }
    return n;
}

// ---------------------------------------------------------- 命令执行 ------
inline bool RunCmdCapture(const std::wstring& cmdline, std::wstring& out, DWORD& exitCode)
{
    out.clear();
    exitCode = (DWORD)-1;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return false; }

    std::string data;
    char tmp[4096];
    for (;;) {
        DWORD got = 0;
        BOOL r = ReadFile(rd, tmp, sizeof(tmp), &got, nullptr);
        if (got > 0) data.append(tmp, got);
        if (!r || got == 0) break;
    }
    WaitForSingleObject(pi.hProcess, 20000);
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);

    // [修改点] bcdedit / schtasks 在管道里输出 UTF-16LE，按 UTF-8 解会得到 "t\0e\0s\0t..."，
// 导致 BcdFlagEnabled 永远匹配不到关键字。这里先探测再解码。
    if (data.size() >= 4 && (data.size() % 2) == 0) {
        size_t zeros = 0;
        for (size_t i = 1; i < data.size(); i += 2) if (data[i] == 0) ++zeros;
        if (zeros > data.size() / 8) {
            out.assign((const wchar_t*)data.data(), data.size() / 2);
            return true;
        }
    }
    out = Utf8ToWide(data);
    if (out.empty() && !data.empty()) out.assign(data.begin(), data.end());
    return true;
}

// ------------------------------------------------------- 测试签名 ---------
inline bool BcdFlagEnabled(const std::wstring& flag)
{
    std::wstring out;
    DWORD code = 0;
    if (!RunCmdCapture(L"bcdedit /enum {current}", out, code)) return false;
    std::wstring low = ToLower(out);
    std::wstring key = ToLower(flag);
    size_t pos = 0;
    while ((pos = low.find(key, pos)) != std::wstring::npos) {
        size_t eol = low.find(L'\n', pos);
        std::wstring line = low.substr(pos, eol == std::wstring::npos ? std::wstring::npos : eol - pos);
        if (line.find(L"yes") != std::wstring::npos || line.find(L"on") != std::wstring::npos ||
            line.find(L"\u662f") != std::wstring::npos) return true;
        pos += key.size();
    }
    return false;
}

inline bool IsTestSigningOn() { return BcdFlagEnabled(L"testsigning"); }

inline bool ApplyBootTestSigning(std::wstring& msg, bool& changed)
{
    changed = false;
    if (IsTestSigningOn()) { msg = L"测试签名已开启"; return true; }

    std::wstring out;
    DWORD code = 0;
    bool a = RunCmdCapture(L"bcdedit /set {current} testsigning on", out, code) && code == 0;
    bool b = RunCmdCapture(L"bcdedit /set {current} nointegritychecks on", out, code) && code == 0;
    if (a) {
        changed = true;
        EnsureDir(DataDir());
        WriteTextFile(PathJoin(DataDir(), L"boot-signing.txt"),
                      L"version=" + std::wstring(APP_VERSION) + L"\r\ntime=" + NowStamp() +
                      L"\r\ntestsigning=on\r\nnointegritychecks=" + std::wstring(b ? L"on" : L"failed") + L"\r\n",
                      true);
        LogInfo(L"Boot", L"已开启 testsigning（重启后生效）");
        msg = L"已开启测试签名，重启后生效";
        return true;
    }
    msg = L"开启测试签名失败：可能 Secure Boot 已启用或权限不足";
    LogError(L"Boot", msg);
    return false;
}

inline bool EnsureBootTask()
{
    std::wstring tr = L"\\\"" + PathJoin(ExeDir(), L"SyzService.exe") + L"\\\" --boot-config";
    std::wstring cmd = L"schtasks /create /tn \"" + std::wstring(BOOT_TASK_NAME) +
                       L"\" /tr \"" + tr + L"\" /sc onstart /ru SYSTEM /rl HIGHEST /f";
    std::wstring out;
    DWORD code = 0;
    RunCmdCapture(cmd, out, code);
    return code == 0;
}

inline bool RemoveBootTask()
{
    std::wstring out;
    DWORD code = 0;
    RunCmdCapture(L"schtasks /delete /tn \"" + std::wstring(BOOT_TASK_NAME) + L"\" /f", out, code);
    return code == 0;
}

// ---------------------------------------------------------- 开机自启 ------
inline bool SetAutoStartApp(bool enable, const std::wstring& exePath = L"")
{
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hk, nullptr) != ERROR_SUCCESS)
        return false;

    bool ok = false;
    if (enable) {
        std::wstring p = exePath.empty() ? ExePath() : exePath;
        std::wstring v = L"\"" + p + L"\"";
        ok = RegSetValueExW(hk, RUN_VALUE_NAME, 0, REG_SZ, (const BYTE*)v.c_str(),
                            (DWORD)((v.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    } else {
        RegDeleteValueW(hk, RUN_VALUE_NAME);
        ok = true;
    }
    RegCloseKey(hk);
    return ok;
}

inline bool IsAutoStartApp()
{
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return false;
    wchar_t buf[1024] = { 0 };
    DWORD cb = sizeof(buf);
    DWORD type = 0;
    bool ok = RegQueryValueExW(hk, RUN_VALUE_NAME, nullptr, &type, (BYTE*)buf, &cb) == ERROR_SUCCESS;
    RegCloseKey(hk);
    return ok;
}

// ------------------------------------------------------- 卸载信息 ---------
inline void RegisterUninstallInfo(const std::wstring& setupPath)
{
    const wchar_t* key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Syz Security";
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, nullptr, 0,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hk, nullptr) != ERROR_SUCCESS) return;

    auto setSz = [&](const wchar_t* name, const std::wstring& v) {
        RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(),
                       (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    };
    setSz(L"DisplayName", APP_NAME);
    setSz(L"DisplayVersion", APP_VERSION);
    setSz(L"Publisher", APP_VENDOR);
    setSz(L"InstallLocation", InstallDir());
    setSz(L"DisplayIcon", PathJoin(InstallDir(), L"icon\\main.ico"));
    setSz(L"UninstallString", L"\"" + setupPath + L"\" --uninstall");
    setSz(L"QuietUninstallString", L"\"" + setupPath + L"\" --uninstall /s");

    DWORD one = 1;
    RegSetValueExW(hk, L"NoModify", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
    RegSetValueExW(hk, L"NoRepair", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
    RegCloseKey(hk);
}

inline void RemoveUninstallInfo()
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Syz Security");
}

// ------------------------------------------------------------ 杂项 --------
inline bool IsElevated()
{
    BOOL el = FALSE;
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION te = { 0 };
    DWORD cb = sizeof(te);
    BOOL ok = GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &cb);
    CloseHandle(tok);
    return ok && te.TokenIsElevated != 0;
}

inline bool RelaunchElevated(const std::wstring& params, bool wait)
{
    if (IsElevated()) return false;
    SHELLEXECUTEINFOW sei = { 0 };
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = ExePath().c_str();
    sei.lpParameters = params.empty() ? nullptr : params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    if (!ShellExecuteExW(&sei)) return false;
    if (wait && sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 120000);
        CloseHandle(sei.hProcess);
    }
    return true;
}

inline bool SingleInstance(const wchar_t* tag)
{
    static std::map<std::wstring, HANDLE> holds;
    std::wstring name = std::wstring(L"Global\\SyzSecurity_") + tag;
    HANDLE m = CreateMutexW(nullptr, FALSE, name.c_str());
    if (!m) return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(m); return false; }
    holds[name] = m;
    return true;
}

inline bool KillProcessByName(const std::wstring& exeName)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe = { 0 };
    pe.dwSize = sizeof(pe);
    bool any = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName.c_str()) == 0) {
                HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (p) { TerminateProcess(p, 0); CloseHandle(p); any = true; }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return any;
}

// 实时防护状态：pid unix秒 paused
inline bool ReadRealtimeState(ULONG& pid, uint64_t& ts, bool& paused)
{
    std::wstring text;
    if (!ReadTextFile(StateFile(), text)) return false;
    std::wstring line = Trim(text);
    std::vector<std::wstring> f;
    std::wstring cur;
    for (wchar_t c : line) {
        if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n') { if (!cur.empty()) { f.push_back(cur); cur.clear(); } }
        else cur.push_back(c);
    }
    if (!cur.empty()) f.push_back(cur);
    if (f.size() < 3) return false;
    pid = (ULONG)_wtoi(f[0].c_str());
    ts = (uint64_t)_wtoi64(f[1].c_str());
    paused = (f[2] == L"1");
    return true;
}

inline void WriteRealtimeState(bool paused)
{
    EnsureDir(DataDir());
    WriteTextFile(StateFile(), Fmt(L"%lu %llu %d", (unsigned long)GetCurrentProcessId(),
                                   (unsigned long long)UnixNow(), paused ? 1 : 0), false);
}

inline void ClearRealtimeState()
{
    DeleteFileQuiet(StateFile());
}

} // namespace syz