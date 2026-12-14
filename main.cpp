// ============================================================================
//  Syz Security 0.5.2_test — main.cpp（主界面 / 配置向导 / 关于 / 自动更新）
//
//  [模块 A] 私有字体加载（Fonts\Fonts.ttf，文件名≠字体族名，需枚举）
//  [模块 B] 主界面：浅灰底 + 绿色大勾 + “你已受到保护” + 三个圆角扫描按钮
//  [模块 C] 360 云服务配置向导（每次启动最先弹出，可配置 / 可跳过）
//  [模块 D] 关于窗口（作者信息 + 打开 B 站主页）
//  [模块 E] 启动自检：核心文件备份恢复、开机自启、安全中心注册
//  [模块 F] GitHub Releases 版本对比与自动更新
// ============================================================================
#include "shared.h"

#include <gdiplus.h>
#include <windowsx.h>          // GET_X_LPARAM / GET_Y_LPARAM
#pragma comment(lib, "gdiplus.lib")

using namespace syz;
using namespace Gdiplus;

// ---------------------------------------------------------------- 全局 ----
static HINSTANCE        g_hInst = nullptr;
static HWND             g_hMain = nullptr;
static PrivateFontCollection g_pfc;
static FontFamily*      g_family = nullptr;
static float            g_scale = 1.0f;
static bool             g_cloudSkipped = false;   // 本次启动是否跳过了 360 配置
static HICON            g_iconBig = nullptr;
static HICON            g_iconSmall = nullptr;

// [修改点] 颜色集中定义，避免各处硬编码不一致
static const Color CLR_BG      (255, 244, 246, 247);   // 浅灰底 #F4F6F7
static const Color CLR_GREEN   (255,  22, 163,  74);   // 主绿 #16A34A
static const Color CLR_TEXT    (255,  31,  41,  55);   // 深色文字 #1F2937
static const Color CLR_GRAY    (255, 152, 162, 179);   // 灰色小字 #98A2B3
static const Color CLR_WHITE   (255, 255, 255, 255);
static const Color CLR_BORDER  (255, 228, 231, 236);   // 按钮描边 #E4E7EC
static const Color CLR_HOVER   (255, 236, 253, 243);   // 悬浮 #ECFDF3

// ------------------------------------------------------- [模块 A] 字体 ----
static void LoadPrivateFont()
{
    std::wstring file = FontFile();
    if (FileExists(file)) {
        AddFontResourceExW(file.c_str(), FR_PRIVATE | FR_NOT_ENUM, 0);
        g_pfc.AddFontFile(file.c_str());
    }

    int n = (int)g_pfc.GetFamilyCount();
    if (n > 0) {
        FontFamily* fam = new FontFamily();
        INT found = 0;
        if (g_pfc.GetFamilies(1, fam, &found) == Ok && found > 0) {
            g_family = fam;
            WCHAR name[LF_FACESIZE] = { 0 };
            fam->GetFamilyName(name);
            LogInfo(L"UI", std::wstring(L"已加载私有字体：") + name);
            return;
        }
        delete fam;
    }
    // 兜底：字体文件缺失或损坏时用系统字体，保证界面不空白
    g_family = new FontFamily(L"Microsoft YaHei UI");
    LogWarn(L"UI", L"Fonts.ttf 未加载成功，回退到 Microsoft YaHei UI");
}

static Font* MkFont(float dip, INT style = FontStyleRegular)
{
    return new Font(g_family, dip * g_scale, style, UnitPixel);
}

// ------------------------------------------------------- 绘图小工具 -------
static void RoundRect(GraphicsPath& p, const RectF& r, float radius)
{
    float d = radius * 2.0f;
    if (d > r.Width)  d = r.Width;
    if (d > r.Height) d = r.Height;
    p.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
    p.AddArc(r.X + r.Width - d, r.Y, d, d, 270.0f, 90.0f);
    p.AddArc(r.X + r.Width - d, r.Y + r.Height - d, d, d, 0.0f, 90.0f);
    p.AddArc(r.X, r.Y + r.Height - d, d, d, 90.0f, 90.0f);
    p.CloseFigure();
}

static void DrawTextCentered(Graphics& g, const std::wstring& text, Font* font,
                             const RectF& rc, const Color& color)
{
    SolidBrush brush(color);
    StringFormat sf;
    sf.SetAlignment(StringAlignmentCenter);
    sf.SetLineAlignment(StringAlignmentCenter);
    sf.SetFormatFlags(StringFormatFlagsNoWrap);
    g.DrawString(text.c_str(), (INT)text.size(), font, rc, &sf, &brush);
}

// 绿色大勾：两段折线，圆头圆角
static void DrawBigCheck(Graphics& g, const RectF& rc)
{
    float w = rc.Width, h = rc.Height;
    PointF a(rc.X + w * 0.20f, rc.Y + h * 0.54f);
    PointF b(rc.X + w * 0.42f, rc.Y + h * 0.76f);
    PointF c(rc.X + w * 0.80f, rc.Y + h * 0.28f);

    Pen pen(CLR_GREEN, 24.0f * g_scale);
    pen.SetLineCap(LineCapRound, LineCapRound, DashCapRound);
    pen.SetLineJoin(LineJoinRound);

    GraphicsPath path;
    path.AddLine(a, b);
    path.AddLine(b, c);
    g.DrawPath(&pen, &path);
}

// ---------------------------------------------------- 主界面按钮数据 -------
struct UiButton {
    RectF rc;
    std::wstring text;
    int  id;
    bool hover = false;
};

static std::vector<UiButton> g_buttons;

enum {
    ID_BTN_QUICK = 1001,
    ID_BTN_FULL,
    ID_BTN_CUSTOM,
    ID_BTN_ABOUT
};

static int HitTestButton(int x, int y)
{
    for (size_t i = 0; i < g_buttons.size(); ++i) {
        const RectF& r = g_buttons[i].rc;
        if ((float)x >= r.X && (float)x <= r.X + r.Width &&
            (float)y >= r.Y && (float)y <= r.Y + r.Height)
            return (int)i;
    }
    return -1;
}

static void LayoutButtons(HWND hwnd)
{
    RECT rc;
    GetClientRect(hwnd, &rc);
    float W = (float)rc.right, H = (float)rc.bottom;
    const float S = g_scale;

    g_buttons.clear();

    // 三个扫描按钮水平均分（间距 12，左右留白 24）
    float margin = 24.0f * S;
    float gap    = 12.0f * S;
    float btnW   = (W - margin * 2 - gap * 2) / 3.0f;
    float btnH   = 52.0f * S;
    float btnY   = H * 0.645f;

    g_buttons.push_back({ RectF(margin, btnY, btnW, btnH), L"快速扫描", ID_BTN_QUICK });
    g_buttons.push_back({ RectF(margin + btnW + gap, btnY, btnW, btnH), L"全盘扫描", ID_BTN_FULL });
    g_buttons.push_back({ RectF(margin + (btnW + gap) * 2, btnY, btnW, btnH), L"自定义扫描", ID_BTN_CUSTOM });

    float aboutW = 140.0f * S, aboutH = 40.0f * S;
    g_buttons.push_back({ RectF((W - aboutW) / 2.0f, H - aboutH - 36.0f * S, aboutW, aboutH),
                          L"关于", ID_BTN_ABOUT });
}

// -------------------------------------------------------- 主界面绘制 -------
static void PaintMain(HWND hwnd)
{
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT rcClient;
    GetClientRect(hwnd, &rcClient);
    int W = rcClient.right, H = rcClient.bottom;

    // 双缓冲，避免闪烁
    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
    HBITMAP old = (HBITMAP)SelectObject(mem, bmp);

    {
        Graphics g(mem);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

        SolidBrush bg(CLR_BG);
        g.FillRectangle(&bg, 0, 0, W, H);

        float S = g_scale;

        // 顶部居中绿色大勾（不显示软件小图标）
        float checkSize = 160.0f * S;
        RectF checkRc((W - checkSize) / 2.0f, 56.0f * S, checkSize, checkSize);
        DrawBigCheck(g, checkRc);

        // “你已受到保护”
        {
            Font* f = MkFont(26.0f, FontStyleBold);
            RectF tr(0, 228.0f * S, (float)W, 46.0f * S);
            DrawTextCentered(g, L"你已受到保护", f, tr, CLR_GREEN);
            delete f;
        }

        // 跳过 360 配置时追加灰色提示
        if (g_cloudSkipped) {
            Font* f = MkFont(13.5f);
            RectF tr(0, 276.0f * S, (float)W, 26.0f * S);
            DrawTextCentered(g, L"360云服务未配置，云检测不可用", f, tr, CLR_GRAY);
            delete f;
        }

        // 按钮
        Font* bf = MkFont(15.5f);
        for (const UiButton& b : g_buttons) {
            GraphicsPath path;
            RoundRect(path, b.rc, 12.0f * S);

            SolidBrush fill(b.hover ? CLR_HOVER : CLR_WHITE);
            Pen border(b.hover ? CLR_GREEN : CLR_BORDER, 1.0f * S);
            g.FillPath(&fill, &path);
            g.DrawPath(&border, &path);

            DrawTextCentered(g, b.text, bf, b.rc, b.hover ? CLR_GREEN : CLR_TEXT);
        }
        delete bf;

        // 底部版本号
        Font* vf = MkFont(11.5f);
        RectF vr(0, (float)H - 18.0f * S, (float)W, 14.0f * S);
        DrawTextCentered(g, std::wstring(L"Syz Security ") + APP_VERSION, vf, vr,
                         Color(255, 180, 190, 200));
        delete vf;
    }

    BitBlt(hdc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

// ------------------------------------------------------------ 启动扫描 -----
static void LaunchScan(const wchar_t* mode)
{
    std::wstring exe = PathJoin(ExeDir(), L"Scan.exe");
    if (!FileExists(exe)) {
        MessageBoxW(g_hMain, L"未找到 Scan.exe，请重新安装 Syz Security。", APP_NAME, MB_ICONERROR);
        return;
    }

    std::wstring cmd = L"\"" + exe + L"\" " + mode;
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);

    if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, ExeDir().c_str(), &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        std::wstring tip = std::wstring(L"启动扫描器失败（") + mode + L"）。";
        MessageBoxW(g_hMain, tip.c_str(), APP_NAME, MB_ICONERROR);
    }
}

// ------------------------------------------------ [模块 D] 关于窗口 --------
static const wchar_t* kAboutClass = L"SyzAboutWnd";

static LRESULT CALLBACK AboutProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        float S = g_scale;
        int W = 460, H = 300;

        // 文字用静态控件承载，字体与主界面统一
        HWND txt = CreateWindowExW(0, L"STATIC",
            L"By：Bilibili@SYSTEM-YRL-MEMZ",
            WS_CHILD | WS_VISIBLE | SS_CENTER, (int)(20 * S), (int)(66 * S),
            (int)(W - 40 * S), (int)(30 * S), hwnd, nullptr, g_hInst, nullptr);

        HWND txt2 = CreateWindowExW(0, L"STATIC",
            (std::wstring(L"Syz Security ") + APP_VERSION +
             L"\r\n内核级实时防护 · 360 云查 · 安全中心接管").c_str(),
            WS_CHILD | WS_VISIBLE | SS_CENTER, (int)(12 * S), (int)(102 * S),
            (int)(W - 24 * S), (int)(60 * S), hwnd, nullptr, g_hInst, nullptr);

        HWND bHome = CreateWindowExW(0, L"BUTTON", L"打开主页",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, (int)(90 * S), (int)(190 * S),
            (int)(130 * S), (int)(40 * S), hwnd, (HMENU)1, g_hInst, nullptr);

        HWND bClose = CreateWindowExW(0, L"BUTTON", L"关闭",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, (int)(240 * S), (int)(190 * S),
            (int)(130 * S), (int)(40 * S), hwnd, (HMENU)2, g_hInst, nullptr);

        // 用 GDI 字体对象给控件设置字体（字号保持一致）
        LOGFONTW lf = { 0 };
        lf.lfHeight = -(LONG)(14.0f * S);
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        WCHAR fam[LF_FACESIZE] = { 0 };
        g_family->GetFamilyName(fam);
        wcscpy_s(lf.lfFaceName, fam);
        HFONT hf = CreateFontIndirectW(&lf);

        for (HWND h : { txt, txt2, bHome, bClose })
            if (h) SendMessageW(h, WM_SETFONT, (WPARAM)hf, TRUE);

        // 大标题
        SetWindowTextW(hwnd, L"关于 Syz Security");
        break;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == 1) {
            ShellExecuteW(hwnd, L"open", GITHUB_HOME, nullptr, nullptr, SW_SHOWNORMAL);
        } else if (LOWORD(wp) == 2 || LOWORD(wp) == IDCANCEL) {
            DestroyWindow(hwnd);
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HBRUSH b = CreateSolidBrush(RGB(244, 246, 247));
        FillRect(hdc, &rc, b);
        DeleteObject(b);

        // 顶部大勾
        Graphics g(hdc);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        float S = g_scale;
        RectF checkRc((rc.right - 56 * S) / 2.0f, 8 * S, 56 * S, 56 * S);
        DrawBigCheck(g, checkRc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(31, 41, 55));
        static HBRUSH bg = CreateSolidBrush(RGB(244, 246, 247));
        return (LRESULT)bg;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void ShowAbout(HWND owner)
{
    float S = g_scale;
    RECT orc;
    GetWindowRect(owner, &orc);
    int W = (int)(460 * S), H = (int)(300 * S);
    RECT wr = { 0, 0, W, H };
    AdjustWindowRectEx(&wr, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME);
    int winW = wr.right - wr.left, winH = wr.bottom - wr.top;
    int x = orc.left + ((orc.right - orc.left) - winW) / 2;
    int y = orc.top + ((orc.bottom - orc.top) - winH) / 2;

    HWND h = CreateWindowExW(WS_EX_DLGMODALFRAME, kAboutClass, L"关于 Syz Security",
                             WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             x, y, winW, winH, owner, nullptr, g_hInst, nullptr);
    if (!h) return;

    EnableWindow(owner, FALSE);
    ShowWindow(h, SW_SHOW);

    MSG msg;
    while (IsWindow(h) && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(h, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);
}

// ------------------------------------------- [模块 C] 360 配置向导 --------
static const wchar_t* kWizardClass = L"SyzCloudWizard";

static HWND g_wizEditUrl = nullptr;
static HWND g_wizEditKey = nullptr;
static bool g_wizDone = false;
static bool g_wizSave = false;

static void WizardSave(HWND hwnd)
{
    wchar_t url[1024] = { 0 }, key[1024] = { 0 };
    GetWindowTextW(g_wizEditUrl, url, 1024);
    GetWindowTextW(g_wizEditKey, key, 1024);

    std::wstring u = Trim(url), k = Trim(key);
    if (u.empty() || k.empty()) {
        MessageBoxW(hwnd, L"接口地址与 API 密钥都不能为空。\n如需跳过，请点【跳过】。",
                    L"360 云服务配置向导", MB_ICONWARNING);
        return;
    }

    // “API 密钥”兼容 AppID:SALT / AppID|SALT 两种写法（真实网关需要两个值签名）
    std::wstring appid = k, salt;
    size_t sep = k.find_first_of(L":|");
    if (sep != std::wstring::npos) {
        appid = Trim(k.substr(0, sep));
        salt  = Trim(k.substr(sep + 1));
    }
    if (appid.empty() || salt.empty()) {
        MessageBoxW(hwnd, L"API 密钥需填写为 AppID:SALT（例如 12345678:abcdef0123456789）。\n"
                          L"只填 AppID 无法通过 360 网关签名校验。",
                    L"360 云服务配置向导", MB_ICONWARNING);
        return;
    }

    Config c = Config::Load();
    c.cloudUrl     = u;
    c.cloudKey     = appid;
    c.cloudSecret  = salt;
    c.cloudEnabled = true;
    c.Save();
    ReloadConfig();

    LogInfo(L"Config", L"360 云服务已配置，接口：" + u);
    g_wizSave = true;
    g_wizDone = true;
    DestroyWindow(hwnd);
}

static LRESULT CALLBACK WizardProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        float S = g_scale;
        const int padX = (int)(28 * S);
        const int W = (int)(470 * S);
        const int editH = (int)(32 * S);

        CreateWindowExW(0, L"STATIC", L"360云接口地址", WS_CHILD | WS_VISIBLE,
                        padX, (int)(24 * S), (int)(300 * S), (int)(22 * S),
                        hwnd, nullptr, g_hInst, nullptr);
        g_wizEditUrl = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT",
                        Cfg().cloudUrl.c_str(),
                        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                        padX, (int)(48 * S), W - padX * 2, editH,
                        hwnd, (HMENU)100, g_hInst, nullptr);

        CreateWindowExW(0, L"STATIC", L"API 密钥（AppID:SALT）", WS_CHILD | WS_VISIBLE,
                        padX, (int)(96 * S), (int)(300 * S), (int)(22 * S),
                        hwnd, nullptr, g_hInst, nullptr);

        std::wstring defKey = Cfg().cloudKey;
        if (!Cfg().cloudSecret.empty()) defKey += L":" + Cfg().cloudSecret;
        g_wizEditKey = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", defKey.c_str(),
                        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                        padX, (int)(120 * S), W - padX * 2, editH,
                        hwnd, (HMENU)101, g_hInst, nullptr);

        CreateWindowExW(0, L"STATIC",
                        L"配置后启用 360 云查杀；点【跳过】则不保存密钥，云检测与云端实时查询关闭。",
                        WS_CHILD | WS_VISIBLE,
                        padX, (int)(162 * S), W - padX * 2, (int)(36 * S),
                        hwnd, nullptr, g_hInst, nullptr);

        HWND bSave = CreateWindowExW(0, L"BUTTON", L"配置（保存）",
                        WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                        padX, (int)(212 * S), (int)(180 * S), (int)(40 * S),
                        hwnd, (HMENU)1, g_hInst, nullptr);
        HWND bSkip = CreateWindowExW(0, L"BUTTON", L"跳过",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        W - padX - (int)(160 * S), (int)(212 * S), (int)(160 * S), (int)(40 * S),
                        hwnd, (HMENU)2, g_hInst, nullptr);

        LOGFONTW lf = { 0 };
        lf.lfHeight = -(LONG)(14.0f * S);
        lf.lfCharSet = DEFAULT_CHARSET;
        WCHAR fam[LF_FACESIZE] = { 0 };
        g_family->GetFamilyName(fam);
        wcscpy_s(lf.lfFaceName, fam);
        HFONT hf = CreateFontIndirectW(&lf);
        for (HWND h : { g_wizEditUrl, g_wizEditKey, bSave, bSkip })
            if (h) SendMessageW(h, WM_SETFONT, (WPARAM)hf, TRUE);
        EnumChildWindows(hwnd, [](HWND h, LPARAM p) -> BOOL {
            SendMessageW(h, WM_SETFONT, (WPARAM)p, TRUE);
            return TRUE;
        }, (LPARAM)hf);

        SetFocus(g_wizEditKey);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == 1) { WizardSave(hwnd); return 0; }
        if (LOWORD(wp) == 2 || LOWORD(wp) == IDCANCEL) {
            // 跳过：不保存密钥，关闭云功能（保留已填值不回写）
            {
                Config c = Config::Load();
                c.cloudEnabled = false;
                c.Save();
            }
            ReloadConfig();
            g_wizSave = false;
            g_wizDone = true;
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_CLOSE: {  // 右上角关闭等同跳过
        Config c = Config::Load();
        c.cloudEnabled = false;
        c.Save();
        ReloadConfig();
        g_wizDone = true;
        DestroyWindow(hwnd);
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HBRUSH b = CreateSolidBrush(RGB(244, 246, 247));
        FillRect(hdc, &rc, b);
        DeleteObject(b);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(90, 100, 115));
        static HBRUSH bg = CreateSolidBrush(RGB(244, 246, 247));
        return (LRESULT)bg;
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)wp;
        SetBkColor(dc, RGB(255, 255, 255));
        static HBRUSH eb = CreateSolidBrush(RGB(255, 255, 255));
        return (LRESULT)eb;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// 返回 true 表示用户点了“配置”并保存成功
static bool ShowConfigWizard(HWND owner)
{
    float S = g_scale;
    int W = (int)(470 * S), H = (int)(280 * S);

    RECT orc = { 0 };
    if (owner) GetWindowRect(owner, &orc);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int x = owner ? orc.left + ((orc.right - orc.left) - W) / 2 : (sw - W) / 2;
    int y = owner ? orc.top + ((orc.bottom - orc.top) - H) / 2 : (sh - H) / 2;

    g_wizDone = false;
    g_wizSave = false;

    // [修改点] CreateWindowEx 的宽高是“窗口”尺寸，之前直接当客户区用，
// 导致按钮被标题栏裁掉；这里统一按客户区换算。
    RECT wr = { 0, 0, W, H };
    AdjustWindowRectEx(&wr, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME);
    int winW = wr.right - wr.left, winH = wr.bottom - wr.top;

    HWND h = CreateWindowExW(WS_EX_DLGMODALFRAME, kWizardClass, L"360 云服务配置向导",
                             WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             x, y, winW, winH, owner, nullptr, g_hInst, nullptr);
    if (!h) return false;

    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(h, SW_SHOW);
    SetForegroundWindow(h);

    MSG msg;
    while (IsWindow(h) && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(h, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (owner) {
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    return g_wizSave;
}

// --------------------------------------------------- [模块 F] 更新检查 ----
#define WM_UPDATE_READY (WM_APP + 1)

static UpdateInfo g_updateInfo;
static std::atomic<bool> g_updatePrompted{ false };

static void UpdateThread()
{
    for (;;) {
        UpdateInfo info = CheckForUpdate();
        if (info.available) {
            g_updateInfo = info;
            if (g_hMain) PostMessageW(g_hMain, WM_UPDATE_READY, 0, 0);
            return;
        }
        if (!info.error.empty()) LogWarn(L"Update", info.error);
        // 无更新：6 小时后再查一次；有更新则结束线程
        SleepMs(6 * 60 * 60 * 1000);
    }
}

static void RunUpdate(HWND owner)
{
    if (!g_updateInfo.available) return;

    std::wstring text = L"发现新版本 " + g_updateInfo.version + L"，当前版本 " + APP_VERSION +
                        L"。\n是否立即下载并安装？";
    if (MessageBoxW(owner, text.c_str(), L"Syz Security 更新", MB_YESNO | MB_ICONINFORMATION) != IDYES)
        return;

    wchar_t tmp[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp);
    std::wstring dest = PathJoin(tmp, L"Syz Security_Setup.exe");
    DeleteFileQuiet(dest);

    std::wstring err;
    if (!DownloadFile(g_updateInfo.url, dest, err)) {
        MessageBoxW(owner, (L"下载更新包失败：" + err).c_str(), APP_NAME, MB_ICONERROR);
        return;
    }

    std::wstring cmd = L"\"" + dest + L"\" /S";
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, tmp, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        LogInfo(L"Update", L"已启动更新安装程序，主程序退出");
        DestroyWindow(owner);
    } else {
        MessageBoxW(owner, L"无法启动更新安装程序。", APP_NAME, MB_ICONERROR);
    }
}

// -------------------------------------------------------- [模块 E] 自检 -----
static void StartHelpers()
{
    // 开机自启：注册当前主程序
    SetAutoStartApp(true, PathJoin(ExeDir(), L"Syz Security.exe"));

    // 实时防护未运行则拉起
    bool rtRunning = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = { 0 };
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, L"RealtimeProtection.exe") == 0) { rtRunning = true; break; }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    if (!rtRunning) {
        std::wstring exe = PathJoin(ExeDir(), L"RealtimeProtection.exe");
        if (FileExists(exe)) {
            std::wstring cmd = L"\"" + exe + L"\"";
            STARTUPINFOW si = { 0 };
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi = { 0 };
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, ExeDir().c_str(), &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    // 日志驻留（命名管道服务端），保证其它模块写日志不阻塞
    {
        std::wstring exe = PathJoin(ExeDir(), L"log.exe");
        if (FileExists(exe)) {
            std::wstring cmd = L"\"" + exe + L"\" --server";
            STARTUPINFOW si = { 0 };
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi = { 0 };
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                               nullptr, ExeDir().c_str(), &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
}

// ------------------------------------------------------------- 窗口过程 ----
static LRESULT CALLBACK MainProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        g_hMain = hwnd;
        LayoutButtons(hwnd);
        return 0;

    case WM_PAINT:
        PaintMain(hwnd);
        return 0;

    case WM_MOUSEMOVE: {
        int idx = HitTestButton(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        bool changed = false;
        for (size_t i = 0; i < g_buttons.size(); ++i) {
            bool h = ((int)i == idx);
            if (g_buttons[i].hover != h) { g_buttons[i].hover = h; changed = true; }
        }
        if (changed) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        // 手型光标
        SetCursor(LoadCursorW(nullptr, idx >= 0 ? IDC_HAND : IDC_ARROW));
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt;
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            SetCursor(LoadCursorW(nullptr, HitTestButton(pt.x, pt.y) >= 0 ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;

    case WM_MOUSELEAVE:
        for (auto& b : g_buttons) b.hover = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;

    case WM_LBUTTONUP: {
        int idx = HitTestButton(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        if (idx < 0) return 0;
        int id = g_buttons[idx].id;
        if (id == ID_BTN_QUICK)       LaunchScan(L"--quick");
        else if (id == ID_BTN_FULL)   LaunchScan(L"--full");
        else if (id == ID_BTN_CUSTOM) LaunchScan(L"--custom");
        else if (id == ID_BTN_ABOUT)  ShowAbout(hwnd);
        return 0;
    }

    case WM_UPDATE_READY:
        if (!g_updatePrompted.exchange(true)) RunUpdate(hwnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ---------------------------------------------------------------- 入口 -----
static void RegisterWndClasses()
{
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainProc;
    wc.hInstance = g_hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = g_iconBig;
    wc.hIconSm = g_iconSmall;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"SyzMainWnd";
    RegisterClassExW(&wc);

    wc.lpfnWndProc = WizardProc;
    wc.lpszClassName = kWizardClass;
    wc.hIcon = g_iconBig;
    wc.hIconSm = g_iconSmall;
    RegisterClassExW(&wc);

    wc.lpfnWndProc = AboutProc;
    wc.lpszClassName = kAboutClass;
    wc.hIcon = g_iconBig;
    wc.hIconSm = g_iconSmall;
    RegisterClassExW(&wc);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR lpCmdLine, int)
{
    g_hInst = hInst;

    // 单实例（更新子进程 /S 时会很快退出，不受影响）
    if (!SingleInstance(L"Main")) {
        HWND old = FindWindowW(L"SyzMainWnd", nullptr);
        if (old) { ShowWindow(old, SW_RESTORE); SetForegroundWindow(old); }
        return 0;
    }

    // [修改点] 高 DPI 感知，否则 125%/150% 下界面发虚
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    {
        HDC dc = GetDC(nullptr);
        int dpi = GetDeviceCaps(dc, LOGPIXELSX);
        ReleaseDC(nullptr, dc);
        g_scale = dpi / 96.0f;
    }

    GdiplusStartupInput gsi;
    ULONG_PTR gdipToken = 0;
    GdiplusStartup(&gdipToken, &gsi, nullptr);

    // 图标资源（256x256）
    {
        std::wstring ico = PathJoin(IconDir(), L"main.ico");
        if (FileExists(ico)) {
            g_iconBig = (HICON)LoadImageW(nullptr, ico.c_str(), IMAGE_ICON,
                                          GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON),
                                          LR_LOADFROMFILE);
            g_iconSmall = (HICON)LoadImageW(nullptr, ico.c_str(), IMAGE_ICON,
                                            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
                                            LR_LOADFROMFILE);
        }
    }

    EnsureDir(DataDir());
    EnsureDir(LogDir());
    LoadPrivateFont();
    RegisterWndClasses();

    LogInfo(L"Main", std::wstring(L"启动 Syz Security ") + APP_VERSION);

    // 自保护：先补缺失核心文件，再刷新备份
#ifndef SYZ_UI_PREVIEW          // 仅 UI 预览构建跳过系统写入
    RestoreCoreFiles();
    BackupCoreFiles();
#endif

    // [模块 C] 配置向导：每次启动最先弹出（此时还没有主窗口）
    bool cfgSaved = ShowConfigWizard(nullptr);
    g_cloudSkipped = !cfgSaved;

    // 主窗口：固定大小，禁止缩放
    float S = g_scale;
    int clientW = (int)(440 * S), clientH = (int)(600 * S);
    RECT wr = { 0, 0, clientW, clientH };
    AdjustWindowRectEx(&wr, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                       FALSE, 0);
    int wndW = wr.right - wr.left, wndH = wr.bottom - wr.top;
    int x = (GetSystemMetrics(SM_CXSCREEN) - wndW) / 2;
    int y = (GetSystemMetrics(SM_CYSCREEN) - wndH) / 2;

    HWND hwnd = CreateWindowExW(0, L"SyzMainWnd", L"Syz Security",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                x, y, wndW, wndH, nullptr, nullptr, hInst, nullptr);
    if (!hwnd) {
        GdiplusShutdown(gdipToken);
        return 1;
    }
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    // [模块 E] 后台自检（安全中心注册较慢，放到线程里）
#ifndef SYZ_UI_PREVIEW
    std::thread([] {
        StartHelpers();
        RegisterSecurityProduct();
    }).detach();

    // [模块 F] 版本对比
    std::thread(UpdateThread).detach();
#endif

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    GdiplusShutdown(gdipToken);
    return 0;
}