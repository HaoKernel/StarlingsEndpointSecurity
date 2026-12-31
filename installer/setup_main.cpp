// StarlingsEndpointSecurity 纯 C++17 安装包（卡巴斯基风格向导 + 嵌入式 RCDATA 负载 + Windows 服务注册）。
// 不依赖 Inno Setup / NSIS / WiX；支持 /uninstall 卸载。

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objidl.h>
#include <wtypes.h>
#include <gdiplus.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <commctrl.h>
#include <shellapi.h>

#include "av_selfprotect.h"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "comctl32.lib")

namespace {

constexpr int kIdBanner = 13;
constexpr int kIdIcon = 101;
constexpr wchar_t kUninstallKey[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\StarlingsEndpointSecurity";
constexpr wchar_t kServiceName[] = L"StarlingsEndpointSecuritySvc";
constexpr wchar_t kServiceDisplay[] = L"群星终端安全软件服务 (StarlingsEndpointSecurity)";
constexpr wchar_t kGuardServiceName[] = L"StarlingsEndpointSecurityGuard";
constexpr wchar_t kGuardServiceDisplay[] = L"群星终端安全守护服务 (StarlingsEndpointSecurity Guard)";

struct Payload {
    int resId;
    const wchar_t* relPath;
};
const Payload kPayload[] = {
    { 10, L"StarlingsEndpointSecurity.exe" },
    { 11, L"StarlingsEndpointSecuritySvc.exe" },
    { 12, L"onnxruntime.dll" },
    { 13, L"assets\\banner.png" },
    { 14, L"assets\\shield.ico" },
    { 15, L"rules\\eicar.yar" },
    { 16, L"rules\\silverfox.yar" },
    { 17, L"StarlingsEndpointSecurityGuard.exe" },
};

enum class Page { Welcome, Path, Progress, Finish, Uninstall };
Page g_page = Page::Welcome;
HWND g_hwnd = nullptr;
HWND g_btnNext = nullptr, g_btnCancel = nullptr, g_editPath = nullptr;
HWND g_btnBrowse = nullptr, g_btnLaunch = nullptr;
HFONT g_uiFont = nullptr, g_titleFont = nullptr, g_smallFont = nullptr;
HBRUSH g_darkBrush = nullptr;
std::atomic<int> g_progress{0};
std::wstring g_statusText;
std::wstring g_installDir;
std::atomic<bool> g_installDone{false};
std::atomic<bool> g_installOk{false};
ULONG_PTR g_gdiplusToken = 0;
Gdiplus::Bitmap* g_banner = nullptr;

std::wstring DefaultDir() {
    wchar_t buf[MAX_PATH] = {};
    ::GetEnvironmentVariableW(L"ProgramFiles", buf, MAX_PATH);
    return std::wstring(buf) + L"\\StarlingsEndpointSecurity";
}

bool ExtractResource(int id, const std::wstring& dest) {
    HRSRC res = ::FindResourceW(nullptr, MAKEINTRESOURCEW(id), L"RCDATA");
    if (!res) return false;
    HGLOBAL loaded = ::LoadResource(nullptr, res);
    DWORD size = ::SizeofResource(nullptr, res);
    void* data = loaded ? ::LockResource(loaded) : nullptr;
    if (!data || size == 0) return false;
    std::filesystem::path p(dest);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
    HANDLE h = ::CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = ::WriteFile(h, data, size, &written, nullptr) && written == size;
    ::CloseHandle(h);
    return ok;
}

bool ServiceInstallEx(const wchar_t* name, const wchar_t* display, const std::wstring& binPath, bool startNow) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    SC_HANDLE svc = ::CreateServiceW(scm, name, display,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD err = ::GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = ::OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS);
            if (svc) ::ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL, binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        } else {
            ::CloseServiceHandle(scm);
            return false;
        }
    }
    bool ok = svc != nullptr;
    if (svc) {
        SERVICE_FAILURE_ACTIONSW fa = {};
        SC_ACTION actions[2] = {};
        actions[0].Type = SC_ACTION_RESTART;
        actions[0].Delay = 2000;
        actions[1].Type = SC_ACTION_RESTART;
        actions[1].Delay = 5000;
        fa.dwResetPeriod = 86400;
        fa.cActions = 2;
        fa.lpsaActions = actions;
        ::ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
        SERVICE_STATUS st = {};
        if (startNow && (!::QueryServiceStatus(svc, &st) || st.dwCurrentState != SERVICE_RUNNING)) {
            ::StartServiceW(svc, 0, nullptr);
        }
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return ok;
}

bool ServiceInstall(const std::wstring& exePath) {
    return ServiceInstallEx(kServiceName, kServiceDisplay, L"\"" + exePath + L"\"", true);
}

bool ServiceRemoveEx(const wchar_t* name, int waitMs = 6000) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = ::OpenServiceW(scm, name, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
        SERVICE_STATUS st = {};
        if (::QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
            ::ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int waited = 0; waited < waitMs; waited += 200) {
                if (::QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
                ::Sleep(200);
            }
        }
        ok = ::DeleteService(svc) != FALSE;
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return ok;
}

// 维护标记解除后重新拉起因维护模式而正常退出的守护服务。
bool ServiceStartExisting(const wchar_t* name) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool ok = false;
    SC_HANDLE svc = ::OpenServiceW(scm, name, SERVICE_START | SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS st = {};
        if (::QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) {
            ok = ::StartServiceW(svc, 0, nullptr) != FALSE;
        } else {
            ok = true;
        }
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return ok;
}

void CreateShortcut(const std::wstring& target, const std::wstring& linkPath) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    IShellLinkW* link = nullptr;
    if (SUCCEEDED(::CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                     IID_PPV_ARGS(&link)))) {
        link->SetPath(target.c_str());
        link->SetWorkingDirectory(target.substr(0, target.find_last_of(L'\\')).c_str());
        link->SetDescription(L"群星终端安全软件");
        IPersistFile* pf = nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&pf)))) {
            pf->Save(linkPath.c_str(), FALSE);
            pf->Release();
        }
        link->Release();
    }
    CoUninitialize();
}

void WriteUninstallReg(const std::wstring& dir) {
    HKEY key = nullptr;
    if (::RegCreateKeyExW(HKEY_LOCAL_MACHINE, kUninstallKey, 0, nullptr, 0,
                          KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS) {
        std::wstring exe = dir + L"\\StarlingsEndpointSecurity.exe";
        ::RegSetValueExW(key, L"DisplayName", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(L"群星终端安全软件"),
                         static_cast<DWORD>((wcslen(L"群星终端安全软件") + 1) * sizeof(wchar_t)));
        ::RegSetValueExW(key, L"DisplayIcon", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(exe.c_str()),
                         static_cast<DWORD>((exe.size() + 1) * sizeof(wchar_t)));
        std::wstring uninst = L"\"" + exe + L"\" /uninstall";
        ::RegSetValueExW(key, L"UninstallString", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(uninst.c_str()),
                         static_cast<DWORD>((uninst.size() + 1) * sizeof(wchar_t)));
        ::RegSetValueExW(key, L"InstallLocation", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(dir.c_str()),
                         static_cast<DWORD>((dir.size() + 1) * sizeof(wchar_t)));
        ::RegSetValueExW(key, L"DisplayVersion", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(L"1.0.0"),
                         static_cast<DWORD>((wcslen(L"1.0.0") + 1) * sizeof(wchar_t)));
        ::RegCloseKey(key);
    }
}

std::wstring ReadInstallDir() {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kUninstallKey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return L"";
    wchar_t buf[MAX_PATH] = {};
    DWORD size = sizeof(buf);
    std::wstring dir;
    if (::RegQueryValueExW(key, L"InstallLocation", nullptr, nullptr,
                           reinterpret_cast<BYTE*>(buf), &size) == ERROR_SUCCESS) dir = buf;
    ::RegCloseKey(key);
    return dir;
}

void DoInstallThread(const std::wstring& dir) {
    g_installOk = false;
    // 写入维护标记并停止旧版服务/守护进程，解除旧目录 ACL，避免升级安装被自保护拦截。
    g_statusText = L"正在暂停旧版防护与守护进程...";
    av::SetMaintenanceMode(true);
    ServiceRemoveEx(kGuardServiceName);
    ServiceRemoveEx(kServiceName);
    ::Sleep(400);
    av::UnprotectDirectoryTree(dir);
    av::UnprotectDirectoryTree(av::ProgramDataDir() + L"\\Backup");
    std::error_code ec;
    std::filesystem::remove_all(av::ProgramDataDir() + L"\\Backup", ec);
    int step = 0;
    for (const auto& p : kPayload) {
        g_statusText = L"正在释放文件: " + std::wstring(p.relPath);
        if (!ExtractResource(p.resId, dir + L"\\" + p.relPath)) {
            g_statusText = L"释放文件失败: " + std::wstring(p.relPath);
            av::SetMaintenanceMode(false);
            g_progress = 100;
            g_installDone = true;
            return;
        }
        g_progress = static_cast<int>((++step * 65) / static_cast<int>(std::size(kPayload)));
        ::Sleep(60);
    }
    g_statusText = L"正在注册 StarlingsEndpointSecurity 主服务与守护服务...";
    bool svcOk = ServiceInstall(dir + L"\\StarlingsEndpointSecuritySvc.exe");
    bool guardOk = ServiceInstallEx(kGuardServiceName, kGuardServiceDisplay,
        L"\"" + dir + L"\\StarlingsEndpointSecurityGuard.exe\" --service", true);
    g_progress = 85;
    g_statusText = L"正在创建快捷方式与卸载信息...";
    wchar_t prog[MAX_PATH] = {};
    ::SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, prog);
    CreateShortcut(dir + L"\\StarlingsEndpointSecurity.exe", std::wstring(prog) + L"\\StarlingsEndpointSecurity.lnk");
    WriteUninstallReg(dir);
    // 启动完成后移除维护标记，恢复自保护与守护进程互保，并重新拉起守护服务。
    av::SetMaintenanceMode(false);
    if (guardOk) ServiceStartExisting(kGuardServiceName);
    g_progress = 100;
    g_installOk = svcOk;
    g_statusText = (svcOk && guardOk) ? L"安装完成，主服务与守护服务均已启动" :
                   (svcOk ? L"文件已安装，主服务已启动，但守护服务注册失败" : L"文件已安装，但服务注册失败（请以管理员身份运行）");
    g_installDone = true;
}

void DoUninstallThread() {
    g_statusText = L"正在停止并删除守护服务与主服务...";
    std::wstring dir = ReadInstallDir();
    // 先写维护标记，让守护进程停止互保与恢复，再移除服务并解除目录 ACL。
    av::SetMaintenanceMode(true);
    ServiceRemoveEx(kGuardServiceName);
    ServiceRemoveEx(kServiceName);
    ::Sleep(400);
    av::UnprotectDirectoryTree(dir);
    av::UnprotectDirectoryTree(av::ProgramDataDir() + L"\\Backup");
    av::UnprotectDirectoryTree(av::ProgramDataDir() + L"\\Guard");
    // 隔离区仅解除 ACL 限制，保留隔离文件供用户自行处置。
    av::UnprotectDirectoryTree(av::ProgramDataDir() + L"\\Quarantine");
    g_progress = 50;
    wchar_t prog[MAX_PATH] = {};
    ::SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, prog);
    ::DeleteFileW((std::wstring(prog) + L"\\StarlingsEndpointSecurity.lnk").c_str());
    ::RegDeleteKeyW(HKEY_LOCAL_MACHINE, kUninstallKey);
    g_statusText = L"正在清理安装目录...";
    if (!dir.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::error_code ec;
    std::filesystem::remove_all(av::ProgramDataDir() + L"\\Backup", ec);
    std::filesystem::remove_all(av::ProgramDataDir() + L"\\Guard", ec);
    av::SetMaintenanceMode(false);
    g_progress = 100;
    g_installOk = true;
    g_installDone = true;
}

void LoadBanner() {
    HRSRC res = ::FindResourceW(nullptr, MAKEINTRESOURCEW(kIdBanner), L"RCDATA");
    if (!res) return;
    HGLOBAL loaded = ::LoadResource(nullptr, res);
    DWORD size = ::SizeofResource(nullptr, res);
    void* data = loaded ? ::LockResource(loaded) : nullptr;
    if (!data || size == 0) return;
    HGLOBAL mem = ::GlobalAlloc(GMEM_MOVEABLE, size);
    if (!mem) return;
    void* dst = ::GlobalLock(mem);
    std::memcpy(dst, data, size);
    ::GlobalUnlock(mem);
    IStream* stream = nullptr;
    if (SUCCEEDED(::CreateStreamOnHGlobal(mem, TRUE, &stream))) {
        g_banner = Gdiplus::Bitmap::FromStream(stream);
        stream->Release();
    } else {
        ::GlobalFree(mem);
    }
}

void SetVisible(HWND h, bool show) { ::ShowWindow(h, show ? SW_SHOW : SW_HIDE); }

void UpdateControls() {
    SetVisible(g_editPath, g_page == Page::Path);
    SetVisible(g_btnBrowse, g_page == Page::Path);
    SetVisible(g_btnLaunch, g_page == Page::Finish);
    switch (g_page) {
    case Page::Welcome:
        ::SetWindowTextW(g_btnNext, L"下一步 >");
        SetVisible(g_btnNext, true);
        SetVisible(g_btnCancel, true);
        break;
    case Page::Path:
        ::SetWindowTextW(g_btnNext, L"安装 >");
        SetVisible(g_btnNext, true);
        SetVisible(g_btnCancel, true);
        break;
    case Page::Progress:
        SetVisible(g_btnNext, false);
        SetVisible(g_btnCancel, false);
        break;
    case Page::Finish:
        SetVisible(g_btnNext, false);
        SetVisible(g_btnCancel, true);
        ::SetWindowTextW(g_btnCancel, L"完成");
        break;
    case Page::Uninstall:
        SetVisible(g_btnNext, false);
        SetVisible(g_btnCancel, false);
        break;
    }
    ::InvalidateRect(g_hwnd, nullptr, TRUE);
}

void Paint(HWND hwnd) {
    PAINTSTRUCT ps = {};
    HDC hdc = ::BeginPaint(hwnd, &ps);
    RECT rc = {};
    ::GetClientRect(hwnd, &rc);
    // 深色渐变背景
    for (int y = 0; y < rc.bottom; ++y) {
        int r = 10 + (y * 12) / rc.bottom;
        int g = 16 + (y * 16) / rc.bottom;
        int b = 26 + (y * 20) / rc.bottom;
        ::SetDCBrushColor(hdc, RGB(r, g, b));
        ::SelectObject(hdc, ::GetStockObject(DC_BRUSH));
        ::PatBlt(hdc, 0, y, rc.right, 1, PATCOPY);
    }
    // 顶部横幅
    if (g_banner) {
        Gdiplus::Graphics g(hdc);
        g.DrawImage(g_banner, 0, 0, 820, 180);
    }
    ::SelectObject(hdc, g_titleFont);
    ::SetTextColor(hdc, RGB(230, 245, 238));
    ::SetBkMode(hdc, TRANSPARENT);
    const wchar_t* title = L"群星终端安全软件";
    ::TextOutW(hdc, 40, 205, title, static_cast<int>(wcslen(title)));

    ::SelectObject(hdc, g_uiFont);
    ::SetTextColor(hdc, RGB(150, 210, 180));
    ::TextOutW(hdc, 40, 242, L"版本 1.0.0  |  轻量级终端防护原型", 33);

    ::SetTextColor(hdc, RGB(205, 218, 228));
    switch (g_page) {
    case Page::Welcome:
        ::TextOutW(hdc, 40, 300, L"欢迎使用安装向导。此程序将安装：", 28);
        ::TextOutW(hdc, 56, 332, L"• StarlingsEndpointSecurity 系统服务（自动启动，实时拦截与扫描隔离）", 48);
        ::TextOutW(hdc, 56, 360, L"• StarlingsEndpointSecurity 桌面防护中心（实时事件、隔离区、沙箱）", 45);
        ::TextOutW(hdc, 56, 388, L"• YARA 规则引擎、ONNX Runtime 行为评分与用户态沙箱", 50);
        break;
    case Page::Path:
        ::TextOutW(hdc, 40, 292, L"选择安装目录：", 14);
        break;
    case Page::Progress:
    case Page::Uninstall: {
        ::TextOutW(hdc, 40, 305, g_statusText.c_str(), static_cast<int>(g_statusText.size()));
        RECT bar = { 40, 350, 780, 372 };
        ::FillRect(hdc, &bar, g_darkBrush);
        int filled = (bar.right - bar.left) * g_progress.load() / 100;
        RECT done = { bar.left, bar.top, bar.left + filled, bar.bottom };
        HBRUSH green = ::CreateSolidBrush(RGB(30, 190, 110));
        ::FillRect(hdc, &done, green);
        ::DeleteObject(green);
        HBRUSH border = ::CreateSolidBrush(RGB(50, 120, 90));
        ::FrameRect(hdc, &bar, border);
        ::DeleteObject(border);
        wchar_t pct[32] = {};
        swprintf_s(pct, L"%d%%", g_progress.load());
        ::TextOutW(hdc, 40, 385, pct, static_cast<int>(wcslen(pct)));
        break;
    }
    case Page::Finish:
        ::TextOutW(hdc, 40, 305, g_statusText.c_str(), static_cast<int>(g_statusText.size()));
        const wchar_t* hint = L"点击「启动防护中心」打开主界面，或点击「完成」退出向导。";
        ::TextOutW(hdc, 40, 340, hint, static_cast<int>(wcslen(hint)));
        break;
    }
    ::EndPaint(hwnd, &ps);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        g_uiFont = ::CreateFontW(17, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                                 OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                 DEFAULT_PITCH, L"Microsoft YaHei UI Light");
        g_titleFont = ::CreateFontW(28, 0, 0, 0, FW_LIGHT, 0, 0, 0, DEFAULT_CHARSET,
                                    OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                    DEFAULT_PITCH, L"Microsoft YaHei UI Light");
        g_smallFont = ::CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                                    OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                    DEFAULT_PITCH, L"Microsoft YaHei UI Light");
        g_darkBrush = ::CreateSolidBrush(RGB(24, 38, 52));
        g_btnNext = ::CreateWindowW(L"BUTTON", L"下一步 >", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                    600, 490, 180, 42, hwnd, reinterpret_cast<HMENU>(1), nullptr, nullptr);
        g_btnCancel = ::CreateWindowW(L"BUTTON", L"取消", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                      410, 490, 170, 42, hwnd, reinterpret_cast<HMENU>(2), nullptr, nullptr);
        g_editPath = ::CreateWindowW(L"EDIT", DefaultDir().c_str(),
                                     WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 40, 330, 570, 34,
                                     hwnd, reinterpret_cast<HMENU>(3), nullptr, nullptr);
        g_btnBrowse = ::CreateWindowW(L"BUTTON", L"浏览...", WS_CHILD | BS_PUSHBUTTON,
                                      620, 330, 120, 34, hwnd, reinterpret_cast<HMENU>(4), nullptr, nullptr);
        g_btnLaunch = ::CreateWindowW(L"BUTTON", L"启动防护中心", WS_CHILD | BS_PUSHBUTTON,
                                      40, 490, 200, 42, hwnd, reinterpret_cast<HMENU>(5), nullptr, nullptr);
        for (HWND h : { g_btnNext, g_btnCancel, g_btnBrowse, g_btnLaunch }) ::SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
        ::SendMessageW(g_editPath, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
        ::SetTimer(hwnd, 1, 100, nullptr);
        LoadBanner();
        UpdateControls();
        return 0;
    }
    case WM_CTLCOLORBTN:
        ::SetTextColor(reinterpret_cast<HDC>(wParam), RGB(225, 240, 232));
        ::SetBkMode(reinterpret_cast<HDC>(wParam), TRANSPARENT);
        return reinterpret_cast<LRESULT>(g_darkBrush);
    case WM_CTLCOLOREDIT:
        ::SetTextColor(reinterpret_cast<HDC>(wParam), RGB(230, 245, 238));
        ::SetBkColor(reinterpret_cast<HDC>(wParam), RGB(24, 38, 52));
        return reinterpret_cast<LRESULT>(g_darkBrush);
    case WM_TIMER:
        if (g_installDone && (g_page == Page::Progress || g_page == Page::Uninstall)) {
            g_page = Page::Finish;
            g_statusText += g_installOk ? L"" : L"";
            ::SetWindowTextW(g_btnCancel, g_installOk ? L"完成" : L"退出");
            UpdateControls();
            ::KillTimer(hwnd, 1);
        } else {
            ::InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == 1) {
            if (g_page == Page::Welcome) { g_page = Page::Path; UpdateControls(); }
            else if (g_page == Page::Path) {
                wchar_t buf[MAX_PATH] = {};
                ::GetWindowTextW(g_editPath, buf, MAX_PATH);
                g_installDir = buf;
                if (g_installDir.empty()) g_installDir = DefaultDir();
                g_page = Page::Progress;
                g_progress = 0;
                g_statusText = L"准备安装...";
                UpdateControls();
                std::thread([] { DoInstallThread(g_installDir); }).detach();
            }
        } else if (id == 2) {
            if (g_page == Page::Finish) {
                if (g_installOk) {
                    std::wstring exe = g_installDir + L"\\StarlingsEndpointSecurity.exe";
                    ::ShellExecuteW(nullptr, L"open", exe.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
                ::DestroyWindow(hwnd);
            } else {
                ::DestroyWindow(hwnd);
            }
        } else if (id == 5) {
            std::wstring exe = g_installDir + L"\\StarlingsEndpointSecurity.exe";
            ::ShellExecuteW(nullptr, L"open", exe.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            ::DestroyWindow(hwnd);
        } else if (id == 4) {
            wchar_t selected[MAX_PATH] = {};
            BROWSEINFOW bi = {};
            bi.hwndOwner = hwnd;
            bi.lpszTitle = L"选择群星终端安全软件安装目录";
            bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            PIDLIST_ABSOLUTE pidl = ::SHBrowseForFolderW(&bi);
            if (pidl && ::SHGetPathFromIDListW(pidl, selected)) ::SetWindowTextW(g_editPath, selected);
            if (pidl) ::CoTaskMemFree(pidl);
        }
        return 0;
    }
    case WM_PAINT: Paint(hwnd); return 0;
    case WM_DESTROY: ::PostQuitMessage(0); return 0;
    default: return ::DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    Gdiplus::GdiplusStartupInput gsi;
    Gdiplus::GdiplusStartup(&g_gdiplusToken, &gsi, nullptr);

    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    bool uninstall = false;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            if (wcscmp(argv[i], L"/uninstall") == 0 || wcscmp(argv[i], L"--uninstall") == 0) uninstall = true;
        }
        ::LocalFree(argv);
    }
    if (uninstall) {
        g_page = Page::Uninstall;
        g_progress = 0;
        std::thread([] { DoUninstallThread(); }).detach();
    }

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"StarlingsEndpointSecuritySetupClass";
    wc.hIcon = reinterpret_cast<HICON>(::LoadImageW(hInstance, MAKEINTRESOURCEW(kIdIcon), IMAGE_ICON, 0, 0, 0));
    wc.hCursor = ::LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    ::RegisterClassExW(&wc);
    HWND hwnd = ::CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"群星终端安全软件 安装向导",
                                  WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 820, 570,
                                  nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) return 1;
    ::ShowWindow(hwnd, SW_SHOW);
    ::UpdateWindow(hwnd);
    MSG msg = {};
    while (::GetMessageW(&msg, nullptr, 0, 0)) {
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }
    if (g_banner) delete g_banner;
    Gdiplus::GdiplusShutdown(g_gdiplusToken);
    return 0;
}
