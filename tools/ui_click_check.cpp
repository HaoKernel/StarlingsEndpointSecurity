// 只针对 StarlingsEndpointSecurity Tauri 窗口的 UI Automation 点击与交互测试。
// 优先按 AutomationId（对应 HTML 元素 id）定位元素，缺失时回退到精确 Name 匹配。
// 所有鼠标点击前均将本软件窗口置顶并校验坐标落在窗口内部，避免误点其他软件。

#include <windows.h>
#include <uiautomation.h>
#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "uiautomationcore.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace {
IUIAutomation* g_uia = nullptr;
HWND g_hwnd = nullptr;
int g_pass = 0;
int g_total = 0;

std::string Narrow(const std::wstring& ws) {
    if (ws.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string s(n > 0 ? n - 1 : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), -1, &s[0], n, nullptr, nullptr);
    return s;
}

std::wstring GetPropStr(IUIAutomationElement* el, PROPERTYID id) {
    if (!el) return {};
    VARIANT v{};
    if (FAILED(el->GetCurrentPropertyValue(id, &v))) return {};
    std::wstring out = (v.vt == VT_BSTR && v.bstrVal) ? std::wstring(v.bstrVal) : L"";
    VariantClear(&v);
    return out;
}

bool IsVisible(IUIAutomationElement* el) {
    if (!el) return false;
    BOOL offscreen = TRUE;
    if (SUCCEEDED(el->get_CurrentIsOffscreen(&offscreen)) && offscreen) return false;
    RECT r{};
    if (FAILED(el->get_CurrentBoundingRectangle(&r))) return false;
    return r.right > r.left && r.bottom > r.top;
}

void ForceToFront(HWND hwnd);

std::vector<IUIAutomationElement*> CollectAll(IUIAutomationElement* root) {
    // 查询 UIA 可见性前确保被测窗口位于前台，避免被其他置顶窗口遮挡导致 IsOffscreen 误判。
    if (g_hwnd) ForceToFront(g_hwnd);
    std::vector<IUIAutomationElement*> out;
    IUIAutomationCondition* cond = nullptr;
    if (SUCCEEDED(g_uia->CreateTrueCondition(&cond)) && cond) {
        IUIAutomationElementArray* arr = nullptr;
        if (SUCCEEDED(root->FindAll(TreeScope_Descendants, cond, &arr)) && arr) {
            int len = 0;
            arr->get_Length(&len);
            if (len > 20000) len = 20000;
            for (int i = 0; i < len; ++i) {
                IUIAutomationElement* item = nullptr;
                if (SUCCEEDED(arr->GetElement(i, &item)) && item) out.push_back(item);
            }
            arr->Release();
        }
        cond->Release();
    }
    return out;
}

IUIAutomationElement* FindElement(IUIAutomationElement* root, const std::wstring& idOrName, CONTROLTYPEID fallbackType = 0) {
    auto all = CollectAll(root);
    IUIAutomationElement* found = nullptr;
    for (auto* el : all) {
        if (!found && IsVisible(el) && GetPropStr(el, UIA_AutomationIdPropertyId) == idOrName) {
            el->AddRef();
            found = el;
        }
    }
    if (!found && !idOrName.empty()) {
        for (auto* el : all) {
            CONTROLTYPEID ct = 0;
            el->get_CurrentControlType(&ct);
            if (!found && IsVisible(el) && GetPropStr(el, UIA_NamePropertyId) == idOrName &&
                (fallbackType == 0 || ct == fallbackType)) {
                el->AddRef();
                found = el;
            }
        }
    }
    for (auto* el : all) el->Release();
    return found;
}

bool WindowContainsText(IUIAutomationElement* root, const std::wstring& needle) {
    auto all = CollectAll(root);
    bool found = false;
    for (auto* el : all) {
        if (!found && IsVisible(el)) {
            std::wstring n = GetPropStr(el, UIA_NamePropertyId);
            if (!n.empty() && n.find(needle) != std::wstring::npos) found = true;
        }
        el->Release();
    }
    return found;
}

void ForceToFront(HWND hwnd) {
    if (IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
    SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(hwnd);
    Sleep(150);
}

bool ClickEl(IUIAutomationElement* el, HWND hwnd) {
    if (!el) { printf("    [dbg] element not found in UIA tree\n"); return false; }
    ForceToFront(hwnd);
    RECT r{};
    if (FAILED(el->get_CurrentBoundingRectangle(&r))) { printf("    [dbg] BoundingRectangle failed\n"); return false; }
    int cx = (r.left + r.right) / 2;
    int cy = (r.top + r.bottom) / 2;
    if (r.right <= r.left || r.bottom <= r.top) { printf("    [dbg] empty rect\n"); return false; }

    // 优先真实鼠标点击；若系统处于锁屏/UAC 安全桌面导致 SetCursorPos 失败，回退 UIA Invoke/Toggle。
    bool posOk = SetCursorPos(cx, cy);
    POINT pNow{};
    GetCursorPos(&pNow);
    if (posOk && abs(pNow.x - cx) <= 3 && abs(pNow.y - cy) <= 3) {
        Sleep(100);
        mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
        Sleep(50);
        mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
        Sleep(600);
        return true;
    }
    IUIAutomationInvokePattern* inv = nullptr;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(&inv))) && inv) {
        HRESULT hr = inv->Invoke();
        inv->Release();
        Sleep(600);
        return SUCCEEDED(hr);
    }
    IUIAutomationTogglePattern* tg = nullptr;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(&tg))) && tg) {
        HRESULT hr = tg->Toggle();
        tg->Release();
        Sleep(600);
        return SUCCEEDED(hr);
    }
    printf("    [dbg] neither raw mouse nor Invoke/Toggle available\n");
    return false;
}

bool ClickId(IUIAutomationElement* root, HWND hwnd, const wchar_t* id) {
    IUIAutomationElement* el = FindElement(root, id, UIA_ButtonControlTypeId);
    bool ok = ClickEl(el, hwnd);
    if (el) el->Release();
    return ok;
}

bool ClickNav(IUIAutomationElement* root, HWND hwnd, const wchar_t* name) {
    auto all = CollectAll(root);
    IUIAutomationElement* target = nullptr;
    for (auto* el : all) {
        CONTROLTYPEID ct = 0;
        el->get_CurrentControlType(&ct);
        if (!target && ct == UIA_ButtonControlTypeId && IsVisible(el) &&
            GetPropStr(el, UIA_NamePropertyId) == name) {
            target = el;
            target->AddRef();
        }
        el->Release();
    }
    bool ok = ClickEl(target, hwnd);
    if (target) target->Release();
    return ok;
}

bool SetEditValue(IUIAutomationElement* root, const wchar_t* id, const std::wstring& text) {
    IUIAutomationElement* el = FindElement(root, id, UIA_EditControlTypeId);
    if (!el) return false;
    bool ok = false;
    IUIAutomationValuePattern* vp = nullptr;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) && vp) {
        BSTR b = SysAllocString(text.c_str());
        ok = SUCCEEDED(vp->SetValue(b));
        SysFreeString(b);
        vp->Release();
    }
    el->Release();
    return ok;
}

void Report(const wchar_t* label, bool ok) {
    ++g_total;
    if (ok) ++g_pass;
    printf("[TEST] %s -> %s\n", Narrow(label).c_str(), ok ? "PASS" : "FAIL");
    fflush(stdout);
}
} // namespace

int wmain() {
    SetConsoleOutputCP(CP_UTF8);
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IUIAutomation, reinterpret_cast<void**>(&g_uia)))) {
        std::printf("UIA init failed\n");
        return 1;
    }
    HWND hwnd = FindWindowW(nullptr, L"群星终端安全软件 StarlingsEndpointSecurity");
    if (!hwnd) { std::printf("Tauri window not found\n"); return 2; }
    g_hwnd = hwnd;

    ShowWindow(hwnd, SW_MAXIMIZE);
    SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(hwnd);
    Sleep(800);

    IUIAutomationElement* root = nullptr;
    if (FAILED(g_uia->ElementFromHandle(hwnd, &root)) || !root) {
        std::printf("ElementFromHandle failed\n");
        return 3;
    }

    // 若进入测试前有残留弹窗，先关闭，避免遮挡主页按钮
    if (WindowContainsText(root, L"加入群星终端安全交流")) {
        ClickId(root, hwnd, L"popupDismiss");
    }

    // 1. 四个左侧分类导航
    Report(L"nav threats", ClickNav(root, hwnd, L"威胁与情报") && WindowContainsText(root, L"实时事件"));
    Report(L"nav scan", ClickNav(root, hwnd, L"扫描与沙箱") && WindowContainsText(root, L"快速扫描 / 自定义扫描"));
    Report(L"nav settings", ClickNav(root, hwnd, L"设置与更新") && WindowContainsText(root, L"防护设置"));
    Report(L"nav about", ClickNav(root, hwnd, L"关于与交流") && WindowContainsText(root, L"交流与合作"));
    Report(L"nav back threats", ClickNav(root, hwnd, L"威胁与情报") && WindowContainsText(root, L"实时事件"));

    // 2. 主页三个快捷按钮
    Report(L"btnQuickScan", ClickId(root, hwnd, L"btnQuickScan") && WindowContainsText(root, L"快速扫描 / 自定义扫描"));

    // 3. 在扫描页真实执行一次只读扫描（验证 UI -> Rust -> 命名管道 -> 服务 -> YARA 全链路）
    bool filled = SetEditValue(root, L"scanPath", L"C:\\Windows\\System32\\notepad.exe");
    bool scanClicked = ClickId(root, hwnd, L"btnStartScan");
    bool scanDone = false;
    for (int i = 0; i < 30 && !scanDone; ++i) {
        Sleep(300);
        scanDone = WindowContainsText(root, L"verdict") || WindowContainsText(root, L"directory scan finished");
    }
    Report(L"end-to-end scan notepad.exe", filled && scanClicked && scanDone);

    // 回主页点“检查更新”快捷按钮（只验证页面切换，不阻塞等待 GitHub 网络返回）
    ClickNav(root, hwnd, L"威胁与情报");
    Report(L"btnTopUpdate switches page", ClickId(root, hwnd, L"btnTopUpdate") && WindowContainsText(root, L"数据库与程序更新"));

    // 4. 交流弹窗：主页打开 -> 立即关闭 -> 立即再次打开（验证无 2.5s 节流误伤） -> 再关闭
    ClickNav(root, hwnd, L"威胁与情报");
    bool chat1 = ClickId(root, hwnd, L"btnTopChat") && WindowContainsText(root, L"加入群星终端安全交流");
    bool dis1 = ClickId(root, hwnd, L"popupDismiss") && !WindowContainsText(root, L"加入群星终端安全交流");
    Report(L"chat popup show & dismiss", chat1 && dis1);

    bool chat2 = ClickId(root, hwnd, L"btnTopChat") && WindowContainsText(root, L"加入群星终端安全交流");
    bool dis2 = ClickId(root, hwnd, L"popupDismiss") && !WindowContainsText(root, L"加入群星终端安全交流");
    Report(L"chat popup immediate reopen", chat2 && dis2);

    // 5. 关于页“交流与合作”按钮
    ClickNav(root, hwnd, L"关于与交流");
    bool chat3 = ClickId(root, hwnd, L"btnAboutChat") && WindowContainsText(root, L"加入群星终端安全交流");
    bool dis3 = ClickId(root, hwnd, L"popupDismiss") && !WindowContainsText(root, L"加入群星终端安全交流");
    Report(L"about page chat button", chat3 && dis3);

    // 6. 设置页开关：切换实时防护开关再切回原值，验证服务 IPC 指令正常响应与状态翻转
    ClickNav(root, hwnd, L"设置与更新");
    auto readToggle = [&]() -> int {
        IUIAutomationElement* el = FindElement(root, L"swProtection");
        int st = -1;
        if (el) {
            VARIANT v{};
            if (SUCCEEDED(el->GetCurrentPropertyValue(UIA_ToggleToggleStatePropertyId, &v)) && v.vt == VT_I4) {
                st = (int)v.lVal;
            }
            VariantClear(&v);
            el->Release();
        }
        return st;
    };
    int st0 = readToggle();
    bool swToggle1 = ClickId(root, hwnd, L"swProtection");
    Sleep(500);
    int st1 = readToggle();
    bool swToggle2 = ClickId(root, hwnd, L"swProtection");
    Sleep(500);
    int st2 = readToggle();
    Report(L"protection switch toggle", swToggle1 && swToggle2 && st0 >= 0 && st1 == 1 - st0 && st2 == st0);
    // 网页过滤开关必须处于 disabled（不可点击改变）
    IUIAutomationElement* wfSw = FindElement(root, L"swWebfilter");
    BOOL wfEnabled = FALSE;
    if (wfSw) wfSw->get_CurrentIsEnabled(&wfEnabled);
    if (wfSw) wfSw->Release();
    Report(L"webfilter switch stays disabled", wfSw != nullptr && !wfEnabled);

    // 7. 自绘窗口控制按钮：最小化、最大化切换（关闭按钮最后单独测）
    ShowWindow(hwnd, SW_RESTORE);
    SetForegroundWindow(hwnd);
    Sleep(400);
    bool minOk = ClickId(root, hwnd, L"winMin") && IsIconic(hwnd);
    ShowWindow(hwnd, SW_RESTORE);
    SetForegroundWindow(hwnd);
    Sleep(400);
    bool wasZoomed = IsZoomed(hwnd) != 0;
    bool maxOk = ClickId(root, hwnd, L"winMax") && ((IsZoomed(hwnd) != 0) != wasZoomed);
    SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    Report(L"winMin minimizes window", minOk);
    Report(L"winMax toggles maximize", maxOk);

    // 8. 最后验证自绘关闭按钮能正常销毁窗口（同时验证 window_close 命令）
    bool closeClicked = ClickId(root, hwnd, L"winClose");
    bool closed = false;
    for (int i = 0; i < 20; ++i) {
        Sleep(200);
        if (!IsWindow(hwnd)) { closed = true; break; }
    }
    Report(L"winClose destroys window", closeClicked && closed);

    root->Release();
    g_uia->Release();
    CoUninitialize();
    std::printf("UI_CLICK_SUMMARY pass=%d fail=%d total=%d\n", g_pass, g_total - g_pass, g_total);
    return (g_pass == g_total) ? 0 : 1;
}
