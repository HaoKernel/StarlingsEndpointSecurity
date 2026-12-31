#include "av_intercept.h"

#include <algorithm>
#include <tlhelp32.h>
#include <wbemidl.h>

#pragma comment(lib, "wbemuuid.lib")

namespace av {

namespace {
#define AV_NT_SUCCESS(status) (static_cast<NTSTATUS>(status) >= 0)

std::set<uint32_t> EnumeratePids() {
    std::set<uint32_t> pids;
    ScopedHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return pids;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap.get(), &pe)) {
        do { pids.insert(pe.th32ProcessID); } while (::Process32NextW(snap.get(), &pe));
    }
    return pids;
}

std::wstring GetImagePath(uint32_t pid) {
    ScopedHandle proc(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) return {};
    wchar_t buf[1024] = {};
    DWORD len = 1024;
    if (!::QueryFullProcessImageNameW(proc.get(), 0, buf, &len) || len == 0) return {};
    return std::wstring(buf, len);
}

bool IsOwnProductName(const std::wstring& path) {
    size_t slash = path.find_last_of(L"\\/");
    std::wstring name = slash == std::wstring::npos ? path : path.substr(slash + 1);
    std::transform(name.begin(), name.end(), name.begin(), ::towlower);
    static const wchar_t* kOwnNames[] = {
        L"starlingsendpointsecurity.exe",
        L"starlingsendpointsecuritysvc.exe",
        L"starlingsendpointsecuritysetup.exe",
        L"starlingsendpointsecurityselftest.exe"
    };
    for (const wchar_t* own : kOwnNames) {
        if (name == own) return true;
    }
    return false;
}

uint32_t GetParentPid(uint32_t pid) {
    using PNtQueryInformationProcess = NTSTATUS (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0;
    auto fn = reinterpret_cast<PNtQueryInformationProcess>(::GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!fn) return 0;
    ScopedHandle proc(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) return 0;
    struct AvBasicInfo {
        void* reserved1;
        void* pebBaseAddress;
        void* reserved2[2];
        uintptr_t uniqueProcessId;
        uintptr_t inheritedFromUniqueProcessId;
    } info = {};
    if (!AV_NT_SUCCESS(fn(proc.get(), 0, &info, sizeof(info), nullptr))) return 0;
    return static_cast<uint32_t>(info.inheritedFromUniqueProcessId);
}

// 通过 WMI 查询新进程的完整命令行，用于银狐行为启发（编码 PowerShell、LOLBin 组合等）。
std::string QueryProcessCommandLine(IWbemServices* services, uint32_t pid) {
    if (!services) return {};
    std::wstring query = L"SELECT CommandLine FROM Win32_Process WHERE ProcessId=" + std::to_wstring(pid);
    IEnumWbemClassObject* enumerator = nullptr;
    BSTR bstrQuery = ::SysAllocString(query.c_str());
    if (!bstrQuery) return {};
    HRESULT hr = services->ExecQuery(L"WQL", bstrQuery,
                                     WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                     nullptr, &enumerator);
    ::SysFreeString(bstrQuery);
    if (FAILED(hr) || !enumerator) return {};
    std::string result;
    IWbemClassObject* obj = nullptr;
    ULONG returned = 0;
    if (SUCCEEDED(enumerator->Next(1000, 1, &obj, &returned)) && obj) {
        VARIANT vt;
        ::VariantInit(&vt);
        if (SUCCEEDED(obj->Get(L"CommandLine", 0, &vt, nullptr, nullptr)) && vt.vt == VT_BSTR && vt.bstrVal) {
            result = Utf8FromWide(std::wstring(vt.bstrVal, ::SysStringLen(vt.bstrVal)));
        }
        ::VariantClear(&vt);
        obj->Release();
    }
    enumerator->Release();
    return result;
}

// 排除产品自身进程及其派生的子进程（例如 Tauri UI 启动的 WebView2 渲染进程），
// 避免实时防护挂起/扫描并误杀自己的界面。
bool IsOwnProductTree(uint32_t pid) {
    for (int depth = 0; depth < 4 && pid > 4; ++depth) {
        std::wstring path = GetImagePath(pid);
        if (!path.empty() && IsOwnProductName(path)) return true;
        uint32_t parent = GetParentPid(pid);
        if (parent == 0 || parent == pid) break;
        pid = parent;
    }
    return false;
}
} // namespace

ProcessMonitor::ProcessMonitor(ScanPipeline& pipeline, EventBus& bus)
    : pipeline_(pipeline), bus_(bus) {}

ProcessMonitor::~ProcessMonitor() { Stop(); }

bool ProcessMonitor::Start() {
    if (running_.exchange(true)) return true;
    mainThread_ = std::thread([this] {
        if (!WmiEventLoop()) {
            EventRecord ev;
            ev.type = "service";
            ev.level = "warn";
            ev.message = "WMI process events unavailable; falling back to 500ms polling";
            bus_.Publish(ev);
            PollingLoop();
        }
    });
    LogI("Intercept", "Process monitor started");
    return true;
}

void ProcessMonitor::Stop() {
    if (!running_.exchange(false)) return;
    if (mainThread_.joinable()) mainThread_.join();
    std::lock_guard<std::mutex> lock(workersMu_);
    for (auto& w : workers_) if (w.thread.joinable()) w.thread.join();
    workers_.clear();
    LogI("Intercept", "Process monitor stopped");
}

bool ProcessMonitor::WmiEventLoop() {
    ScopedCom com;
    if (FAILED(com.hr())) {
        LogW("Intercept", "CoInitializeEx failed: 0x" + std::to_string(com.hr()));
        return false;
    }
    IWbemLocator* locator = nullptr;
    HRESULT hr = ::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(&locator));
    if (FAILED(hr)) {
        LogW("Intercept", "CoCreateInstance(CLSID_WbemLocator) failed: 0x" + std::to_string(hr));
        return false;
    }
    struct LocatorGuard { IWbemLocator* p; ~LocatorGuard() { if (p) p->Release(); } } lg{locator};

    IWbemServices* services = nullptr;
    hr = locator->ConnectServer(L"ROOT\\CIMV2", nullptr, nullptr, nullptr,
                                0, nullptr, nullptr, &services);
    if (FAILED(hr)) {
        LogW("Intercept", "IWbemLocator::ConnectServer failed: 0x" + std::to_string(hr));
        return false;
    }
    struct ServicesGuard { IWbemServices* p; ~ServicesGuard() { if (p) p->Release(); } } sg{services};
    hr = ::CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                             RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) {
        LogW("Intercept", "CoSetProxyBlanket failed: 0x" + std::to_string(hr));
        return false;
    }

    IEnumWbemClassObject* enumerator = nullptr;
    hr = services->ExecNotificationQuery(L"WQL", L"SELECT * FROM Win32_ProcessStartTrace",
                                         WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                         nullptr, &enumerator);
    if (FAILED(hr)) {
        LogW("Intercept", "ExecNotificationQuery(Win32_ProcessStartTrace) failed: 0x" + std::to_string(hr));
        return false;
    }
    struct EnumGuard { IEnumWbemClassObject* p; ~EnumGuard() { if (p) p->Release(); } } eg{enumerator};
    LogI("Intercept", "WMI Win32_ProcessStartTrace subscription active");

    while (running_) {
        IWbemClassObject* obj = nullptr;
        ULONG returned = 0;
        // 使用有限超时而非 WBEM_INFINITE，保证服务停止时循环可及时检查 running_ 退出。
        hr = enumerator->Next(500, 1, &obj, &returned);
        if (hr == WBEM_S_TIMEDOUT) continue;
        if (FAILED(hr) || !obj) {
            LogW("Intercept", "WMI Next failed: 0x" + std::to_string(hr));
            break;
        }
        struct ObjGuard { IWbemClassObject* p; ~ObjGuard() { if (p) p->Release(); } } og{obj};
        VARIANT vt;
        ::VariantInit(&vt);
        if (SUCCEEDED(obj->Get(L"ProcessId", 0, &vt, nullptr, nullptr)) && (vt.vt == VT_I4 || vt.vt == VT_UI4)) {
            uint32_t pid = static_cast<uint32_t>(vt.ulVal);
            if (running_ && enabled_) {
                // 在 WMI 事件线程内立即取命令行（毫秒级），再把只读扫描与启发评估交给工作线程。
                std::string cmdLine = QueryProcessCommandLine(services, pid);
                uint32_t parentPid = GetParentPid(pid);
                std::wstring parentImage = GetImagePath(parentPid);
                OnNewProcess(pid, cmdLine, parentImage);
            }
        }
        ::VariantClear(&vt);
    }
    return true; // 正常退出（服务停止），不再进入回退轮询
}

void ProcessMonitor::PollingLoop() {
    auto known = EnumeratePids();
    while (running_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        if (!running_) break;
        auto current = EnumeratePids();
        if (!enabled_) { known = std::move(current); continue; }
        for (uint32_t pid : current) {
            if (known.count(pid) == 0) {
                uint32_t parentPid = GetParentPid(pid);
                OnNewProcess(pid, "", GetImagePath(parentPid));
            }
        }
        known = std::move(current);
    }
}

bool ProcessMonitor::ShouldSkipImage(const std::wstring& path) const {
    std::wstring lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
    static const wchar_t* kSkipPrefixes[] = {
        L"c:\\windows\\system32\\", L"c:\\windows\\syswow64\\", L"c:\\windows\\winsxs\\",
        L"c:\\programdata\\starlingsendpointsecurity\\quarantine\\"
    };
    for (const wchar_t* prefix : kSkipPrefixes) {
        if (lower.rfind(prefix, 0) == 0) return true;
    }
    std::wstring self = ExeDir();
    std::transform(self.begin(), self.end(), self.begin(), ::towlower);
    return !self.empty() && lower.rfind(self, 0) == 0;
}

void ProcessMonitor::OnNewProcess(uint32_t pid, const std::string& commandLine, const std::wstring& parentImage) {
    if (pid <= 4 || pid == ::GetCurrentProcessId()) return;
    // 排除产品自身及其子进程（UI、WebView2、安装包、自测）。
    if (IsOwnProductTree(pid)) return;
    // 只请求读取路径所需的最低权限，绝不挂起或终止被监控进程。
    ScopedHandle proc(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) return;
    wchar_t buf[1024] = {};
    DWORD len = 1024;
    if (!::QueryFullProcessImageNameW(proc.get(), 0, buf, &len) || len == 0) return;
    std::wstring image(buf, len);
    if (ShouldSkipImage(image)) return;

    int workers = activeWorkers_.fetch_add(1) + 1;
    if (workers > 8) {
        activeWorkers_.fetch_sub(1);
        LogW("Intercept", "Worker limit reached, skipping scan for PID=" + std::to_string(pid));
        return;
    }
    auto done = std::make_shared<std::atomic<bool>>(false);
    std::lock_guard<std::mutex> lock(workersMu_);
    for (auto it = workers_.begin(); it != workers_.end(); ) {
        if (it->done->load()) {
            if (it->thread.joinable()) it->thread.join();
            it = workers_.erase(it);
        } else {
            ++it;
        }
    }
    workers_.push_back({ std::thread([this, pid, image = std::move(image), commandLine, parentImage, done] {
                            Worker(pid, image, commandLine, parentImage);
                            activeWorkers_.fetch_sub(1);
                            done->store(true);
                        }), done });
}

bool ProcessMonitor::ShouldThrottle(const std::wstring& imagePath, const std::string& commandLine) {
    // 同一镜像 + 命令行（例如多标签浏览器、重复拉起的脚本宿主）在 45 秒窗口内只扫描一次。
    constexpr int kDedupWindowSec = 45;
    constexpr size_t kMaxDedupEntries = 1024;
    std::wstring key = imagePath;
    std::transform(key.begin(), key.end(), key.begin(), ::towlower);
    key += L"|";
    key += WideFromUtf8(commandLine.substr(0, 512));
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(dedupMu_);
    auto it = recentWork_.find(key);
    if (it != recentWork_.end() && now - it->second < std::chrono::seconds(kDedupWindowSec)) {
        return true;
    }
    if (recentWork_.size() >= kMaxDedupEntries) {
        for (auto i = recentWork_.begin(); i != recentWork_.end();) {
            if (now - i->second >= std::chrono::seconds(kDedupWindowSec)) i = recentWork_.erase(i);
            else ++i;
        }
        if (recentWork_.size() >= kMaxDedupEntries) recentWork_.clear();
    }
    recentWork_[key] = now;
    return false;
}

void ProcessMonitor::Worker(uint32_t pid, std::wstring imagePath, std::string commandLine, std::wstring parentImage) {
    // 只读扫描磁盘上的可执行文件并记录结果，remediate=false 保证不隔离、不杀进程。
    try {
        // 去重节流：重复镜像/命令行不再重复扫描、重复计分或重复广播事件。
        if (ShouldThrottle(imagePath, commandLine)) {
            dedupSkipped_.fetch_add(1);
            LogD("Intercept", "Duplicate process throttled PID=" + std::to_string(pid));
            return;
        }
        EventRecord pev;
        pev.type = "process";
        pev.level = "info";
        pev.path = Utf8FromWide(imagePath);
        pev.message = "New process PID=" + std::to_string(pid) + " (scan-only, no suspend)";
        bus_.Publish(pev);

        // 银狐行为启发：命令行 + 父子链，不依赖文件特征；命中只上报，不终止进程。
        HeuristicResult bh = HeuristicEngine::EvaluateCommandLine(
            Utf8FromWide(imagePath), commandLine, Utf8FromWide(parentImage));
        if (bh.verdict != "clean") {
            behaviorHits_.fetch_add(1);
            EventRecord bev;
            bev.type = "threat";
            bev.level = bh.verdict == "malicious" ? "high" : "medium";
            bev.threat = "Heuristic.SilverFox.Behavior" + std::string(bh.verdict == "malicious" ? "" : ".Suspicious");
            std::string msg = "Behavior heuristic " + bh.verdict + " (score " + std::to_string(bh.score) + "): " +
                              bh.summary + " [PID=" + std::to_string(pid) + "]";
            if (!commandLine.empty()) msg += " cmd=" + commandLine.substr(0, 240);
            bev.message = msg;
            bev.path = Utf8FromWide(imagePath);
            bus_.Publish(bev);
            LogW("Intercept", msg);
        }
        ScanResult result = pipeline_.ScanFile(imagePath, false);
        scanned_.fetch_add(1);
        LogD("Intercept", "Process scan PID=" + std::to_string(pid) + " verdict=" + result.verdict +
                              " heuristic=" + std::to_string(result.heuristicScore));
    } catch (const std::exception& e) {
        LogE("Intercept", "Scan worker exception: " + std::string(e.what()));
    }
}

} // namespace av
