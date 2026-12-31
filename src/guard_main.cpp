// 群星终端安全守护进程 StarlingsEndpointSecurityGuard：
// 与主服务互保——监控主服务状态与配置，被停止/禁用/删除/文件被篡改时自动恢复；
// 以 SYSTEM 身份运行并收紧自身进程 DACL，任务管理器与 taskkill 无法结束。
// 支持两种运行方式：SCM 服务（--service）与主服务拉起的后台进程（无参数）。

#include "av_selfprotect.h"
#include "av_ipc.h"

#include <tlhelp32.h>
#include <shellapi.h>

#include <filesystem>
#include <string>
#include <thread>

namespace {

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status = {};
HANDLE g_stopEvent = nullptr;
bool g_serviceMode = false;
const wchar_t* kMainSvcName = L"StarlingsEndpointSecuritySvc";
const wchar_t* kMainDisplay = L"群星终端安全软件服务 (StarlingsEndpointSecurity)";
const wchar_t* kGuardDisplay = L"群星终端安全守护服务 (StarlingsEndpointSecurity Guard)";

std::wstring LowerWide(std::wstring s) {
    for (auto& c : s) c = static_cast<wchar_t>(::towlower(c));
    return s;
}

// 归一化服务二进制路径：忽略大小写、引号与首尾空白，避免因格式差异反复改写服务配置。
std::wstring NormalizeBinPath(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t c : s) {
        if (c == L'"') continue;
        out.push_back(static_cast<wchar_t>(::towlower(c)));
    }
    size_t b = out.find_first_not_of(L" \t");
    if (b == std::wstring::npos) return {};
    size_t e = out.find_last_not_of(L" \t");
    return out.substr(b, e - b + 1);
}

std::wstring BackupDir() { return av::ProgramDataDir() + L"\\Backup"; }
std::wstring GuardDir() { return av::ProgramDataDir() + L"\\Guard"; }
std::wstring MainExePath() { return av::ExeDir() + L"StarlingsEndpointSecuritySvc.exe"; }
std::wstring GuardExePath() { return av::ExeDir() + av::kGuardExeName; }

void SetSvcState(DWORD state, DWORD exitCode = NO_ERROR) {
    if (!g_statusHandle) return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    g_status.dwWin32ExitCode = exitCode;
    g_status.dwCheckPoint = 0;
    g_status.dwWaitHint = (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) ? 3000 : 0;
    ::SetServiceStatus(g_statusHandle, &g_status);
}

DWORD WINAPI HandlerEx(DWORD code, DWORD, LPVOID, LPVOID) {
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
        if (g_statusHandle) {
            g_status.dwCurrentState = SERVICE_STOP_PENDING;
            ::SetServiceStatus(g_statusHandle, &g_status);
        }
        if (g_stopEvent) ::SetEvent(g_stopEvent);
    }
    return NO_ERROR;
}

void GuardEvent(const std::string& message, const std::string& path = "") {
    av::LogW("Guard", message);
    // 通过命名管道把守护进程的处置事件送入服务事件总线，UI 可实时看到。
    av::IpcClient client;
    if (client.Connect(300)) {
        av::Json req = av::Json::Object();
        req["cmd"] = av::Json::String("guard_event");
        req["level"] = av::Json::String("high");
        req["message"] = av::Json::String(message);
        req["path"] = av::Json::String(path);
        client.Request(req, 800);
        client.Disconnect();
    }
}

void WriteHeartbeat() {
    ::CreateDirectoryW(GuardDir().c_str(), nullptr);
    std::wstring p = av::GuardHeartbeatPath();
    av::ScopedHandle h(::CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h) return;
    std::string body = "pid=" + std::to_string(::GetCurrentProcessId()) + "\n" + av::NowIso() + "\n";
    DWORD written = 0;
    ::WriteFile(h.get(), body.data(), static_cast<DWORD>(body.size()), &written, nullptr);
}

bool QueryServiceState(const wchar_t* name, DWORD& state) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool ok = false;
    SC_HANDLE svc = ::OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS st = {};
        if (::QueryServiceStatus(svc, &st)) { state = st.dwCurrentState; ok = true; }
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return ok;
}

bool StopService(const wchar_t* name, int waitMs = 5000) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool ok = false;
    SC_HANDLE svc = ::OpenServiceW(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS st = {};
        if (::ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
            for (int waited = 0; waited < waitMs; waited += 150) {
                if (::QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) { ok = true; break; }
                ::Sleep(150);
            }
        }
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return ok;
}

// 确保服务存在、为自动启动、二进制路径正确且处于运行状态；被删除/禁用/改路径时自动恢复。
bool EnsureService(const wchar_t* name, const wchar_t* display, const std::wstring& binPath, bool startNow) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    SC_HANDLE svc = ::OpenServiceW(scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG |
                                                 SERVICE_CHANGE_CONFIG | SERVICE_START);
    if (!svc) {
        if (::GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            svc = ::CreateServiceW(scm, name, display, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, binPath.c_str(),
                                   nullptr, nullptr, nullptr, nullptr, nullptr);
            if (svc) {
                av::LogW("Guard", "Recreated missing service " + av::Utf8FromWide(name));
                GuardEvent(std::string("Recreated missing service ") + av::Utf8FromWide(name));
            }
        }
        if (!svc) { ::CloseServiceHandle(scm); return false; }
    } else {
        // 检查启动类型与二进制路径是否被篡改
        DWORD needed = 0;
        ::QueryServiceConfigW(svc, nullptr, 0, &needed);
        std::vector<BYTE> buf(needed > 0 ? needed : 4096);
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
        bool needChange = false;
        if (::QueryServiceConfigW(svc, cfg, static_cast<DWORD>(buf.size()), &needed)) {
            if (cfg->dwStartType != SERVICE_AUTO_START) needChange = true;
            if (cfg->lpBinaryPathName && NormalizeBinPath(cfg->lpBinaryPathName) != NormalizeBinPath(binPath)) needChange = true;
        }
        if (needChange) {
            ::ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                   binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            av::LogW("Guard", "Restored service configuration for " + av::Utf8FromWide(name));
            GuardEvent(std::string("Restored tampered service configuration: ") + av::Utf8FromWide(name));
        }
    }
    if (startNow) {
        SERVICE_STATUS st = {};
        if (::QueryServiceStatus(svc, &st)) {
            if (st.dwCurrentState == SERVICE_STOPPED) {
                if (::StartServiceW(svc, 0, nullptr)) {
                    av::LogW("Guard", "Restarted stopped service " + av::Utf8FromWide(name));
                    GuardEvent(std::string("Restarted stopped service ") + av::Utf8FromWide(name));
                }
            } else if (st.dwCurrentState == SERVICE_PAUSED) {
                SERVICE_STATUS dummy = {};
                ::ControlService(svc, SERVICE_CONTROL_CONTINUE, &dummy);
            }
        }
    }
    ::CloseServiceHandle(svc);
    ::CloseServiceHandle(scm);
    return true;
}

// 备份当前二进制到 Backup；若安装目录二进制被删除/篡改则用备份恢复。
void EnsureBinaryIntegrity(const std::wstring& current, const std::wstring& backup, bool isMainService) {
    std::error_code ec;
    ::CreateDirectoryW(BackupDir().c_str(), nullptr);
    if (!std::filesystem::exists(backup, ec)) {
        if (std::filesystem::exists(current, ec)) {
            if (::CopyFileW(current.c_str(), backup.c_str(), FALSE)) {
                av::LogI("Guard", "Backup created: " + av::Utf8FromWide(backup));
            }
        }
        return;
    }
    bool missing = !std::filesystem::exists(current, ec);
    bool modified = false;
    if (!missing) {
        std::string h1 = av::Sha256File(current);
        std::string h2 = av::Sha256File(backup);
        modified = !h1.empty() && !h2.empty() && h1 != h2;
    }
    if (!missing && !modified) return;

    if (isMainService) {
        // 主服务正在运行时文件被占用，先停服务再恢复，随后由 EnsureService 拉起。
        StopService(kMainSvcName, 4000);
    }
    std::wstring tmp = current + L".restore";
    if (::CopyFileW(backup.c_str(), tmp.c_str(), FALSE)) {
        if (::MoveFileExW(tmp.c_str(), current.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            av::LogW("Guard", std::string(missing ? "Restored missing " : "Restored modified ") +
                                  av::Utf8FromWide(current));
            GuardEvent(std::string(missing ? "Restored deleted protected binary: " : "Restored modified protected binary: ") +
                           av::Utf8FromWide(current), av::Utf8FromWide(current));
        } else {
            ::DeleteFileW(tmp.c_str());
        }
    }
}

void GuardLoop() {
    av::EnablePrivilege(SE_DEBUG_NAME);
    bool procProtected = av::HardenProcessDacl(::GetCurrentProcess());
    av::LogI("Guard", std::string("Guard started (service=") + (g_serviceMode ? "yes" : "no") +
                          ", process_dacl=" + (procProtected ? "hardened" : "failed") + ")");
    WriteHeartbeat();
    auto lastProtect = std::chrono::steady_clock::time_point{};
    auto lastEnsure = std::chrono::steady_clock::time_point{};
    while (::WaitForSingleObject(g_stopEvent, 250) == WAIT_TIMEOUT) {
        if (av::IsMaintenanceMode()) {
            av::LogI("Guard", "Maintenance flag detected; guard yields for install/upgrade/uninstall");
            return;
        }
        auto now = std::chrono::steady_clock::now();
        WriteHeartbeat();
        // 每 30 秒重申一次文件 ACL，防止管理员或恶意程序改写安装目录/隔离区权限。
        if (now - lastProtect > std::chrono::seconds(30)) {
            av::ProtectDirectoryTree(av::ExeDir(), false);
            av::ProtectDirectoryTree(BackupDir(), true);
            av::ProtectDirectoryTree(av::ProgramDataDir() + L"\\Quarantine", true);
            lastProtect = now;
        }
        if (now - lastEnsure > std::chrono::milliseconds(900)) {
            EnsureBinaryIntegrity(MainExePath(), BackupDir() + L"\\StarlingsEndpointSecuritySvc.exe", true);
            EnsureBinaryIntegrity(GuardExePath(), BackupDir() + L"\\" + av::kGuardExeName, false);
            // 主服务：被停止/禁用/删除/改路径时恢复并重新启动。
            EnsureService(kMainSvcName, kMainDisplay, L"\"" + MainExePath() + L"\"", true);
            // 守护服务本身：确保配置为自动启动，防止被 sc config disabled 后重启失效。
            EnsureService(av::kGuardServiceName, kGuardDisplay, L"\"" + GuardExePath() + L"\" --service", false);
            lastEnsure = now;
        }
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_serviceMode = true;
    g_statusHandle = ::RegisterServiceCtrlHandlerExW(av::kGuardServiceName, HandlerEx, nullptr);
    if (!g_statusHandle) return;
    SetSvcState(SERVICE_START_PENDING);
    // 服务模式与进程模式共用单实例互斥，避免同时存在两个守护实例。
    av::ScopedHandle mutex(::CreateMutexW(nullptr, TRUE, L"Global\\StarlingsEndpointSecurityGuard_SingleInstance"));
    if (mutex && ::GetLastError() == ERROR_ALREADY_EXISTS) {
        av::LogW("Guard", "Another guard instance is already running; service instance exits");
        SetSvcState(SERVICE_STOPPED);
        return;
    }
    g_stopEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) {
        SetSvcState(SERVICE_STOPPED);
        return;
    }
    SetSvcState(SERVICE_RUNNING);
    GuardLoop();
    SetSvcState(SERVICE_STOPPED);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    av::Log::Init();
    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    bool serviceArg = false;
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--service") == 0) serviceArg = true;
    }
    if (argv) ::LocalFree(argv);

    if (serviceArg) {
        SERVICE_TABLE_ENTRYW table[] = {
            { const_cast<LPWSTR>(av::kGuardServiceName), ServiceMain },
            { nullptr, nullptr }
        };
        if (!::StartServiceCtrlDispatcherW(table)) {
            av::LogE("Guard", "StartServiceCtrlDispatcherW failed: " + av::LastErrorString(::GetLastError()));
            return 1;
        }
        return 0;
    }

    // 进程模式：由主服务在守护服务缺失时拉起，单实例互斥。
    av::ScopedHandle mutex(::CreateMutexW(nullptr, TRUE, L"Global\\StarlingsEndpointSecurityGuard_SingleInstance"));
    if (mutex && ::GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    g_stopEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) return 1;
    GuardLoop();
    return 0;
}
