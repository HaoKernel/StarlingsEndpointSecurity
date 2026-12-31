#include "av_selfprotect.h"
#include "av_heuristic.h"
#include "av_ipc.h"

#include <psapi.h>
#include <tlhelp32.h>
#include <aclapi.h>
#include <accctrl.h>
#include <sddl.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <vector>

namespace av {

namespace {

const wchar_t* kSvcKey = L"SYSTEM\\CurrentControlSet\\Services\\StarlingsEndpointSecuritySvc";
const wchar_t* kGuardKey = L"SYSTEM\\CurrentControlSet\\Services\\StarlingsEndpointSecurityGuard";
const wchar_t* kIfeoKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\";
const wchar_t* kWinlogonKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
const wchar_t* kDefenderPolicyKey = L"SOFTWARE\\Policies\\Microsoft\\Windows Defender";

struct SidSet {
    PSID system = nullptr;
    PSID admins = nullptr;
    PSID world = nullptr;
    ~SidSet() {
        if (system) ::FreeSid(system);
        if (admins) ::FreeSid(admins);
        if (world) ::FreeSid(world);
    }
};

bool InitSids(SidSet& s) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY wd = SECURITY_WORLD_SID_AUTHORITY;
    if (!::AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &s.system)) return false;
    if (!::AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                    0, 0, 0, 0, 0, 0, &s.admins)) return false;
    if (!::AllocateAndInitializeSid(&wd, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &s.world)) return false;
    return true;
}

void SetTrustee(TRUSTEE_W& t, PSID sid) {
    t.pMultipleTrustee = nullptr;
    t.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
    t.TrusteeForm = TRUSTEE_IS_SID;
    t.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    t.ptstrName = reinterpret_cast<LPWSTR>(sid);
}

// 构建受保护 DACL：SYSTEM 完全控制；非 systemOnly 时管理员与所有人仅查询/读取/执行。
bool BuildDacl(const SidSet& sids, bool systemOnly, bool processRights, PACL* outAcl) {
    std::vector<EXPLICIT_ACCESS_W> ea;
    EXPLICIT_ACCESS_W sys = {};
    sys.grfAccessPermissions = processRights ? PROCESS_ALL_ACCESS : GENERIC_ALL;
    sys.grfAccessMode = SET_ACCESS;
    sys.grfInheritance = processRights ? NO_INHERITANCE : SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    SetTrustee(sys.Trustee, sids.system);
    ea.push_back(sys);
    if (!systemOnly) {
        EXPLICIT_ACCESS_W admins = {};
        admins.grfAccessPermissions = processRights
            ? (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL)
            : (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | READ_CONTROL | SYNCHRONIZE);
        admins.grfAccessMode = SET_ACCESS;
        admins.grfInheritance = processRights ? NO_INHERITANCE : SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        SetTrustee(admins.Trustee, sids.admins);
        ea.push_back(admins);

        EXPLICIT_ACCESS_W world = admins;
        SetTrustee(world.Trustee, sids.world);
        ea.push_back(world);
    }
    return ::SetEntriesInAclW(static_cast<ULONG>(ea.size()), ea.data(), nullptr, outAcl) == ERROR_SUCCESS;
}

std::string LowerAscii(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

std::wstring LowerWide(std::wstring s) {
    for (auto& c : s) c = static_cast<wchar_t>(::towlower(c));
    return s;
}

std::string ValueToUtf8(const BYTE* data, DWORD size, DWORD type) {
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        if (!data || size < sizeof(wchar_t)) return {};
        std::wstring w(reinterpret_cast<const wchar_t*>(data), size / sizeof(wchar_t));
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        return Utf8FromWide(w);
    }
    if (type == REG_DWORD && data && size >= 4) {
        DWORD v = 0;
        std::memcpy(&v, data, 4);
        return std::to_string(v);
    }
    return {};
}

bool ReadRegValue(HKEY root, const std::wstring& subkey, const std::wstring& name, DWORD& type, std::string& data) {
    HKEY h = nullptr;
    if (::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    DWORD t = 0, sz = 0;
    LONG rc = ::RegQueryValueExW(h, name.c_str(), nullptr, &t, nullptr, &sz);
    if (rc != ERROR_SUCCESS) { ::RegCloseKey(h); return false; }
    std::vector<BYTE> buf(sz > 0 ? sz : 1, 0);
    rc = ::RegQueryValueExW(h, name.c_str(), nullptr, &t, buf.data(), &sz);
    ::RegCloseKey(h);
    if (rc != ERROR_SUCCESS) return false;
    if (t != REG_SZ && t != REG_EXPAND_SZ && t != REG_DWORD) return false;
    type = t;
    data = ValueToUtf8(buf.data(), sz, t);
    return true;
}

std::vector<std::pair<std::wstring, std::pair<DWORD, std::string>>> EnumRegValues(HKEY root, const std::wstring& subkey) {
    std::vector<std::pair<std::wstring, std::pair<DWORD, std::string>>> out;
    HKEY h = nullptr;
    if (::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return out;
    for (DWORD idx = 0; idx < 4096; ++idx) {
        wchar_t name[1024] = {};
        DWORD nameLen = 1024;
        DWORD type = 0;
        BYTE data[16384] = {};
        DWORD dataLen = sizeof(data);
        // 单次调用直接取回名称与数据，避免两次调用间 nameLen 被改写导致 ERROR_MORE_DATA。
        LONG rc = ::RegEnumValueW(h, idx, name, &nameLen, nullptr, &type, data, &dataLen);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_MORE_DATA) {
            // 超大值只记录名称，数据视为空串，避免整条启动项被漏检。
            out.push_back({ std::wstring(name, nameLen), { type, std::string() } });
            continue;
        }
        if (rc != ERROR_SUCCESS) continue;
        if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_DWORD) continue;
        out.push_back({ std::wstring(name, nameLen), { type, ValueToUtf8(data, dataLen, type) } });
    }
    ::RegCloseKey(h);
    return out;
}

std::wstring ExeNameFromPath(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return LowerWide(pos == std::wstring::npos ? path : path.substr(pos + 1));
}

} // namespace

// ---------------------------------------------------------------------------
// 基础 API
// ---------------------------------------------------------------------------
bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid = {};
    bool ok = false;
    if (::LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = ::AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE &&
             ::GetLastError() == ERROR_SUCCESS;
    }
    ::CloseHandle(token);
    return ok;
}

bool HardenProcessDacl(HANDLE process) {
    if (!process) return false;
    SidSet sids;
    if (!InitSids(sids)) return false;
    PACL acl = nullptr;
    if (!BuildDacl(sids, false, true, &acl)) return false;
    DWORD rc = ::SetSecurityInfo(process, SE_KERNEL_OBJECT,
                                 DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                 nullptr, nullptr, acl, nullptr);
    ::LocalFree(acl);
    if (rc != ERROR_SUCCESS) {
        LogW("SelfProtect", "SetSecurityInfo(process) failed: " + LastErrorString(rc));
        return false;
    }
    return true;
}

bool ProtectDirectoryTree(const std::wstring& root, bool systemOnly) {
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) return false;
    SidSet sids;
    if (!InitSids(sids)) return false;
    PACL acl = nullptr;
    if (!BuildDacl(sids, systemOnly, false, &acl)) return false;

    // 先收集全部子路径，从最深层向上设置，最后锁根目录，避免先锁根后无法遍历子项。
    std::vector<std::wstring> paths;
    paths.push_back(root);
    if (std::filesystem::is_directory(root, ec)) {
        for (auto it = std::filesystem::recursive_directory_iterator(
                 root, std::filesystem::directory_options::skip_permission_denied, ec);
             !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
            paths.push_back(it->path().wstring());
            if (paths.size() >= 5000) break;
        }
    }
    bool rootOk = false;
    for (auto it = paths.rbegin(); it != paths.rend(); ++it) {
        DWORD flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        // 尝试把所有者设为 SYSTEM（需要 SeRestorePrivilege，服务/守护进程为 SYSTEM 时可成功）。
        DWORD rc = ::SetNamedSecurityInfoW(const_cast<LPWSTR>(it->c_str()), SE_FILE_OBJECT,
                                           flags | OWNER_SECURITY_INFORMATION,
                                           sids.system, nullptr, acl, nullptr);
        if (rc != ERROR_SUCCESS) {
            rc = ::SetNamedSecurityInfoW(const_cast<LPWSTR>(it->c_str()), SE_FILE_OBJECT,
                                         flags, nullptr, nullptr, acl, nullptr);
        }
        if (*it == root) rootOk = (rc == ERROR_SUCCESS);
        if (rc != ERROR_SUCCESS) {
            LogW("SelfProtect", "SetNamedSecurityInfoW failed: " + Utf8FromWide(*it) + " - " + LastErrorString(rc));
        }
    }
    ::LocalFree(acl);
    return rootOk;
}

bool UnprotectDirectoryTree(const std::wstring& root) {
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) return true;
    EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    EnablePrivilege(SE_RESTORE_NAME);
    EnablePrivilege(SE_BACKUP_NAME);
    SidSet sids;
    if (!InitSids(sids)) return false;

    // 管理员完全控制 + SYSTEM 完全控制 + 所有人只读，取消保护标志。
    EXPLICIT_ACCESS_W ea[3] = {};
    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    SetTrustee(ea[0].Trustee, sids.system);
    ea[1].grfAccessPermissions = GENERIC_ALL;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    SetTrustee(ea[1].Trustee, sids.admins);
    ea[2].grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | READ_CONTROL | SYNCHRONIZE;
    ea[2].grfAccessMode = SET_ACCESS;
    ea[2].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    SetTrustee(ea[2].Trustee, sids.world);
    PACL acl = nullptr;
    if (::SetEntriesInAclW(3, ea, nullptr, &acl) != ERROR_SUCCESS) return false;

    std::function<bool(const std::wstring&, bool)> fix = [&](const std::wstring& p, bool isRoot) -> bool {
        // 先接管所有者，再写入宽松 DACL，从而获得遍历子目录的权限。
        DWORD ownRc = ::SetNamedSecurityInfoW(const_cast<LPWSTR>(p.c_str()), SE_FILE_OBJECT,
                                              OWNER_SECURITY_INFORMATION, sids.admins, nullptr, nullptr, nullptr);
        DWORD rc = ::SetNamedSecurityInfoW(const_cast<LPWSTR>(p.c_str()), SE_FILE_OBJECT,
                                           DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
        bool ok = (rc == ERROR_SUCCESS) || isRoot;
        std::error_code dirEc;
        if (std::filesystem::is_directory(p, dirEc)) {
            for (auto it = std::filesystem::directory_iterator(
                     p, std::filesystem::directory_options::skip_permission_denied, dirEc);
                 !dirEc && it != std::filesystem::directory_iterator(); it.increment(dirEc)) {
                ok = fix(it->path().wstring(), false) && ok;
            }
        }
        if (rc != ERROR_SUCCESS) {
            LogW("SelfProtect", "Unprotect failed: " + Utf8FromWide(p) + " - " + LastErrorString(rc) +
                                    " owner_rc=" + LastErrorString(ownRc));
        }
        return ok;
    };
    bool ok = fix(root, true);
    ::LocalFree(acl);
    return ok;
}

std::wstring MaintenanceFlagPath() { return ProgramDataDir() + L"\\maintenance.flag"; }

bool IsMaintenanceMode() {
    DWORD attrs = ::GetFileAttributesW(MaintenanceFlagPath().c_str());
    return attrs != INVALID_FILE_ATTRIBUTES;
}

void SetMaintenanceMode(bool enabled) {
    if (enabled) {
        ::CreateDirectoryW(ProgramDataDir().c_str(), nullptr);
        ScopedHandle h(::CreateFileW(MaintenanceFlagPath().c_str(), GENERIC_WRITE, 0, nullptr,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    } else {
        ::DeleteFileW(MaintenanceFlagPath().c_str());
    }
}

std::wstring GuardHeartbeatPath() { return ProgramDataDir() + L"\\Guard\\heartbeat.txt"; }

bool IsGuardProcessRunning() {
    ScopedHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return false;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    std::wstring target = LowerWide(kGuardExeName);
    if (::Process32FirstW(snap.get(), &pe)) {
        do {
            if (LowerWide(pe.szExeFile) == target) return true;
        } while (::Process32NextW(snap.get(), &pe));
    }
    return false;
}

bool InstallGuardService(const std::wstring& guardExePath) {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    std::wstring binPath = L"\"" + guardExePath + L"\" --service";
    SC_HANDLE svc = ::CreateServiceW(
        scm, kGuardServiceName, L"群星终端安全守护服务 (StarlingsEndpointSecurity Guard)",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc && ::GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = ::OpenServiceW(scm, kGuardServiceName, SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS);
        if (svc) {
            ::ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                   binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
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
        if (!::QueryServiceStatus(svc, &st) || st.dwCurrentState != SERVICE_RUNNING) {
            ::StartServiceW(svc, 0, nullptr);
        }
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return ok;
}

bool RemoveGuardService() {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = ::OpenServiceW(scm, kGuardServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) { ::CloseServiceHandle(scm); return false; }
    SERVICE_STATUS st = {};
    if (::QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ::ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 20 && st.dwCurrentState != SERVICE_STOPPED; ++i) {
            ::Sleep(150);
            ::QueryServiceStatus(svc, &st);
        }
    }
    bool ok = ::DeleteService(svc) != FALSE;
    ::CloseServiceHandle(svc);
    ::CloseServiceHandle(scm);
    return ok;
}

Json SelfProtectStatus::ToJson() const {
    Json j = Json::Object();
    j["enabled"] = Json::Bool(enabled);
    j["strict"] = Json::Bool(strict);
    j["process_protected"] = Json::Bool(processProtected);
    j["file_protected"] = Json::Bool(fileProtected);
    j["guard_running"] = Json::Bool(guardRunning);
    j["registry_monitor"] = Json::Bool(registryMonitor);
    j["debugger_monitor"] = Json::Bool(debuggerMonitor);
    j["tamper_events"] = Json::Number(static_cast<double>(tamperEvents));
    j["registry_events"] = Json::Number(static_cast<double>(registryEvents));
    j["guard_heartbeat_age_sec"] = Json::Number(guardHeartbeatAgeSec);
    j["mode"] = Json::String(mode);
    j["last_event"] = Json::String(lastEvent);
    return j;
}

// ---------------------------------------------------------------------------
// SelfProtection
// ---------------------------------------------------------------------------
SelfProtection::SelfProtection(EventBus& bus, bool consoleMode)
    : bus_(bus), consoleMode_(consoleMode), installDir_(ExeDir()),
      backupDir_(ProgramDataDir() + L"\\Backup") {}

SelfProtection::~SelfProtection() { Stop(); }

bool SelfProtection::Start(bool consoleMode) {
    if (running_.exchange(true)) return true;
    consoleMode_ = consoleMode;
    {
        std::lock_guard<std::mutex> lock(mu_);
        status_.enabled = true;
        status_.strict = true;
        status_.mode = consoleMode_ ? "console-dev" : "service";
        status_.processProtected = false;
        status_.fileProtected = false;
    }
    if (!consoleMode_) {
        // 仅正式服务模式收紧 ACL 并启动守护；--console 开发模式保持可调试。
        bool procOk = HardenProcessDacl(::GetCurrentProcess());
        bool dirOk = ProtectDirectoryTree(installDir_, false);
        bool qOk = ProtectDirectoryTree(ProgramDataDir() + L"\\Quarantine", true);
        bool bOk = ProtectDirectoryTree(backupDir_, true);
        {
            std::lock_guard<std::mutex> lock(mu_);
            status_.processProtected = procOk;
            status_.fileProtected = dirOk && qOk;
        }
        LogI("SelfProtect", std::string("Strict self-protection enabled: process=") + (procOk ? "yes" : "no") +
                                " install_dir=" + (dirOk ? "yes" : "no") + " quarantine=" + (qOk ? "yes" : "no") +
                                " backup=" + (bOk ? "yes" : "no"));
    } else {
        LogI("SelfProtect", "Console dev mode: ACL hardening and guard process are skipped; registry/debugger monitors active");
    }
    RefreshRegistryTargets();
    SnapshotRegistry();
    SnapshotStartup();
    LogI("SelfProtect", "Monitor targets: registry=" + std::to_string(regTargets_.size()) +
                            " startup_dirs=" + std::to_string(startupDirs_.size()));
    {
        size_t hku = 0;
        for (const auto& kv : regBaseline_) {
            if (kv.first.rfind("HKU\\", 0) == 0) ++hku;
        }
        LogI("SelfProtect", "Registry baseline entries=" + std::to_string(regBaseline_.size()) +
                                " hku=" + std::to_string(hku));
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        status_.registryMonitor = true;
        status_.debuggerMonitor = true;
    }
    thread_ = std::thread([this] { MonitorLoop(); });
    return true;
}

void SelfProtection::Stop() {
    if (!running_.exchange(false)) return;
    if (thread_.joinable()) thread_.join();
    LogI("SelfProtect", "Self-protection monitor stopped");
}

void SelfProtection::Publish(const std::string& level, const std::string& message, const std::string& path) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (level == "high" || level == "critical") ++status_.tamperEvents;
        else ++status_.registryEvents;
        status_.lastEvent = message;
    }
    EventRecord ev;
    ev.type = "selfprotect";
    ev.level = level;
    ev.message = message;
    ev.path = path;
    bus_.Publish(ev);
    LogW("SelfProtect", message);
}

void SelfProtection::RecordGuardEvent(const std::string& level, const std::string& message, const std::string& path) {
    Publish(level.empty() ? "high" : level, "[Guard] " + message, path);
}

SelfProtectStatus SelfProtection::Status() const {
    SelfProtectStatus st;
    {
        std::lock_guard<std::mutex> lock(mu_);
        st = status_;
    }
    st.guardRunning = IsGuardProcessRunning();
    // 读取守护进程心跳文件时间，判断其是否仍在活跃轮询。
    std::error_code ec;
    auto ft = std::filesystem::last_write_time(GuardHeartbeatPath(), ec);
    if (!ec) {
        auto now = std::filesystem::file_time_type::clock::now();
        auto age = std::chrono::duration_cast<std::chrono::seconds>(now - ft).count();
        st.guardHeartbeatAgeSec = static_cast<int>(age);
        if (age > 10) st.guardRunning = false;
    } else {
        st.guardHeartbeatAgeSec = -1;
    }
    if (consoleMode_) {
        st.guardRunning = false;
        st.guardHeartbeatAgeSec = -1;
    }
    return st;
}

void SelfProtection::RefreshRegistryTargets() {
    regTargets_.clear();
    auto addRun = [&](HKEY root, const std::wstring& sub, const std::string& label) {
        RegTarget t;
        t.root = root;
        t.subkey = sub;
        t.label = label;
        t.isRun = true;
        regTargets_.push_back(t);
    };
    addRun(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\Run");
    addRun(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM\\RunOnce");
    addRun(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\WOW64\\Run");
    addRun(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM\\WOW64\\RunOnce");
    addRun(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", "HKLM\\Policies\\Run");
    // 枚举所有已加载用户配置单元（HKU\<SID>），覆盖各登录用户的 Run/RunOnce。
    HKEY hUsers = nullptr;
    if (::RegOpenKeyExW(HKEY_USERS, L"", 0, KEY_READ, &hUsers) == ERROR_SUCCESS) {
        for (DWORD i = 0; i < 128; ++i) {
            wchar_t sid[256] = {};
            DWORD len = 256;
            if (::RegEnumKeyExW(hUsers, i, sid, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring s(sid);
            std::string label = "HKU\\" + Utf8FromWide(s);
            addRun(HKEY_USERS, s + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", label + "\\Run");
            addRun(HKEY_USERS, s + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", label + "\\RunOnce");
            addRun(HKEY_USERS, s + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", label + "\\Policies\\Run");
        }
        ::RegCloseKey(hUsers);
    }
    auto addFiltered = [&](HKEY root, const std::wstring& sub, const std::wstring& value,
                           const std::string& label, bool winlogon, bool ownSvc, bool ifeo, bool defender) {
        RegTarget t;
        t.root = root;
        t.subkey = sub;
        t.label = label;
        t.valueFilter = value;
        t.isWinlogon = winlogon;
        t.isOwnService = ownSvc;
        t.isIfeo = ifeo;
        t.isDefender = defender;
        regTargets_.push_back(t);
    };
    addFiltered(HKEY_LOCAL_MACHINE, kWinlogonKey, L"Shell", "Winlogon", true, false, false, false);
    addFiltered(HKEY_LOCAL_MACHINE, kWinlogonKey, L"Userinit", "Winlogon", true, false, false, false);
    for (const wchar_t* exe : { L"starlingsendpointsecurity.exe", L"starlingsendpointsecuritysvc.exe",
                                L"starlingsendpointsecurityguard.exe", L"starlingsendpointsecuritysetup.exe" }) {
        addFiltered(HKEY_LOCAL_MACHINE, std::wstring(kIfeoKey) + exe, L"Debugger", "IFEO", false, false, true, false);
    }
    auto addServiceValues = [&](const wchar_t* key, const std::string& label) {
        for (const wchar_t* v : { L"ImagePath", L"Start", L"Type", L"ObjectName" }) {
            addFiltered(HKEY_LOCAL_MACHINE, key, v, label, false, true, false, false);
        }
    };
    addServiceValues(kSvcKey, "Svc");
    addServiceValues(kGuardKey, "Guard");
    addFiltered(HKEY_LOCAL_MACHINE, kDefenderPolicyKey, L"DisableAntiSpyware", "DefenderPolicy", false, false, false, true);
    addFiltered(HKEY_LOCAL_MACHINE, kDefenderPolicyKey, L"DisableRealtimeMonitoring", "DefenderPolicy", false, false, false, true);

    // 启动目录：公共启动 + 每个用户的 Roaming 启动目录。
    startupDirs_.clear();
    wchar_t pd[MAX_PATH] = {};
    if (::GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH)) {
        startupDirs_.push_back(std::wstring(pd) + L"\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp");
    }
    HKEY hProfiles = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                        0, KEY_READ | KEY_WOW64_64KEY, &hProfiles) == ERROR_SUCCESS) {
        for (DWORD i = 0; i < 128; ++i) {
            wchar_t sub[256] = {};
            DWORD len = 256;
            if (::RegEnumKeyExW(hProfiles, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            DWORD type = 0;
            std::string profile;
            if (ReadRegValue(HKEY_LOCAL_MACHINE, std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\") + sub,
                             L"ProfileImagePath", type, profile)) {
                startupDirs_.push_back(WideFromUtf8(profile) +
                                       L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp");
            }
        }
        ::RegCloseKey(hProfiles);
    }
}

void SelfProtection::SnapshotRegistry() {
    std::lock_guard<std::mutex> lock(mu_);
    regBaseline_.clear();
    for (const auto& t : regTargets_) {
        if (!t.valueFilter.empty()) {
            DWORD type = 0;
            std::string data;
            if (ReadRegValue(t.root, t.subkey, t.valueFilter, type, data)) {
                regBaseline_[t.label + "|" + Utf8FromWide(t.valueFilter)] = { type, data };
            }
        } else {
            for (const auto& kv : EnumRegValues(t.root, t.subkey)) {
                regBaseline_[t.label + "|" + Utf8FromWide(kv.first)] = { kv.second.first, kv.second.second };
            }
        }
    }
}

bool SelfProtection::RestoreServiceKey(const RegTarget& target, const std::wstring& valueName, const RegValue& value) {
    HKEY h = nullptr;
    if (::RegCreateKeyExW(target.root, target.subkey.c_str(), 0, nullptr, 0,
                          KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &h, nullptr) != ERROR_SUCCESS) return false;
    LONG rc = ERROR_INVALID_PARAMETER;
    if (value.type == REG_DWORD) {
        DWORD dw = static_cast<DWORD>(std::strtoul(value.data.c_str(), nullptr, 10));
        rc = ::RegSetValueExW(h, valueName.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dw), sizeof(dw));
    } else if (value.type == REG_SZ || value.type == REG_EXPAND_SZ) {
        std::wstring w = WideFromUtf8(value.data);
        rc = ::RegSetValueExW(h, valueName.c_str(), 0, value.type, reinterpret_cast<const BYTE*>(w.c_str()),
                              static_cast<DWORD>((w.size() + 1) * sizeof(wchar_t)));
    }
    ::RegCloseKey(h);
    return rc == ERROR_SUCCESS;
}

void SelfProtection::CheckRegistry() {
    for (const auto& t : regTargets_) {
        std::vector<std::pair<std::wstring, std::pair<DWORD, std::string>>> current;
        if (!t.valueFilter.empty()) {
            DWORD type = 0;
            std::string data;
            if (ReadRegValue(t.root, t.subkey, t.valueFilter, type, data)) {
                current.push_back({ t.valueFilter, { type, data } });
            }
        } else {
            current = EnumRegValues(t.root, t.subkey);
        }
        std::set<std::wstring> seen;
        std::vector<std::string> eraseKeys;
        for (const auto& kv : current) {
            const std::wstring& name = kv.first;
            const DWORD type = kv.second.first;
            const std::string& data = kv.second.second;
            seen.insert(name);
            std::string key = t.label + "|" + Utf8FromWide(name);
            // regBaseline_ 仅由本监控线程读写，无需持锁；Publish 内部自行加锁。
            auto it = regBaseline_.find(key);
            bool isNew = (it == regBaseline_.end());
            bool changed = !isNew && (it->second.type != type || it->second.data != data);
            if (!isNew && !changed) continue;
            if (t.isOwnService || t.isWinlogon) {
                if (!isNew) {
                    bool ok = RestoreServiceKey(t, name, it->second);
                    Publish("high", "Restored tampered registry value " + key + (ok ? "" : " (restore failed)"));
                }
                continue;
            }
            if (t.isIfeo) {
                ::RegDeleteKeyValueW(t.root, t.subkey.c_str(), name.c_str());
                Publish("high", "Removed IFEO debugger hijack for " + Utf8FromWide(t.subkey) + " = " + data);
                continue;
            }
            if (t.isDefender) {
                bool disabled = (data != "0" && !data.empty());
                if (disabled) Publish("high", "Defender policy tamper detected: " + Utf8FromWide(name) + "=" + data);
                // 记录到基线，避免同一策略值每秒重复告警。
                regBaseline_[key] = { type, data };
                continue;
            }
            if (t.isRun) {
                HeuristicResult hr = HeuristicEngine::EvaluateCommandLine("", data, "");
                if (hr.verdict == "malicious") {
                    ::RegDeleteKeyValueW(t.root, t.subkey.c_str(), name.c_str());
                    if (!isNew) eraseKeys.push_back(key);
                    Publish("high", "Removed malicious autostart " + key + " score=" + std::to_string(hr.score) +
                                        " (" + hr.summary + ") cmd=" + data);
                } else {
                    Publish("medium", "Autostart changed " + key + " heuristic=" + hr.verdict + " score=" +
                                          std::to_string(hr.score) + " cmd=" + data);
                    // 非恶意新值纳入基线，只上报一次。
                    regBaseline_[key] = { type, data };
                }
                continue;
            }
        }
        for (const auto& k : eraseKeys) regBaseline_.erase(k);
        // 检查基线中被删除的值：仅针对当前监控目标（过滤值或整个 Run 键），
        // 避免同标签的多个过滤目标互相把对方的值误判为“被删除”。
        if (!t.valueFilter.empty()) {
            std::string key = t.label + "|" + Utf8FromWide(t.valueFilter);
            auto it = regBaseline_.find(key);
            if (it != regBaseline_.end() && seen.count(t.valueFilter) == 0) {
                if (t.isOwnService || t.isWinlogon) {
                    bool ok = RestoreServiceKey(t, t.valueFilter, it->second);
                    Publish("high", "Restored deleted registry value " + key + (ok ? "" : " (restore failed)"));
                } else if (t.isIfeo) {
                    regBaseline_.erase(it);
                }
            }
        } else {
            std::string prefix = t.label + "|";
            for (auto it = regBaseline_.begin(); it != regBaseline_.end();) {
                if (it->first.rfind(prefix, 0) != 0) { ++it; continue; }
                std::wstring name = WideFromUtf8(it->first.substr(prefix.size()));
                if (seen.count(name)) { ++it; continue; }
                if (t.isRun) {
                    Publish("medium", "Autostart entry removed " + it->first);
                    it = regBaseline_.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }
}

void SelfProtection::SnapshotStartup() {
    std::lock_guard<std::mutex> lock(mu_);
    startupBaseline_.clear();
    for (const auto& dir : startupDirs_) {
        std::error_code ec;
        for (auto it = std::filesystem::directory_iterator(dir, std::filesystem::directory_options::skip_permission_denied, ec);
             !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
            if (it->is_regular_file(ec)) startupBaseline_.insert(LowerWide(it->path().wstring()));
        }
    }
}

void SelfProtection::CheckStartup() {
    HeuristicEngine engine;
    for (const auto& dir : startupDirs_) {
        std::error_code ec;
        std::vector<std::filesystem::path> current;
        for (auto it = std::filesystem::directory_iterator(dir, std::filesystem::directory_options::skip_permission_denied, ec);
             !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
            if (it->is_regular_file(ec)) current.push_back(it->path());
        }
        for (const auto& p : current) {
            std::wstring lower = LowerWide(p.wstring());
            bool known = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                known = startupBaseline_.count(lower) != 0;
            }
            if (known) continue;
            HeuristicResult hr = engine.ScanFile(p.wstring());
            if (hr.verdict == "malicious") {
                ::DeleteFileW(p.wstring().c_str());
                Publish("high", "Removed malicious startup item " + Utf8FromWide(p.filename().wstring()) +
                                    " score=" + std::to_string(hr.score) + " (" + hr.summary + ")",
                        Utf8FromWide(p.wstring()));
            } else if (hr.verdict == "suspicious") {
                Publish("medium", "Suspicious startup item " + Utf8FromWide(p.filename().wstring()) +
                                      " score=" + std::to_string(hr.score) + " (" + hr.summary + ")",
                        Utf8FromWide(p.wstring()));
            } else {
                Publish("low", "New startup item " + Utf8FromWide(p.filename().wstring()), Utf8FromWide(p.wstring()));
            }
            {
                std::lock_guard<std::mutex> lock(mu_);
                startupBaseline_.insert(lower);
            }
        }
    }
}

void SelfProtection::CheckDebuggerAndModules() {
    using PNtQueryInformationProcess = NTSTATUS (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static PNtQueryInformationProcess fn = nullptr;
    if (!fn) {
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        if (ntdll) fn = reinterpret_cast<PNtQueryInformationProcess>(::GetProcAddress(ntdll, "NtQueryInformationProcess"));
    }
    if (fn) {
        ULONG_PTR debugPort = 0;
        NTSTATUS st = fn(::GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), nullptr);
        HANDLE debugObj = nullptr;
        NTSTATUS st2 = fn(::GetCurrentProcess(), 30, &debugObj, sizeof(debugObj), nullptr);
        bool debugged = (st >= 0 && debugPort != 0) || (st2 >= 0 && debugObj != nullptr);
        if (debugged) {
            ++debuggerAlerts_;
            Publish("high", "Debugger attach detected on protected service process");
        }
    }
    // 模块完整性：服务/守护进程只应加载 Windows 系统目录与安装目录内的模块。
    wchar_t winDirBuf[MAX_PATH] = {};
    UINT winLen = ::GetWindowsDirectoryW(winDirBuf, MAX_PATH);
    std::wstring winLower = (winLen > 0 && winLen < MAX_PATH) ? LowerWide(winDirBuf) : L"c:\\windows";
    std::wstring sys32 = winLower + L"\\system32\\";
    std::wstring syswow = winLower + L"\\syswow64\\";
    std::wstring winsxs = winLower + L"\\winsxs\\";
    std::wstring systemApps = winLower + L"\\systemapps\\";
    HMODULE mods[512] = {};
    DWORD needed = 0;
    if (::EnumProcessModules(::GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        size_t count = std::min<size_t>(needed / sizeof(HMODULE), 512);
        std::wstring installLower = LowerWide(installDir_);
        for (size_t i = 0; i < count; ++i) {
            wchar_t path[MAX_PATH] = {};
            if (!::GetModuleFileNameExW(::GetCurrentProcess(), mods[i], path, MAX_PATH)) continue;
            std::wstring lower = LowerWide(path);
            bool allowed = lower.rfind(sys32, 0) == 0 ||
                           lower.rfind(syswow, 0) == 0 ||
                           lower.rfind(winsxs, 0) == 0 ||
                           lower.rfind(systemApps, 0) == 0 ||
                           (!installLower.empty() && lower.rfind(installLower, 0) == 0);
            if (!allowed) {
                // alertedModules_ 仅由本监控线程访问。第三方安全软件的 AMSI 提供程序等
                // 合法外部模块会注入所有进程，这里按“中”级别记录观察结果，不计入高优先级篡改事件。
                if (alertedModules_.insert(lower).second) {
                    Publish("medium", "External module observed in protected process: " + Utf8FromWide(path), Utf8FromWide(path));
                }
            }
        }
    }
}

void SelfProtection::EnsureGuardProcess() {
    if (consoleMode_) return;
    if (IsGuardProcessRunning()) return;
    // 先尝试启动已注册的守护服务；服务不存在时直接以 SYSTEM 身份拉起守护进程。
    bool started = false;
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = ::OpenServiceW(scm, kGuardServiceName, SERVICE_START);
        if (svc) {
            started = ::StartServiceW(svc, 0, nullptr) != FALSE;
            ::CloseServiceHandle(svc);
        }
        ::CloseServiceHandle(scm);
    }
    if (!started) {
        std::wstring guard = installDir_ + kGuardExeName;
        if (::GetFileAttributesW(guard.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::wstring cmd = L"\"" + guard + L"\"";
            STARTUPINFOW si = {};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi = {};
            if (::CreateProcessW(guard.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                                 CREATE_NO_WINDOW, nullptr, installDir_.c_str(), &si, &pi)) {
                ::CloseHandle(pi.hThread);
                ::CloseHandle(pi.hProcess);
                started = true;
            }
        }
    }
    LogW("SelfProtect", std::string("Guard process missing; relaunch ") + (started ? "requested" : "failed"));
}

void SelfProtection::MonitorLoop() {
    auto lastReg = std::chrono::steady_clock::now();
    auto lastStartup = lastReg;
    auto lastDebug = lastReg;
    auto lastGuard = lastReg;
    auto lastRefresh = lastReg;
    while (running_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        if (!running_) break;
        auto now = std::chrono::steady_clock::now();
        if (now - lastRefresh > std::chrono::seconds(30)) {
            RefreshRegistryTargets();
            lastRefresh = now;
        }
        if (now - lastReg > std::chrono::seconds(1)) {
            try { CheckRegistry(); }
            catch (const std::exception& e) { LogW("SelfProtect", std::string("CheckRegistry exception: ") + e.what()); }
            catch (...) { LogW("SelfProtect", "CheckRegistry unknown exception"); }
            lastReg = now;
        }
        if (now - lastStartup > std::chrono::seconds(5)) {
            try { CheckStartup(); }
            catch (const std::exception& e) { LogW("SelfProtect", std::string("CheckStartup exception: ") + e.what()); }
            catch (...) { LogW("SelfProtect", "CheckStartup unknown exception"); }
            lastStartup = now;
        }
        if (now - lastDebug > std::chrono::seconds(3)) {
            try { CheckDebuggerAndModules(); }
            catch (const std::exception& e) { LogW("SelfProtect", std::string("CheckDebugger exception: ") + e.what()); }
            catch (...) { LogW("SelfProtect", "CheckDebugger unknown exception"); }
            lastDebug = now;
        }
        if (!consoleMode_ && now - lastGuard > std::chrono::seconds(3)) {
            try { EnsureGuardProcess(); }
            catch (const std::exception& e) { LogW("SelfProtect", std::string("EnsureGuard exception: ") + e.what()); }
            catch (...) { LogW("SelfProtect", "EnsureGuard unknown exception"); }
            lastGuard = now;
        }
    }
}

} // namespace av
