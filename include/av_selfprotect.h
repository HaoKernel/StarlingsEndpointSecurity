#pragma once

// 严格模式自保护（纯用户态，无内核驱动）：
//   1. 进程 DACL：仅 SYSTEM 拥有终止/写入/创建线程等危险权限，管理员仅可查询；
//      任务管理器、taskkill、调试器附加均被拒绝。
//   2. 文件 ACL：安装目录、隔离区、备份区仅 SYSTEM 可写，管理员与普通用户只读。
//   3. 注册表与启动项监控：保护自身服务配置/Winlogon/IFEO，监控 Run/RunOnce/启动目录，
//      对高置信恶意启动项自动删除并告警。
//   4. 调试器与模块监控：周期性检查 ProcessDebugPort/ProcessDebugObjectHandle 与加载模块。
//   5. 守护进程互保：StarlingsEndpointSecurityGuard 监控主服务（停止/禁用/删除/文件篡改
//      自动恢复），主服务在守护进程缺失时重新拉起；卸载/升级通过 maintenance.flag 放行。

#include "av_common.h"

#include <map>
#include <set>
#include <thread>

namespace av {

inline constexpr wchar_t kGuardServiceName[] = L"StarlingsEndpointSecurityGuard";
inline constexpr wchar_t kGuardExeName[] = L"StarlingsEndpointSecurityGuard.exe";

struct SelfProtectStatus {
    bool enabled = false;
    bool strict = true;
    bool processProtected = false;
    bool fileProtected = false;
    bool guardRunning = false;
    bool registryMonitor = false;
    bool debuggerMonitor = false;
    uint64_t tamperEvents = 0;
    uint64_t registryEvents = 0;
    int guardHeartbeatAgeSec = -1;
    std::string mode = "service";          // service / console-dev
    std::string lastEvent;
    Json ToJson() const;
};

// 提权辅助：启用当前进程令牌中的指定特权（如 SeDebugPrivilege/SeTakeOwnershipPrivilege）。
bool EnablePrivilege(const wchar_t* name);

// 将进程 DACL 收紧为：SYSTEM 完全控制；Administrators/Users/Everyone 仅查询与同步。
bool HardenProcessDacl(HANDLE process);

// 递归收紧目录树 ACL。systemOnly=true 时仅 SYSTEM 可访问（隔离区/备份区）。
bool ProtectDirectoryTree(const std::wstring& root, bool systemOnly);

// 解除目录树 ACL 保护并恢复管理员完全控制（卸载/升级时使用；需要管理员令牌）。
bool UnprotectDirectoryTree(const std::wstring& root);

// 维护模式标记：安装/升级/卸载程序写入后，服务与守护进程停止互保并正常退出。
std::wstring MaintenanceFlagPath();
bool IsMaintenanceMode();
void SetMaintenanceMode(bool enabled);

std::wstring GuardHeartbeatPath();
bool IsGuardProcessRunning();
bool InstallGuardService(const std::wstring& guardExePath);
bool RemoveGuardService();

class SelfProtection {
public:
    SelfProtection(EventBus& bus, bool consoleMode);
    ~SelfProtection();
    SelfProtection(const SelfProtection&) = delete;
    SelfProtection& operator=(const SelfProtection&) = delete;

    bool Start(bool consoleMode = false);
    void Stop();
    SelfProtectStatus Status() const;
    void RecordGuardEvent(const std::string& level, const std::string& message, const std::string& path);

private:
    struct RegValue {
        DWORD type = REG_SZ;
        std::string data;
    };
    struct RegTarget {
        HKEY root = nullptr;
        std::wstring subkey;
        std::string label;
        std::wstring valueFilter;   // 仅监控指定值（为空则监控全部值）
        bool isRun = false;
        bool isWinlogon = false;
        bool isOwnService = false;
        bool isIfeo = false;
        bool isDefender = false;
    };

    void MonitorLoop();
    void RefreshRegistryTargets();
    void SnapshotRegistry();
    void CheckRegistry();
    void SnapshotStartup();
    void CheckStartup();
    void CheckDebuggerAndModules();
    void EnsureGuardProcess();
    bool RestoreServiceKey(const RegTarget& target, const std::wstring& valueName, const RegValue& value);
    void Publish(const std::string& level, const std::string& message, const std::string& path = "");

    EventBus& bus_;
    bool consoleMode_ = false;
    std::atomic<bool> running_{false};
    std::thread thread_;
    std::wstring installDir_;
    std::wstring backupDir_;

    mutable std::mutex mu_;
    SelfProtectStatus status_;
    std::vector<RegTarget> regTargets_;
    std::map<std::string, RegValue> regBaseline_;
    std::set<std::wstring> startupBaseline_;
    std::vector<std::wstring> startupDirs_;
    std::set<std::wstring> alertedModules_;
    uint64_t debuggerAlerts_ = 0;
    std::chrono::steady_clock::time_point lastGuardCheck_{};
};

} // namespace av
