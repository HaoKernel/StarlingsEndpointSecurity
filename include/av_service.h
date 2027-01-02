#pragma once

// Windows 服务宿主：SERVICE_AUTO_START + SERVICE_ACCEPT_STOP/SHUTDOWN，
// 以 SYSTEM 权限常驻，负责拦截、扫描、隔离与沙箱；通过命名管道向 UI 提供命令与事件。

#include "av_common.h"
#include "av_intercept.h"
#include "av_ipc.h"
#include "av_ml.h"
#include "av_quarantine.h"
#include "av_sandbox.h"
#include "av_scan.h"
#include "av_scheduler.h"
#include "av_selfprotect.h"
#include "av_update.h"
#include "av_webfilter.h"
#include "av_yara.h"

namespace av {

inline constexpr wchar_t kServiceName[] = L"StarlingsEndpointSecuritySvc";
inline constexpr wchar_t kServiceDisplayName[] = L"StarlingsEndpointSecurity Security Service";

bool InstallService(const std::wstring& exePath);
bool UninstallService();
bool IsServiceRunning();

class ServiceApp {
public:
    ServiceApp();
    ~ServiceApp();

    // 返回进程退出码；支持 --install / --uninstall / --console / 服务模式。
    int Run(int argc, wchar_t** argv);
    void Stop();

private:
    void ServiceMain(DWORD argc, LPWSTR* argv);
    void HandlerEx(DWORD controlCode);
    void Initialize();
    void Shutdown();
    Json HandleCommand(const Json& request);

    static void WINAPI StaticServiceMain(DWORD argc, LPWSTR* argv);
    static DWORD WINAPI StaticHandlerEx(DWORD code, DWORD /*eventType*/,
                                        LPVOID /*context*/, LPVOID /*statusHandle*/);
    static BOOL WINAPI StaticConsoleHandler(DWORD ctrlType);

    SERVICE_STATUS_HANDLE statusHandle_ = nullptr;
    SERVICE_STATUS status_ = {};
    std::atomic<bool> initialized_{false};
    std::atomic<bool> stopping_{false};
    std::chrono::steady_clock::time_point startTime_;

    EventBus bus_;
    IpcServer ipc_;
    YaraRuntime yaraRuntime_;
    YaraEngine yara_;
    BehaviorModel ml_;
    QuarantineManager quarantine_;
    JobSandbox sandbox_;
    ScanPipeline pipeline_;
    ProcessMonitor monitor_;
    WebFilterManager webfilter_;
    UpdateChecker updater_;
    SelfProtection selfprotect_;
    Scheduler scheduler_;
    bool consoleMode_ = false;
};

} // namespace av
