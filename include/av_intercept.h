#pragma once

// 纯用户态进程启动监控（非破坏性）。
// 机制：WMI Win32_ProcessStartTrace 事件订阅（参考 MelixLab/XIGUASecurity10x
// antivirus-ui/src-tauri/src/process_watcher.rs::ProcessWatcher::start），
// WMI 不可用时回退 Toolhelp32 每 500ms 轮询（参考同文件 run_fallback_polling）。
// 安全整改：不再对第三方新进程调用 NtSuspendProcess 挂起线程，仅做只读文件扫描
// 与事件上报（remediate=false），不终止进程、不自动隔离。

#include "av_common.h"
#include "av_scan.h"

#include <atomic>
#include <set>
#include <thread>
#include <unordered_map>

namespace av {

class ProcessMonitor {
public:
    ProcessMonitor(ScanPipeline& pipeline, EventBus& bus);
    ~ProcessMonitor();
    ProcessMonitor(const ProcessMonitor&) = delete;
    ProcessMonitor& operator=(const ProcessMonitor&) = delete;

    bool Start();
    void Stop();
    void SetEnabled(bool enabled) { enabled_.store(enabled); }
    bool Enabled() const { return enabled_.load(); }
    uint64_t ScannedCount() const { return scanned_.load(); }
    uint64_t BehaviorHits() const { return behaviorHits_.load(); }
    // 因重复镜像/命令行被节流跳过的进程扫描次数。
    uint64_t DedupSkipped() const { return dedupSkipped_.load(); }

private:
    bool WmiEventLoop();
    void PollingLoop();
    void OnNewProcess(uint32_t pid, const std::string& commandLine = "", const std::wstring& parentImage = L"");
    void Worker(uint32_t pid, std::wstring imagePath, std::string commandLine, std::wstring parentImage);
    bool ShouldSkipImage(const std::wstring& path) const;
    // 同一镜像 + 命令行在节流窗口内只扫描一次，返回 true 表示应跳过。
    bool ShouldThrottle(const std::wstring& imagePath, const std::string& commandLine);

    ScanPipeline& pipeline_;
    EventBus& bus_;
    std::atomic<bool> running_{false};
    std::atomic<bool> enabled_{true};
    std::atomic<uint64_t> scanned_{0};
    std::atomic<uint64_t> behaviorHits_{0};
    std::atomic<uint64_t> dedupSkipped_{0};
    std::atomic<int> activeWorkers_{0};
    std::thread mainThread_;
    struct WorkerSlot {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::vector<WorkerSlot> workers_;
    std::mutex workersMu_;
    // 进程扫描去重：key = 小写镜像路径 + "|" + 命令行前缀。
    std::mutex dedupMu_;
    std::unordered_map<std::wstring, std::chrono::steady_clock::time_point> recentWork_;
};

} // namespace av
