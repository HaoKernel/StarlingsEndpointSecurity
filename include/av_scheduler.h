#pragma once

// 定时扫描与可移动介质自动扫描调度器。
// 服务内后台线程轮询：到点执行配置目录集的只读扫描；U 盘等可移动驱动器插入时自动扫描根目录。
// 配置持久化至 %ProgramData%\StarlingsEndpointSecurity\schedule.json。

#include "av_common.h"
#include "av_scan.h"

#include <atomic>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace av {

struct SchedulerConfig {
    bool enabled = false;               // 定时扫描开关
    bool autoScanRemovable = true;      // 可移动驱动器插入自动扫描
    std::wstring timeOfDay = L"12:00";  // HH:MM（24 小时制）
    std::wstring days = L"daily";       // daily / weekdays / sun..sat
    std::vector<std::wstring> targets;  // 扫描目录集

    Json ToJson() const;
    static SchedulerConfig FromJson(const Json& j);
    static SchedulerConfig Default();
    // 校正非法取值：时间格式归一为 HH:MM、days 归入合法集合、目标目录去空。
    void Clamp();
    bool operator==(const SchedulerConfig& o) const;
};

class Scheduler {
public:
    Scheduler(ScanPipeline& pipeline, EventBus& bus);
    ~Scheduler() { Stop(); }

    void Start();
    void Stop();

    SchedulerConfig Config() const;
    // Clamp + 持久化 + 广播变更事件；返回实际生效的配置。
    SchedulerConfig SetConfig(const SchedulerConfig& cfg);

    // 供 status 展示：配置摘要 + 最近一次触发记录。
    Json Status() const;

private:
    void Loop();
    // 执行一轮目录扫描并广播结果事件；label 用于区分触发来源（定时/可移动介质）。
    void RunScan(const std::string& label, const std::vector<std::wstring>& dirs);

    ScanPipeline& pipeline_;
    EventBus& bus_;

    mutable std::mutex mu_;
    SchedulerConfig cfg_;
    std::wstring lastRunDate_;      // 定时扫描最近执行日期（YYYY-MM-DD），当日去重
    std::string lastRunSummary_;    // 最近一次扫描结果摘要
    std::wstring lastRemovable_;    // 最近一次自动扫描的驱动器
    std::set<wchar_t> knownDrives_; // 已登记的可移动驱动器字母

    std::atomic<bool> running_{false};
    std::thread worker_;
};

} // namespace av
