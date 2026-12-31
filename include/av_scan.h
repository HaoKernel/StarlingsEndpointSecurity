#pragma once

// 扫描流水线：YARA -> ONNX Runtime 行为评分（失败降级纯 YARA）-> 可选沙箱 -> 处置。
// 引擎组合参考 87owo/PYAS 的 PYAS_Engine.py + PYAS_Scanner.py::scan_engine；
// 分层决策参考 MelixLab/XIGUASecurity10x 的 README.md "检测流程"。

#include "av_common.h"
#include "av_heuristic.h"
#include "av_ml.h"
#include "av_quarantine.h"
#include "av_sandbox.h"
#include "av_yara.h"

#include <deque>
#include <map>
#include <mutex>

namespace av {

struct ScanResult {
    std::string path;
    std::string sha256;
    std::string verdict = "clean";   // clean / suspicious / malicious / error
    std::string threat;
    std::string engine;
    std::string message;
    double mlScore = 0.0;
    bool mlUsed = false;
    bool cached = false;             // 命中扫描缓存（未重新执行 YARA/启发/ML）
    std::vector<YaraMatch> yaraMatches;
    // 银狐全链路启发式结果（静态文件启发）
    int heuristicScore = 0;
    std::string heuristicVerdict = "clean";
    std::string heuristicFamily;
    std::string heuristicSummary;
    std::vector<HeuristicSignal> heuristicSignals;
    Json ToJson() const;
};

// 目录扫描统计（供 UI 展示文件数/威胁数/缓存命中数）。
struct DirectoryScanStats {
    size_t files = 0;
    size_t malicious = 0;
    size_t suspicious = 0;
    size_t cached = 0;
};

// 扫描历史条目（环形缓冲，最多保留 kMaxHistory 条）。
struct ScanHistoryEntry {
    std::string timestamp;
    std::string path;
    std::string verdict;
    std::string threat;
    std::string engine;
    int heuristicScore = 0;
    double mlScore = 0.0;
    bool cached = false;
    int durationMs = 0;
    Json ToJson() const;
};

class ScanPipeline {
public:
    ScanPipeline(YaraEngine& yara, BehaviorModel& ml, QuarantineManager& quarantine,
                 JobSandbox& sandbox, EventBus& bus);

    void SetMlThreshold(float threshold) { mlThreshold_ = threshold; }
    void SetSandboxEnabled(bool enabled) { sandboxEnabled_ = enabled; }
    void SetAutoQuarantine(bool enabled) { autoQuarantine_ = enabled; }
    bool SandboxEnabled() const { return sandboxEnabled_; }
    bool AutoQuarantine() const { return autoQuarantine_; }

    ScanResult ScanFile(const std::wstring& path, bool remediate = false);
    DirectoryScanStats ScanDirectory(const std::wstring& dir, bool remediate = false);
    bool Remediate(const ScanResult& result, const std::string& threatLevel = "high");
    // 参考 PYAS_Scanner.py::_retry_virus_delete：删除前终止占用同一镜像的进程。
    static size_t TerminateProcessesByImage(const std::wstring& imagePath);

    std::vector<ScanHistoryEntry> History() const;
    void ClearHistory();
    void ClearCache();
    size_t CacheSize() const;

private:
    bool ShouldSkip(const std::wstring& path) const;
    std::string CacheKey(const std::wstring& path) const;
    void RecordHistory(const ScanResult& r, bool cached, int durationMs);

    YaraEngine& yara_;
    HeuristicEngine heuristic_;
    BehaviorModel& ml_;
    QuarantineManager& quarantine_;
    JobSandbox& sandbox_;
    EventBus& bus_;
    float mlThreshold_ = 0.75f;
    bool sandboxEnabled_ = false;
    bool autoQuarantine_ = false;

    // 扫描结果缓存：路径 + 文件大小 + 最后写入时间 -> 结果，避免重复扫描同一未变化文件。
    struct CacheEntry {
        ScanResult result;
        std::chrono::steady_clock::time_point storedAt;
    };
    mutable std::mutex cacheMu_;
    std::map<std::string, CacheEntry> cache_;
    // 扫描历史：最新记录在前。
    mutable std::mutex historyMu_;
    std::deque<ScanHistoryEntry> history_;
};

} // namespace av
