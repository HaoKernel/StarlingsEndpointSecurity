#include "av_scan.h"

#include <algorithm>
#include <filesystem>
#include <tlhelp32.h>

namespace av {

namespace {
// 扫描缓存：同一文件 5 分钟内未变化则复用结果，最多保留 512 条。
constexpr int kCacheTtlSec = 300;
constexpr size_t kCacheMaxEntries = 512;
// 扫描历史最多保留条数。
constexpr size_t kMaxHistory = 200;
} // namespace

Json ScanResult::ToJson() const {
    Json j = Json::Object();
    j["path"] = Json::String(path);
    j["sha256"] = Json::String(sha256);
    j["verdict"] = Json::String(verdict);
    j["threat"] = Json::String(threat);
    j["engine"] = Json::String(engine);
    j["message"] = Json::String(message);
    j["ml_score"] = Json::Number(mlScore);
    j["ml_used"] = Json::Bool(mlUsed);
    j["cached"] = Json::Bool(cached);
    Json arr = Json::Array();
    for (const auto& m : yaraMatches) arr.push(Json::String(m.identifier));
    j["yara_matches"] = std::move(arr);
    // 启发式评分与命中信号，供 UI 展示“为什么判定为银狐/可疑”
    j["heuristic_score"] = Json::Number(heuristicScore);
    j["heuristic_verdict"] = Json::String(heuristicVerdict);
    j["heuristic_family"] = Json::String(heuristicFamily);
    j["heuristic_summary"] = Json::String(heuristicSummary);
    Json hsig = Json::Array();
    for (const auto& s : heuristicSignals) {
        Json o = Json::Object();
        o["id"] = Json::String(s.id);
        o["desc"] = Json::String(s.desc);
        o["weight"] = Json::Number(s.weight);
        hsig.push(std::move(o));
    }
    j["heuristic_signals"] = std::move(hsig);
    return j;
}

Json ScanHistoryEntry::ToJson() const {
    Json j = Json::Object();
    j["timestamp"] = Json::String(timestamp);
    j["path"] = Json::String(path);
    j["verdict"] = Json::String(verdict);
    j["threat"] = Json::String(threat);
    j["engine"] = Json::String(engine);
    j["heuristic_score"] = Json::Number(heuristicScore);
    j["ml_score"] = Json::Number(mlScore);
    j["cached"] = Json::Bool(cached);
    j["duration_ms"] = Json::Number(durationMs);
    return j;
}

ScanPipeline::ScanPipeline(YaraEngine& yara, BehaviorModel& ml, QuarantineManager& q,
                           JobSandbox& sb, EventBus& bus)
    : yara_(yara), ml_(ml), quarantine_(q), sandbox_(sb), bus_(bus) {}

bool ScanPipeline::ShouldSkip(const std::wstring& path) const {
    std::wstring lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
    std::wstring qdir = quarantine_.Dir();
    std::transform(qdir.begin(), qdir.end(), qdir.begin(), ::towlower);
    if (!qdir.empty() && lower.rfind(qdir, 0) == 0) return true;
    if (lower.find(L"\\starlingsendpointsecurity\\logs\\") != std::wstring::npos) return true;
    if (lower.find(L"\\starlingsendpointsecurity\\quarantine\\") != std::wstring::npos) return true;
    return false;
}

std::string ScanPipeline::CacheKey(const std::wstring& path) const {
    std::error_code ec;
    auto size = std::filesystem::file_size(path, ec);
    if (ec) return {};
    auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) return {};
    std::wstring lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
    return Utf8FromWide(lower) + "|" + std::to_string(size) + "|" +
           std::to_string(mtime.time_since_epoch().count());
}

void ScanPipeline::RecordHistory(const ScanResult& r, bool cached, int durationMs) {
    if (r.verdict == "error") return;
    if (r.message.rfind("skipped", 0) == 0) return;
    ScanHistoryEntry h;
    h.timestamp = NowIso();
    h.path = r.path;
    h.verdict = r.verdict;
    h.threat = r.threat;
    h.engine = r.engine;
    h.heuristicScore = r.heuristicScore;
    h.mlScore = r.mlScore;
    h.cached = cached;
    h.durationMs = durationMs;
    std::lock_guard<std::mutex> lock(historyMu_);
    history_.push_front(std::move(h));
    while (history_.size() > kMaxHistory) history_.pop_back();
}

std::vector<ScanHistoryEntry> ScanPipeline::History() const {
    std::lock_guard<std::mutex> lock(historyMu_);
    return std::vector<ScanHistoryEntry>(history_.begin(), history_.end());
}

void ScanPipeline::ClearHistory() {
    std::lock_guard<std::mutex> lock(historyMu_);
    history_.clear();
}

void ScanPipeline::ClearCache() {
    std::lock_guard<std::mutex> lock(cacheMu_);
    cache_.clear();
}

size_t ScanPipeline::CacheSize() const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    return cache_.size();
}

ScanResult ScanPipeline::ScanFile(const std::wstring& path, bool remediate) {
    const auto startT = std::chrono::steady_clock::now();
    auto elapsedMs = [&startT]() {
        return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startT).count());
    };
    ScanResult r;
    r.path = Utf8FromWide(path);
    if (ShouldSkip(path)) { r.message = "skipped (protected path)"; return r; }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) { r.verdict = "error"; r.message = "not a regular file"; return r; }

    // 命中缓存时直接复用结论，不再重复执行 YARA / 启发 / ML / 沙箱，也不重复广播事件。
    const std::string cacheKey = remediate ? std::string() : CacheKey(path);
    if (!cacheKey.empty()) {
        std::lock_guard<std::mutex> lock(cacheMu_);
        auto it = cache_.find(cacheKey);
        if (it != cache_.end() &&
            std::chrono::steady_clock::now() - it->second.storedAt < std::chrono::seconds(kCacheTtlSec)) {
            ScanResult hit = it->second.result;
            hit.cached = true;
            RecordHistory(hit, true, elapsedMs());
            return hit;
        }
    }

    r.sha256 = Sha256File(path);
    r.yaraMatches = yara_.ScanFile(path);
    if (!r.yaraMatches.empty()) {
        r.verdict = "malicious";
        r.threat = r.yaraMatches[0].identifier;
        r.engine = "YARA";
        r.message = "YARA rule matched: " + r.threat;
    }

    // 银狐全链路静态启发：PE / 脚本 / LNK / Office 宏 / 压缩包。
    // 仅在 YARA 未判定恶意时提升结论；YARA 已命中时把启发分作为附加证据展示。
    HeuristicResult hr = heuristic_.ScanFile(path);
    r.heuristicScore = hr.score;
    r.heuristicVerdict = hr.verdict;
    r.heuristicFamily = hr.family;
    r.heuristicSummary = hr.summary;
    r.heuristicSignals = hr.signals;
    if (hr.verdict != "clean") {
        if (r.verdict == "clean") {
            r.verdict = hr.verdict;
            r.threat = (hr.verdict == "malicious" ? "Heuristic." : "Heuristic.Suspicious.") +
                       (hr.family.empty() ? std::string("SilverFox") : hr.family);
            r.engine = "YARA+Heuristic";
            r.message = std::string("Heuristic ") + hr.verdict + " (score " +
                        std::to_string(hr.score) + "): " + hr.summary;
        } else {
            r.engine = "YARA+Heuristic";
            r.message += " + heuristic score " + std::to_string(hr.score) + " (" + hr.summary + ")";
        }
    }

    auto prob = ml_.ScoreFile(path);
    if (prob) {
        r.mlUsed = true;
        r.mlScore = *prob;
        if (r.verdict == "clean") {
            r.engine = "ONNX+YARA";
            if (*prob >= mlThreshold_) {
                r.verdict = "suspicious";
                r.threat = "ML.Behavior.Score";
                r.message = "ML behavior score " + std::to_string(*prob) +
                            " >= threshold " + std::to_string(mlThreshold_);
            } else {
                r.message = "clean (YARA + ONNX)";
            }
        }
    } else {
        r.engine = r.mlUsed ? "ONNX+YARA" : "YARA-only (ML degraded)";
        if (r.verdict == "clean") r.message = "clean (YARA-only; ML unavailable)";
    }

    // 可疑样本送入用户态沙箱限时观察（未经参考项目验证）
    if (r.verdict == "suspicious" && sandboxEnabled_) {
        auto report = sandbox_.Run(path);
        EventRecord ev;
        ev.type = "sandbox";
        ev.level = "medium";
        ev.message = "Sandbox verdict " + report.verdict + " (score " +
                     std::to_string(report.score) + ")";
        ev.path = r.path;
        ev.threat = r.threat;
        bus_.Publish(ev);
        if (report.verdict == "malicious") {
            r.verdict = "malicious";
            r.threat = "Sandbox." + r.threat;
            r.engine += "+JobSandbox";
            r.message = "Sandbox confirmed malicious behavior";
        }
    }

    if (r.verdict == "malicious" || r.verdict == "suspicious") {
        EventRecord ev;
        ev.type = "threat";
        ev.level = r.verdict == "malicious" ? "high" : "medium";
        ev.message = r.message;
        ev.path = r.path;
        ev.threat = r.threat;
        bus_.Publish(ev);
        if (remediate && autoQuarantine_ && r.verdict == "malicious") {
            Remediate(r, "high");
        }
    } else if (r.verdict == "clean") {
        EventRecord ev;
        ev.type = "scan";
        ev.level = "low";
        ev.message = r.message;
        ev.path = r.path;
        bus_.Publish(ev);
    }

    // 写入缓存：仅缓存成功完成的扫描结论（error / skipped 不缓存）。
    if (!cacheKey.empty() && r.verdict != "error") {
        std::lock_guard<std::mutex> lock(cacheMu_);
        if (cache_.find(cacheKey) == cache_.end() && cache_.size() >= kCacheMaxEntries) {
            auto oldest = cache_.begin();
            for (auto it = cache_.begin(); it != cache_.end(); ++it) {
                if (it->second.storedAt < oldest->second.storedAt) oldest = it;
            }
            cache_.erase(oldest);
        }
        cache_[cacheKey] = CacheEntry{ r, std::chrono::steady_clock::now() };
    }
    RecordHistory(r, false, elapsedMs());
    return r;
}

DirectoryScanStats ScanPipeline::ScanDirectory(const std::wstring& dir, bool remediate) {
    DirectoryScanStats stats;
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) {
        LogW("Scan", "Directory not found: " + Utf8FromWide(dir));
        return stats;
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file()) continue;
        auto r = ScanFile(entry.path().wstring(), remediate);
        ++stats.files;
        if (r.cached) ++stats.cached;
        if (r.verdict == "malicious") ++stats.malicious;
        else if (r.verdict == "suspicious") ++stats.suspicious;
        if (stats.files >= 20000) { LogW("Scan", "Directory scan capped at 20000 files"); break; }
    }
    const size_t threats = stats.malicious + stats.suspicious;
    EventRecord ev;
    ev.type = "scan";
    ev.level = threats ? "high" : "low";
    ev.message = "Directory scan finished: " + std::to_string(stats.files) + " files, " +
                 std::to_string(threats) + " threats (" + std::to_string(stats.malicious) +
                 " malicious, " + std::to_string(stats.suspicious) + " suspicious, " +
                 std::to_string(stats.cached) + " cached)";
    ev.path = Utf8FromWide(dir);
    bus_.Publish(ev);
    return stats;
}

size_t ScanPipeline::TerminateProcessesByImage(const std::wstring& imagePath) {
    std::wstring target = imagePath;
    std::transform(target.begin(), target.end(), target.begin(), ::towlower);
    DWORD self = ::GetCurrentProcessId();
    ScopedHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return 0;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    size_t killed = 0;
    if (::Process32FirstW(snap.get(), &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == self) continue;
            ScopedHandle proc(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                                            FALSE, pe.th32ProcessID));
            if (!proc) continue;
            wchar_t buf[1024] = {};
            DWORD len = 1024;
            if (!::QueryFullProcessImageNameW(proc.get(), 0, buf, &len)) continue;
            std::wstring cur(buf, len);
            std::transform(cur.begin(), cur.end(), cur.begin(), ::towlower);
            if (cur == target) {
                if (::TerminateProcess(proc.get(), 1)) {
                    ++killed;
                    LogI("Scan", "Terminated process holding threat image: PID=" +
                                 std::to_string(pe.th32ProcessID) + " " + Utf8FromWide(cur));
                }
            }
        } while (::Process32NextW(snap.get(), &pe));
    }
    return killed;
}

bool ScanPipeline::Remediate(const ScanResult& result, const std::string& threatLevel) {
    std::wstring path = WideFromUtf8(result.path);
    TerminateProcessesByImage(path);
    QuarantineItem item;
    if (!quarantine_.Quarantine(path, result.threat, threatLevel, item)) {
        EventRecord ev;
        ev.type = "quarantine";
        ev.level = "error";
        ev.message = "Quarantine failed for " + result.path;
        ev.path = result.path;
        bus_.Publish(ev);
        return false;
    }
    EventRecord ev;
    ev.type = "quarantine";
    ev.level = "info";
    ev.message = "Moved to quarantine as " + item.id;
    ev.path = result.path;
    ev.threat = result.threat;
    bus_.Publish(ev);
    return true;
}

} // namespace av
