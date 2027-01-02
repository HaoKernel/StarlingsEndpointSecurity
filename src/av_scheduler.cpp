#include "av_scheduler.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <shlobj.h>

namespace av {

namespace {

std::wstring ScheduleConfigPath() { return ProgramDataDir() + L"\\schedule.json"; }

std::wstring Pad2(int v) { return v < 10 ? L"0" + std::to_wstring(v) : std::to_wstring(v); }

std::wstring TodayW() {
    SYSTEMTIME st = {};
    ::GetLocalTime(&st);
    return std::to_wstring(st.wYear) + L"-" + Pad2(st.wMonth) + L"-" + Pad2(st.wDay);
}

// 0=周日 .. 6=周六
int CurrentWeekday() {
    SYSTEMTIME st = {};
    ::GetLocalTime(&st);
    return st.wDayOfWeek;
}

bool ParseHhMm(const std::wstring& text, int& hour, int& minute) {
    if (text.size() < 3 || text.size() > 5) return false;
    const size_t colon = text.find(L':');
    if (colon == std::wstring::npos) return false;
    try {
        hour = std::stoi(text.substr(0, colon));
        minute = std::stoi(text.substr(colon + 1));
    } catch (...) {
        return false;
    }
    return hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59;
}

bool WeekdayMatches(const std::wstring& days, int weekday) {
    static const wchar_t* kNames[7] = { L"sun", L"mon", L"tue", L"wed", L"thu", L"fri", L"sat" };
    if (days == L"daily") return true;
    if (days == L"weekdays") return weekday >= 1 && weekday <= 5;
    for (int i = 0; i < 7; ++i) {
        if (days == kNames[i]) return weekday == i;
    }
    return false;
}

// 默认快速扫描目标：当前用户桌面 / 下载 / TEMP / 用户启动目录（银狐常见投递落点）。
std::vector<std::wstring> DefaultTargets() {
    std::vector<std::wstring> dirs;
    PWSTR known = nullptr;
    const int flags = KF_FLAG_DEFAULT;
    const GUID folders[2] = { FOLDERID_Desktop, FOLDERID_Downloads };
    for (const GUID& guid : folders) {
        if (::SHGetKnownFolderPath(guid, flags, nullptr, &known) == S_OK && known) {
            dirs.emplace_back(known);
            ::CoTaskMemFree(known);
            known = nullptr;
        }
    }
    wchar_t tmp[MAX_PATH] = {};
    if (::GetTempPathW(MAX_PATH, tmp) > 0) {
        std::wstring t = tmp;
        while (!t.empty() && (t.back() == L'\\' || t.back() == L'/')) t.pop_back();
        if (!t.empty()) dirs.push_back(t);
    }
    wchar_t startup[MAX_PATH] = {};
    if (::SHGetFolderPathW(nullptr, CSIDL_STARTUP, nullptr, SHGFP_TYPE_CURRENT, startup) == S_OK) {
        dirs.emplace_back(startup);
    }
    return dirs;
}

std::set<wchar_t> RemovableDrives() {
    std::set<wchar_t> found;
    DWORD mask = ::GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        wchar_t letter = static_cast<wchar_t>(L'A' + i);
        std::wstring root = std::wstring(1, letter) + L":\\";
        if (::GetDriveTypeW(root.c_str()) == DRIVE_REMOVABLE) {
            found.insert(letter);
        }
    }
    return found;
}

} // namespace

SchedulerConfig SchedulerConfig::Default() {
    SchedulerConfig cfg;
    cfg.enabled = false;
    cfg.autoScanRemovable = true;
    cfg.timeOfDay = L"12:00";
    cfg.days = L"daily";
    cfg.targets = DefaultTargets();
    return cfg;
}

Json SchedulerConfig::ToJson() const {
    Json j = Json::Object();
    j["enabled"] = Json::Bool(enabled);
    j["auto_scan_removable"] = Json::Bool(autoScanRemovable);
    j["time_of_day"] = Json::String(Utf8FromWide(timeOfDay));
    j["days"] = Json::String(Utf8FromWide(days));
    Json arr = Json::Array();
    for (const auto& t : targets) arr.push(Json::String(Utf8FromWide(t)));
    j["targets"] = std::move(arr);
    return j;
}

SchedulerConfig SchedulerConfig::FromJson(const Json& j) {
    SchedulerConfig cfg;
    cfg.enabled = j["enabled"].asBool(false);
    cfg.autoScanRemovable = j["auto_scan_removable"].asBool(true);
    cfg.timeOfDay = WideFromUtf8(j["time_of_day"].asString("12:00"));
    cfg.days = WideFromUtf8(j["days"].asString("daily"));
    if (const Json* arr = j.find("targets")) {
        if (arr->type == Json::Type::Array) {
            for (const auto& item : arr->arr) {
                std::wstring dir = WideFromUtf8(item.asString());
                if (!dir.empty()) cfg.targets.push_back(dir);
            }
        }
    }
    return cfg;
}

void SchedulerConfig::Clamp() {
    int h = 12, m = 0;
    if (!ParseHhMm(timeOfDay, h, m)) timeOfDay = L"12:00";
    else timeOfDay = Pad2(h) + L":" + Pad2(m);
    static const wchar_t* kValidDays[] = { L"daily", L"weekdays", L"sun", L"mon", L"tue",
                                           L"wed", L"thu", L"fri", L"sat" };
    bool ok = false;
    for (const wchar_t* d : kValidDays) {
        if (days == d) { ok = true; break; }
    }
    if (!ok) days = L"daily";
    std::vector<std::wstring> cleaned;
    for (const auto& t : targets) {
        std::wstring dir = t;
        while (dir.size() > 1 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
        if (!dir.empty()) cleaned.push_back(dir);
    }
    targets = cleaned;
}

bool SchedulerConfig::operator==(const SchedulerConfig& o) const {
    return enabled == o.enabled && autoScanRemovable == o.autoScanRemovable &&
           timeOfDay == o.timeOfDay && days == o.days && targets == o.targets;
}

Scheduler::Scheduler(ScanPipeline& pipeline, EventBus& bus) : pipeline_(pipeline), bus_(bus) {}

SchedulerConfig Scheduler::Config() const {
    std::lock_guard<std::mutex> lock(mu_);
    return cfg_;
}

SchedulerConfig Scheduler::SetConfig(const SchedulerConfig& in) {
    SchedulerConfig cfg = in;
    cfg.Clamp();
    if (cfg.targets.empty()) cfg.targets = DefaultTargets();
    {
        std::lock_guard<std::mutex> lock(mu_);
        cfg_ = cfg;
        std::ofstream out(ScheduleConfigPath(), std::ios::binary | std::ios::trunc);
        if (out) out << cfg.ToJson().dump();
        else LogW("Scheduler", "Failed to persist schedule.json");
    }
    EventRecord ev;
    ev.type = "service";
    ev.level = "info";
    ev.message = "Scan schedule updated (enabled=" + std::string(cfg.enabled ? "true" : "false") +
                 ", time=" + Utf8FromWide(cfg.timeOfDay) + ", days=" + Utf8FromWide(cfg.days) +
                 ", targets=" + std::to_string(cfg.targets.size()) + ", removable=" +
                 std::string(cfg.autoScanRemovable ? "on" : "off") + ")";
    bus_.Publish(ev);
    return cfg;
}

Json Scheduler::Status() const {
    std::lock_guard<std::mutex> lock(mu_);
    Json j = cfg_.ToJson();
    j["last_run_date"] = Json::String(Utf8FromWide(lastRunDate_));
    j["last_run_summary"] = Json::String(lastRunSummary_);
    j["last_removable"] = Json::String(Utf8FromWide(lastRemovable_));
    return j;
}

void Scheduler::Start() {
    if (running_.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(mu_);
        std::ifstream in(ScheduleConfigPath(), std::ios::binary);
        if (in) {
            std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            auto parsed = Json::parse(text);
            if (parsed) {
                cfg_ = SchedulerConfig::FromJson(*parsed);
                cfg_.Clamp();
                if (cfg_.targets.empty()) cfg_.targets = DefaultTargets();
                LogI("Scheduler", "Loaded scan schedule from schedule.json");
            } else {
                LogW("Scheduler", "schedule.json parse failed; using defaults");
            }
        } else {
            cfg_ = SchedulerConfig::Default();
        }
        knownDrives_ = RemovableDrives();
    }
    worker_ = std::thread(&Scheduler::Loop, this);
    LogI("Scheduler", "Scheduler started");
}

void Scheduler::Stop() {
    if (!running_.exchange(false)) return;
    if (worker_.joinable()) worker_.join();
    LogI("Scheduler", "Scheduler stopped");
}

void Scheduler::RunScan(const std::string& label, const std::vector<std::wstring>& dirs) {
    EventRecord start;
    start.type = "scan";
    start.level = "info";
    start.message = label + " scan started (" + std::to_string(dirs.size()) + " dirs)";
    bus_.Publish(start);

    size_t files = 0, malicious = 0, suspicious = 0, cached = 0;
    for (const auto& dir : dirs) {
        std::error_code ec;
        if (!std::filesystem::is_directory(dir, ec)) continue;
        DirectoryScanStats s = pipeline_.ScanDirectory(dir, false);
        files += s.files;
        malicious += s.malicious;
        suspicious += s.suspicious;
        cached += s.cached;
    }
    std::string summary = "files=" + std::to_string(files) + " malicious=" +
                          std::to_string(malicious) + " suspicious=" + std::to_string(suspicious) +
                          " cached=" + std::to_string(cached);
    EventRecord done;
    done.type = "scan";
    done.level = (malicious + suspicious) > 0 ? "warn" : "info";
    done.message = label + " scan finished: " + summary;
    bus_.Publish(done);

    std::lock_guard<std::mutex> lock(mu_);
    lastRunSummary_ = label + " " + NowIso() + " " + summary;
}

void Scheduler::Loop() {
    while (running_.load()) {
        for (int i = 0; i < 15 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        }
        if (!running_.load()) break;

        SchedulerConfig cfg;
        std::wstring lastDate;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cfg = cfg_;
            lastDate = lastRunDate_;
        }

        // 可移动驱动器自动扫描：轮询发现新插入的 DRIVE_REMOVABLE 卷。
        if (cfg.autoScanRemovable) {
            std::set<wchar_t> now = RemovableDrives();
            std::vector<std::wstring> fresh;
            {
                std::lock_guard<std::mutex> lock(mu_);
                for (wchar_t letter : now) {
                    if (!knownDrives_.count(letter)) fresh.emplace_back(1, letter);
                }
                for (wchar_t letter : now) knownDrives_.insert(letter);
            }
            for (const std::wstring& drive : fresh) {
                std::wstring root = drive + L":\\";
                LogI("Scheduler", "Removable drive inserted: " + Utf8FromWide(root));
                EventRecord ev;
                ev.type = "scan";
                ev.level = "info";
                ev.message = "Removable drive " + Utf8FromWide(root) + " inserted; auto scan started";
                ev.path = Utf8FromWide(root);
                bus_.Publish(ev);
                RunScan("Removable " + Utf8FromWide(root), { root });
                std::lock_guard<std::mutex> lock(mu_);
                lastRemovable_ = root;
            }
        }

        // 定时扫描：本地时间匹配且当日未执行过。
        if (cfg.enabled && !cfg.targets.empty()) {
            SYSTEMTIME st = {};
            ::GetLocalTime(&st);
            std::wstring today = TodayW();
            int hour = 0, minute = 0;
            bool due = ParseHhMm(cfg.timeOfDay, hour, minute) &&
                       st.wHour == hour && st.wMinute == minute &&
                       WeekdayMatches(cfg.days, CurrentWeekday()) && lastDate != today;
            if (due) {
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    lastRunDate_ = today;
                    std::ofstream out(ScheduleConfigPath(), std::ios::binary | std::ios::trunc);
                    Json j = cfg_.ToJson();
                    j["last_run_date"] = Json::String(Utf8FromWide(today));
                    if (out) out << j.dump();
                }
                LogI("Scheduler", "Scheduled scan due at " + Utf8FromWide(cfg.timeOfDay));
                RunScan("Scheduled", cfg.targets);
            }
        }
    }
}

} // namespace av
