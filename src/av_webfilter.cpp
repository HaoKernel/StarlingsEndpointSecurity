#include "av_webfilter.h"
#include "av_ipc.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <tlhelp32.h>

namespace av {

Json WebFilterRule::ToJson() const {
    Json j = Json::Object();
    j["kind"] = Json::String(kind);
    j["value"] = Json::String(value);
    return j;
}

WebFilterManager::WebFilterManager(EventBus& bus) : bus_(bus) {}

WebFilterManager::~WebFilterManager() { Stop(); }

std::wstring WebFilterManager::RulesPath() const {
    return ProgramDataDir() + L"\\WebFilter\\rules.txt";
}

void WebFilterManager::LoadRules() {
    std::lock_guard<std::mutex> lock(rulesMu_);
    rules_.clear();
    std::ifstream f(RulesPath());
    if (!f) {
        // 默认阻断规则（示例域名，便于验证过滤链路）。
        rules_.push_back({ "domain", "malware.test" });
        rules_.push_back({ "domain", "eicar.org" });
        rules_.push_back({ "keyword", "eicar.com" });
        return;
    }
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto pos = line.find(':');
        if (pos == std::string::npos) continue;
        std::string kind = line.substr(0, pos);
        std::string value = line.substr(pos + 1);
        if ((kind == "domain" || kind == "keyword") && !value.empty()) {
            rules_.push_back({ kind, value });
        }
    }
    LogI("WebFilter", "Loaded " + std::to_string(rules_.size()) + " rule(s)");
}

void WebFilterManager::SaveRules() const {
    std::error_code ec;
    std::filesystem::path p(RulesPath());
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream f(RulesPath(), std::ios::binary | std::ios::trunc);
    if (!f) { LogW("WebFilter", "Cannot save rules file"); return; }
    std::lock_guard<std::mutex> lock(rulesMu_);
    for (const auto& r : rules_) f << r.kind << ':' << r.value << '\n';
}

bool WebFilterManager::AddRule(const std::string& kind, const std::string& value) {
    if ((kind != "domain" && kind != "keyword") || value.empty() ||
        value.find(':') != std::string::npos || value.size() > 512) return false;
    std::string lower = value;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    {
        std::lock_guard<std::mutex> lock(rulesMu_);
        for (const auto& r : rules_) {
            if (r.kind == kind && r.value == lower) return true;
        }
        rules_.push_back({ kind, lower });
    }
    SaveRules();
    return true;
}

bool WebFilterManager::RemoveRule(const std::string& kind, const std::string& value) {
    bool removed = false;
    {
        std::lock_guard<std::mutex> lock(rulesMu_);
        for (auto it = rules_.begin(); it != rules_.end(); ) {
            if (it->kind == kind && it->value == value) {
                it = rules_.erase(it);
                removed = true;
            } else {
                ++it;
            }
        }
    }
    if (removed) SaveRules();
    return removed;
}

std::vector<WebFilterRule> WebFilterManager::Rules() const {
    std::lock_guard<std::mutex> lock(rulesMu_);
    return rules_;
}

bool WebFilterManager::ShouldBlock(const std::string& url, const std::string& host,
                                   std::string& reason) {
    // 纯规则匹配评估（离线/自测用）；不绑定任何注入式拦截开关。
    auto lower = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    };
    std::string lurl = lower(url);
    std::string lhost = lower(host);
    std::vector<WebFilterRule> snapshot;
    {
        std::lock_guard<std::mutex> lock(rulesMu_);
        snapshot = rules_;
    }
    for (const auto& r : snapshot) {
        if (r.kind == "domain" && !lhost.empty()) {
            if (lhost == r.value ||
                (lhost.size() > r.value.size() && lhost.compare(lhost.size() - r.value.size(),
                    r.value.size(), r.value) == 0 && lhost[lhost.size() - r.value.size() - 1] == '.')) {
                reason = "blocked domain: " + r.value;
                ++blocked_;
                EventRecord ev;
                ev.type = "webfilter";
                ev.level = "high";
                ev.path = url;
                ev.threat = "WebFilter.Domain";
                ev.message = "已拦截网页访问 " + (host.empty() ? url : host) + " (" + reason + ")";
                bus_.Publish(ev);
                return true;
            }
        } else if (r.kind == "keyword" && !lurl.empty() && lurl.find(r.value) != std::string::npos) {
            reason = "blocked keyword: " + r.value;
            ++blocked_;
            EventRecord ev;
            ev.type = "webfilter";
            ev.level = "high";
            ev.path = url;
            ev.threat = "WebFilter.Keyword";
            ev.message = "已拦截网页访问 " + url + " (" + reason + ")";
            bus_.Publish(ev);
            return true;
        }
    }
    return false;
}

Json WebFilterManager::Status() const {
    Json j = Json::Object();
    j["enabled"] = Json::Bool(false);
    j["disabled_reason"] = Json::String("injection_hooking_disabled_for_safety");
    j["blocked_count"] = Json::Number(static_cast<double>(blocked_.load()));
    j["injected_count"] = Json::Number(0.0);
    Json arr = Json::Array();
    for (const auto& r : Rules()) arr.push(r.ToJson());
    j["rules"] = std::move(arr);
    return j;
}

bool WebFilterManager::Start() {
    // 安全整改：彻底停用 DLL 注入与 inline hook 机制，仅保留规则存储与裁决接口。
    running_.store(true);
    enabled_.store(false);
    LoadRules();
    LogI("WebFilter", "Web filter rules loaded (DLL injection / hooking disabled)");
    return true;
}

void WebFilterManager::Stop() {
    running_.store(false);
}

} // namespace av
