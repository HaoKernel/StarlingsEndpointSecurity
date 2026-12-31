#pragma once

// 网页过滤规则管理（仅规则存储与裁决接口）。
// 安全整改：已彻底移除 StarlingsWebFilter.dll 注入与 14 字节 inline hook 机制，
// 本模块不再向任何第三方进程注入代码、不再拦截系统网络调用。

#include "av_common.h"

#include <atomic>
#include <set>
#include <thread>

namespace av {

inline constexpr wchar_t kWebFilterPipeName[] = L"\\\\.\\pipe\\StarlingsWebFilterControl";

struct WebFilterRule {
    std::string kind;   // "domain" / "keyword"
    std::string value;

    Json ToJson() const;
};

class WebFilterManager {
public:
    WebFilterManager(EventBus& bus);
    ~WebFilterManager();
    WebFilterManager(const WebFilterManager&) = delete;
    WebFilterManager& operator=(const WebFilterManager&) = delete;

    bool Start();
    void Stop();

    void SetEnabled(bool enabled) { (void)enabled; enabled_.store(false); }
    bool Enabled() const { return false; }

    bool AddRule(const std::string& kind, const std::string& value);
    bool RemoveRule(const std::string& kind, const std::string& value);
    std::vector<WebFilterRule> Rules() const;
    uint64_t BlockedCount() const { return blocked_.load(); }
    uint64_t InjectedCount() const { return 0; }

    // 离线裁决接口：仅评估传入的 URL/域名是否命中规则库，供单元测试与离线检测调用。
    bool ShouldBlock(const std::string& url, const std::string& host, std::string& reason);

    Json Status() const;

private:
    void LoadRules();
    void SaveRules() const;
    std::wstring RulesPath() const;

    EventBus& bus_;
    std::atomic<bool> running_{false};
    std::atomic<bool> enabled_{false};
    std::atomic<uint64_t> blocked_{0};
    mutable std::mutex rulesMu_;
    std::vector<WebFilterRule> rules_;
};

} // namespace av
