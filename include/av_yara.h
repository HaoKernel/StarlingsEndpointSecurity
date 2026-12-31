#pragma once

// 基于 VirusTotal/libyara v4.6.0 官方 C API 的 RAII 封装。
// 所有函数签名以 libyara/include/yara.h 及其包含头文件为准，见《调研笔记》d 节。
// 规则组织思路参考 87owo/PYAS 的 PYAS_Rules.py::RuleScanner.load_path
// （按相对路径生成 namespace，分别编译 .yar/.yara 文件）。

#include "av_common.h"
#include <yara.h>

#include <vector>

namespace av {

struct YaraMatch {
    std::string identifier;
    std::string tags;
    std::vector<std::pair<std::string, std::string>> metas;
    std::vector<std::string> matchedStrings;
};

class YaraRuntime {
public:
    // 引用计数式初始化/清理，保证 yr_initialize/yr_finalize 成对调用。
    static void Acquire();
    static void Release();
    YaraRuntime() { Acquire(); }
    ~YaraRuntime() { Release(); }
    YaraRuntime(const YaraRuntime&) = delete;
    YaraRuntime& operator=(const YaraRuntime&) = delete;
};

class YaraRules {
public:
    YaraRules() = default;
    explicit YaraRules(YR_RULES* rules) : rules_(rules) {}
    ~YaraRules() { reset(); }
    YaraRules(const YaraRules&) = delete;
    YaraRules& operator=(const YaraRules&) = delete;
    YaraRules(YaraRules&& o) noexcept : rules_(o.release()) {}
    YaraRules& operator=(YaraRules&& o) noexcept {
        if (this != &o) reset(o.release());
        return *this;
    }
    YR_RULES* get() const { return rules_; }
    explicit operator bool() const { return rules_ != nullptr; }
    YR_RULES* release() { YR_RULES* r = rules_; rules_ = nullptr; return r; }
    void reset(YR_RULES* r = nullptr) {
        if (rules_) yr_rules_destroy(rules_);
        rules_ = r;
    }
private:
    YR_RULES* rules_ = nullptr;
};

class YaraCompiler {
public:
    YaraCompiler();
    ~YaraCompiler();
    YaraCompiler(const YaraCompiler&) = delete;
    YaraCompiler& operator=(const YaraCompiler&) = delete;

    bool AddFile(const std::wstring& path, const std::string& ns);
    bool AddString(const std::string& source, const std::string& ns);
    // 注意：libyara/compiler.c::yr_compiler_get_rules 之后不得再调用 add_xxx，
    // 但 compiler 与 rules 各自持有 arena 引用（yr_arena_release 使用 xrefs 计数），
    // 因此二者可独立析构。
    YaraRules Build();
    const std::vector<std::string>& Errors() const { return errors_; }
    void ClearErrors() { errors_.clear(); }

private:
    // YR_COMPILER_CALLBACK_FUNC 返回 void；YR_CALLBACK_FUNC 是扫描回调 typedef，非调用约定宏。
    static void ErrorCallback(int error_level, const char* file_name,
                              int line_number, const YR_RULE* rule,
                              const char* message, void* user_data);
    YR_COMPILER* compiler_ = nullptr;
    std::vector<std::string> errors_;
    bool built_ = false;
};

class YaraEngine {
public:
    YaraEngine();
    ~YaraEngine() = default;

    bool LoadDirectory(const std::wstring& rulesDir);
    bool LoadRules(const std::vector<std::wstring>& files);
    bool Loaded() const { return static_cast<bool>(rules_); }
    size_t RuleCount() const { return loadedFiles_; }

    std::vector<YaraMatch> ScanFile(const std::wstring& path, int timeoutSeconds = 10);
    std::vector<YaraMatch> ScanMemory(const void* data, size_t size, int timeoutSeconds = 10);
    std::vector<YaraMatch> ScanProcess(uint32_t pid, int timeoutSeconds = 10);

private:
    std::vector<YaraMatch> RunScan(const std::function<int(YR_SCANNER*)>& scanFn, int timeoutSeconds);

    YaraRuntime runtime_;
    YaraRules rules_;
    size_t loadedFiles_ = 0;
};

} // namespace av
