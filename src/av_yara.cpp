#include "av_yara.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <stdexcept>

namespace av {

namespace {
std::atomic<int> g_runtimeRefs{0};
std::mutex g_runtimeMu;

int MatchCallback(YR_SCAN_CONTEXT* /*context*/, int message,
                                   void* message_data, void* user_data) {
    if (message != CALLBACK_MSG_RULE_MATCHING || !message_data || !user_data) {
        return CALLBACK_CONTINUE;
    }
    auto* out = static_cast<std::vector<YaraMatch>*>(user_data);
    auto* rule = static_cast<YR_RULE*>(message_data);
    YaraMatch match;
    if (rule->identifier) match.identifier = rule->identifier;
    if (rule->tags) match.tags = rule->tags;

    YR_META* meta = nullptr;
    yr_rule_metas_foreach(rule, meta) {
        if (!meta || !meta->identifier) continue;
        std::string key = meta->identifier;
        std::string value;
        if (meta->type == META_TYPE_STRING && meta->string) value = meta->string;
        else if (meta->type == META_TYPE_INTEGER) value = std::to_string(meta->integer);
        else if (meta->type == META_TYPE_BOOLEAN) value = meta->integer ? "true" : "false";
        match.metas.emplace_back(std::move(key), std::move(value));
    }

    YR_STRING* str = nullptr;
    yr_rule_strings_foreach(rule, str) {
        if (str && str->identifier) match.matchedStrings.emplace_back(str->identifier);
    }
    out->push_back(std::move(match));
    return CALLBACK_CONTINUE;
}

bool ReadAllBytes(const std::wstring& path, std::vector<uint8_t>& bytes) {
    ScopedHandle file(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        LogW("YARA", "CreateFileW failed: " + Utf8FromWide(path) + " - " + LastErrorString(::GetLastError()));
        return false;
    }
    LARGE_INTEGER size = {};
    if (!::GetFileSizeEx(file.get(), &size) || size.QuadPart < 0 || size.QuadPart > 256LL * 1024 * 1024) {
        LogW("YARA", "File too large or size unavailable: " + Utf8FromWide(path));
        return false;
    }
    bytes.resize(static_cast<size_t>(size.QuadPart));
    size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD got = 0;
        if (!::ReadFile(file.get(), bytes.data() + offset,
                        static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, 64 * 1024)),
                        &got, nullptr) || got == 0) {
            LogW("YARA", "ReadFile failed: " + Utf8FromWide(path));
            bytes.clear();
            return false;
        }
        offset += got;
    }
    return true;
}
} // namespace

void YaraRuntime::Acquire() {
    std::lock_guard<std::mutex> lock(g_runtimeMu);
    if (g_runtimeRefs.fetch_add(1) == 0) {
        int st = yr_initialize();
        if (st != ERROR_SUCCESS) {
            g_runtimeRefs.fetch_sub(1);
            LogE("YARA", "yr_initialize failed: " + std::to_string(st));
            throw std::runtime_error("yr_initialize failed");
        }
        LogI("YARA", "libyara initialized (version " +
                     std::to_string(YR_MAJOR_VERSION) + "." +
                     std::to_string(YR_MINOR_VERSION) + "." +
                     std::to_string(YR_MICRO_VERSION) + ")");
    }
}

void YaraRuntime::Release() {
    std::lock_guard<std::mutex> lock(g_runtimeMu);
    if (g_runtimeRefs.fetch_sub(1) == 1) {
        yr_finalize();
        LogI("YARA", "libyara finalized");
    }
}

YaraCompiler::YaraCompiler() {
    int st = yr_compiler_create(&compiler_);
    if (st != ERROR_SUCCESS || !compiler_) {
        LogE("YARA", "yr_compiler_create failed: " + std::to_string(st));
        throw std::runtime_error("yr_compiler_create failed");
    }
    yr_compiler_set_callback(compiler_, &YaraCompiler::ErrorCallback, this);
}

YaraCompiler::~YaraCompiler() {
    if (compiler_) yr_compiler_destroy(compiler_);
}

void YaraCompiler::ErrorCallback(int error_level, const char* file_name,
                                                  int line_number, const YR_RULE* /*rule*/,
                                                  const char* message, void* user_data) {
    auto* self = static_cast<YaraCompiler*>(user_data);
    std::string line = std::string(error_level == YARA_ERROR_LEVEL_ERROR ? "ERROR" : "WARN") +
                       " " + (file_name ? file_name : "<memory>") + ":" +
                       std::to_string(line_number) + " " + (message ? message : "");
    self->errors_.push_back(line);
    LogW("YARA", "Compile: " + line);
}

bool YaraCompiler::AddFile(const std::wstring& path, const std::string& ns) {
    if (built_) return false;
    std::string utf8Path = Utf8FromWide(path);
    FILE* f = _wfopen(path.c_str(), L"rb");
    if (!f) {
        LogE("YARA", "Cannot open rule file: " + utf8Path);
        return false;
    }
    int st = yr_compiler_add_file(compiler_, f, ns.c_str(), utf8Path.c_str());
    std::fclose(f);
    if (st != ERROR_SUCCESS) {
        char errBuf[512] = {};
        yr_compiler_get_error_message(compiler_, errBuf, sizeof(errBuf));
        LogE("YARA", "yr_compiler_add_file failed (" + std::to_string(st) + "): " + errBuf);
        return false;
    }
    LogD("YARA", "Added rule file " + utf8Path + " in namespace " + ns);
    return true;
}

bool YaraCompiler::AddString(const std::string& source, const std::string& ns) {
    if (built_) return false;
    int st = yr_compiler_add_string(compiler_, source.c_str(), ns.c_str());
    if (st != ERROR_SUCCESS) {
        char errBuf[512] = {};
        yr_compiler_get_error_message(compiler_, errBuf, sizeof(errBuf));
        LogE("YARA", "yr_compiler_add_string failed (" + std::to_string(st) + "): " + errBuf);
        return false;
    }
    return true;
}

YaraRules YaraCompiler::Build() {
    if (built_) return {};
    built_ = true;
    YR_RULES* raw = nullptr;
    int st = yr_compiler_get_rules(compiler_, &raw);
    if (st != ERROR_SUCCESS || !raw) {
        LogE("YARA", "yr_compiler_get_rules failed: " + std::to_string(st));
        return {};
    }
    return YaraRules(raw);
}

YaraEngine::YaraEngine() = default;

bool YaraEngine::LoadDirectory(const std::wstring& rulesDir) {
    std::error_code ec;
    if (!std::filesystem::is_directory(rulesDir, ec)) {
        LogW("YARA", "Rules directory does not exist: " + Utf8FromWide(rulesDir));
        return false;
    }
    std::vector<std::wstring> files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(rulesDir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file()) continue;
        std::wstring ext = entry.path().extension().wstring();
        std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
        if (ext == L".yar" || ext == L".yara") files.push_back(entry.path().wstring());
    }
    std::sort(files.begin(), files.end());
    return LoadRules(files);
}

bool YaraEngine::LoadRules(const std::vector<std::wstring>& files) {
    if (files.empty()) {
        LogW("YARA", "No .yar/.yara rule files provided");
        return false;
    }
    YaraCompiler compiler;
    size_t ok = 0;
    for (const auto& file : files) {
        std::wstring rel = file;
        try {
            rel = std::filesystem::relative(file, ExeDir() + L"rules").wstring();
        } catch (...) {}
        std::string ns = Utf8FromWide(rel);
        for (char& c : ns) if (c == '\\' || c == '/') c = '_';
        if (ns.empty()) ns = "default";
        if (compiler.AddFile(file, ns)) ++ok;
    }
    if (ok == 0) return false;
    YaraRules built = compiler.Build();
    if (!built) return false;
    rules_ = std::move(built);
    loadedFiles_ = ok;
    LogI("YARA", "Compiled " + std::to_string(ok) + " rule file(s) successfully");
    return true;
}

std::vector<YaraMatch> YaraEngine::RunScan(const std::function<int(YR_SCANNER*)>& scanFn,
                                           int timeoutSeconds) {
    std::vector<YaraMatch> matches;
    if (!rules_) return matches;
    YR_SCANNER* scanner = nullptr;
    int st = yr_scanner_create(rules_.get(), &scanner);
    if (st != ERROR_SUCCESS || !scanner) {
        LogE("YARA", "yr_scanner_create failed: " + std::to_string(st));
        return matches;
    }
    yr_scanner_set_callback(scanner, &MatchCallback, &matches);
    yr_scanner_set_timeout(scanner, timeoutSeconds);
    yr_scanner_set_flags(scanner, SCAN_FLAGS_REPORT_RULES_MATCHING | SCAN_FLAGS_FAST_MODE);
    st = scanFn(scanner);
    yr_scanner_destroy(scanner);
    if (st != ERROR_SUCCESS) {
        LogW("YARA", "Scan failed: " + std::to_string(st));
        matches.clear();
    }
    return matches;
}

std::vector<YaraMatch> YaraEngine::ScanFile(const std::wstring& path, int timeoutSeconds) {
    // 使用 CreateFileW 读取后调用 yr_scanner_scan_mem，避免 libyara 的
    // yr_scanner_scan_file 在 Windows 上以 ANSI fopen 打开中文路径失败。
    std::vector<uint8_t> bytes;
    if (!ReadAllBytes(path, bytes)) return {};
    return RunScan([&](YR_SCANNER* s) {
        return yr_scanner_scan_mem(s, bytes.data(), bytes.size());
    }, timeoutSeconds);
}

std::vector<YaraMatch> YaraEngine::ScanMemory(const void* data, size_t size, int timeoutSeconds) {
    if (!data || size == 0) return {};
    return RunScan([&](YR_SCANNER* s) {
        return yr_scanner_scan_mem(s, static_cast<const uint8_t*>(data), size);
    }, timeoutSeconds);
}

std::vector<YaraMatch> YaraEngine::ScanProcess(uint32_t pid, int timeoutSeconds) {
    return RunScan([&](YR_SCANNER* s) {
        return yr_scanner_scan_proc(s, static_cast<int>(pid));
    }, timeoutSeconds);
}

} // namespace av
