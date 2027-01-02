#pragma once

// StarlingsEndpointSecurity - 公共基础层：日志、JSON、Win32 RAII、哈希与 DPAPI。
// 仅使用已确认存在的 Windows 公开 API，所有调用均带错误检查与日志。

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace av {

// 当前构建号与升级信息源（用户指定地址，JSON 数组格式）。
inline constexpr char kBuildVersion[] = "1002";
inline constexpr char kProductName[] = "StarlingsEndpointSecurity";
inline constexpr char kProductDisplayNameZh[] = "群星终端安全软件";
inline constexpr char kVersionUrl[] =
    "https://github.com/HaoKernel/StarlingsEndpointSecurity/raw/refs/heads/main/version.json";

// ---------------------------------------------------------------------------
// 日志：服务与 UI 共用，写入 %PROGRAMDATA%\StarlingsEndpointSecurity\Logs\starlings.log
// ---------------------------------------------------------------------------
enum class LogLevel { Debug = 0, Info = 1, Warn = 2, Error = 3 };

class Log {
public:
    static void Init(const std::wstring& logDir = L"");
    static void Write(LogLevel level, const std::string& module, const std::string& message);
    static void SetLevel(LogLevel level);
    static std::wstring LogPath();

private:
    static std::mutex& Mutex();
    static std::wstring& Path();
    static std::atomic<int>& MinLevel();
};

inline void LogD(const std::string& m, const std::string& s) { Log::Write(LogLevel::Debug, m, s); }
inline void LogI(const std::string& m, const std::string& s) { Log::Write(LogLevel::Info, m, s); }
inline void LogW(const std::string& m, const std::string& s) { Log::Write(LogLevel::Warn, m, s); }
inline void LogE(const std::string& m, const std::string& s) { Log::Write(LogLevel::Error, m, s); }

std::string Utf8FromWide(const std::wstring& w);
std::wstring WideFromUtf8(const std::string& s);
std::string LastErrorString(DWORD err);
std::string NowIso();
std::wstring ProgramDataDir();
std::wstring ExeDir();

// ---------------------------------------------------------------------------
// Win32 句柄 RAII
// ---------------------------------------------------------------------------
class ScopedHandle {
public:
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE h) : h_(h) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& o) noexcept : h_(o.release()) {}
    ScopedHandle& operator=(ScopedHandle&& o) noexcept {
        if (this != &o) { reset(o.release()); }
        return *this;
    }
    HANDLE get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
    HANDLE release() { HANDLE t = h_; h_ = nullptr; return t; }
    void reset(HANDLE h = nullptr) {
        if (h_ && h_ != INVALID_HANDLE_VALUE) ::CloseHandle(h_);
        h_ = h;
    }
private:
    HANDLE h_ = nullptr;
};

class ScopedCom {
public:
    ScopedCom() : hr_(::CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
    ~ScopedCom() { if (SUCCEEDED(hr_)) ::CoUninitialize(); }
    ScopedCom(const ScopedCom&) = delete;
    ScopedCom& operator=(const ScopedCom&) = delete;
    HRESULT hr() const { return hr_; }
private:
    HRESULT hr_;
};

// ---------------------------------------------------------------------------
// 轻量 JSON（对象/数组/字符串/数值/布尔/null），用于 IPC 与隔离区元数据。
// ---------------------------------------------------------------------------
struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool b = false;
    double num = 0.0;
    std::string str;
    std::vector<Json> arr;
    std::map<std::string, Json> obj;

    static Json Null() { return Json{}; }
    static Json Bool(bool v) { Json j; j.type = Type::Bool; j.b = v; return j; }
    static Json Number(double v) { Json j; j.type = Type::Number; j.num = v; return j; }
    static Json String(std::string v) { Json j; j.type = Type::String; j.str = std::move(v); return j; }
    static Json Array() { Json j; j.type = Type::Array; return j; }
    static Json Object() { Json j; j.type = Type::Object; return j; }

    Json& operator[](const std::string& key);
    const Json& operator[](const std::string& key) const;
    const Json* find(const std::string& key) const;
    std::string asString(const std::string& fallback = "") const;
    double asNumber(double fallback = 0.0) const;
    bool asBool(bool fallback = false) const;
    void push(Json value);

    std::string dump() const;
    static std::optional<Json> parse(const std::string& text, std::string* error = nullptr);

private:
    static void escape(const std::string& in, std::string& out);
};

// ---------------------------------------------------------------------------
// 加密与编码工具（BCrypt SHA-256 / 随机；CryptProtectData DPAPI；Base64）
// ---------------------------------------------------------------------------
std::vector<uint8_t> RandomBytes(size_t count);
bool Sha256(const void* data, size_t size, uint8_t out[32]);
std::string Sha256Hex(const void* data, size_t size);
std::string Sha256File(const std::wstring& path);
std::string Base64Encode(const std::vector<uint8_t>& data);
std::optional<std::vector<uint8_t>> Base64Decode(const std::string& text);
bool DpapiProtect(const std::vector<uint8_t>& plain, std::vector<uint8_t>& protectedData);
bool DpapiUnprotect(const std::vector<uint8_t>& protectedData, std::vector<uint8_t>& plain);

// 事件回调（服务 -> UI / 日志）
struct EventRecord {
    std::string type;      // info / scan / threat / quarantine / sandbox / service
    std::string level;     // low / medium / high / critical
    std::string message;
    std::string path;
    std::string threat;
    std::string timestamp;
    Json ToJson() const;
};

class EventBus {
public:
    using Sink = std::function<void(const EventRecord&)>;
    void Subscribe(Sink sink);
    void Publish(EventRecord record);
private:
    std::mutex mu_;
    std::vector<Sink> sinks_;
};

} // namespace av
