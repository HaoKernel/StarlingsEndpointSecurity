#include "av_common.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace av {

// ---------------------------------------------------------------------------
// Log
// ---------------------------------------------------------------------------
std::mutex& Log::Mutex() { static std::mutex m; return m; }
std::wstring& Log::Path() { static std::wstring p; return p; }
std::atomic<int>& Log::MinLevel() { static std::atomic<int> v{1}; return v; }

std::wstring ProgramDataDir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = ::GetEnvironmentVariableW(L"PROGRAMDATA", buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        n = ::GetSystemWindowsDirectoryW(buf, MAX_PATH);
    }
    std::wstring dir = buf;
    if (!dir.empty() && dir.back() != L'\\') dir += L'\\';
    dir += L"StarlingsEndpointSecurity";
    return dir;
}

std::wstring ExeDir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".\\";
    std::wstring p(buf, n);
    size_t pos = p.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L".\\" : p.substr(0, pos + 1);
}

void Log::Init(const std::wstring& logDir) {
    std::lock_guard<std::mutex> lock(Mutex());
    std::wstring dir = logDir.empty() ? (ProgramDataDir() + L"\\Logs") : logDir;
    ::CreateDirectoryW(ProgramDataDir().c_str(), nullptr);
    ::CreateDirectoryW(dir.c_str(), nullptr);
    Path() = dir + L"\\starlings.log";
}

std::wstring Log::LogPath() {
    std::lock_guard<std::mutex> lock(Mutex());
    return Path();
}

void Log::SetLevel(LogLevel level) { MinLevel().store(static_cast<int>(level)); }

void Log::Write(LogLevel level, const std::string& module, const std::string& message) {
    if (static_cast<int>(level) < MinLevel().load()) return;
    static const char* kLevelName[] = {"DEBUG", "INFO ", "WARN ", "ERROR"};
    std::string line = "[" + NowIso() + "][" + std::string(kLevelName[static_cast<int>(level)]) +
                       "][" + module + "] " + message + "\r\n";
    {
        std::lock_guard<std::mutex> lock(Mutex());
        std::wstring path = Path();
        if (path.empty()) {
            path = ProgramDataDir() + L"\\Logs\\starlings.log";
            ::CreateDirectoryW(ProgramDataDir().c_str(), nullptr);
            ::CreateDirectoryW((ProgramDataDir() + L"\\Logs").c_str(), nullptr);
            Path() = path;
        }
        HANDLE h = ::CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            ::WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
            ::CloseHandle(h);
        }
    }
    OutputDebugStringA(line.c_str());
}

// ---------------------------------------------------------------------------
// 字符串与错误
// ---------------------------------------------------------------------------
std::string Utf8FromWide(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring WideFromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string LastErrorString(DWORD err) {
    wchar_t* raw = nullptr;
    DWORD n = ::FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                               FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err,
                               MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                               reinterpret_cast<LPWSTR>(&raw), 0, nullptr);
    std::string out;
    if (n > 0 && raw) {
        out = Utf8FromWide(std::wstring(raw, n));
        ::LocalFree(raw);
        while (!out.empty() && (out.back() == '\r' || out.back() == '\n')) out.pop_back();
    } else {
        out = "Win32 error " + std::to_string(err);
    }
    return out;
}

std::string NowIso() {
    SYSTEMTIME st = {};
    ::GetLocalTime(&st);
    char buf[64] = {};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03d",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}

// ---------------------------------------------------------------------------
// Json：序列化
// ---------------------------------------------------------------------------
Json& Json::operator[](const std::string& key) {
    if (type != Type::Object) { type = Type::Object; obj.clear(); }
    return obj[key];
}

const Json& Json::operator[](const std::string& key) const {
    static const Json kNull;
    const Json* found = find(key);
    return found ? *found : kNull;
}

const Json* Json::find(const std::string& key) const {
    if (type != Type::Object) return nullptr;
    auto it = obj.find(key);
    return it == obj.end() ? nullptr : &it->second;
}

std::string Json::asString(const std::string& fallback) const {
    return type == Type::String ? str : fallback;
}
double Json::asNumber(double fallback) const {
    return type == Type::Number ? num : fallback;
}
bool Json::asBool(bool fallback) const {
    return type == Type::Bool ? b : fallback;
}
void Json::push(Json value) {
    if (type != Type::Array) { type = Type::Array; arr.clear(); }
    arr.push_back(std::move(value));
}

void Json::escape(const std::string& in, std::string& out) {
    out += '"';
    for (unsigned char c : in) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    out += '"';
}

std::string Json::dump() const {
    std::string out;
    switch (type) {
    case Type::Null: return "null";
    case Type::Bool: return b ? "true" : "false";
    case Type::Number: {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.17g", num);
        return buf;
    }
    case Type::String: escape(str, out); return out;
    case Type::Array: {
        out += '[';
        for (size_t i = 0; i < arr.size(); ++i) {
            if (i) out += ',';
            out += arr[i].dump();
        }
        out += ']';
        return out;
    }
    case Type::Object: {
        out += '{';
        bool first = true;
        for (const auto& kv : obj) {
            if (!first) out += ',';
            first = false;
            escape(kv.first, out);
            out += ':';
            out += kv.second.dump();
        }
        out += '}';
        return out;
    }
    }
    return "null";
}

// ---------------------------------------------------------------------------
// Json：递归下降解析
// ---------------------------------------------------------------------------
namespace {
class JsonParser {
public:
    JsonParser(const std::string& s) : s_(s) {}
    bool parse(Json& out, std::string* err) {
        skip();
        if (!value(out)) { if (err) *err = "invalid JSON at offset " + std::to_string(pos_); return false; }
        skip();
        return pos_ == s_.size();
    }
private:
    void skip() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) ++pos_;
    }
    bool literal(const char* lit) {
        size_t n = std::strlen(lit);
        if (s_.compare(pos_, n, lit) != 0) return false;
        pos_ += n;
        return true;
    }
    bool value(Json& out) {
        skip();
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '{') return object(out);
        if (c == '[') return array(out);
        if (c == '"') {
            std::string str;
            if (!string(str)) return false;
            out = Json::String(std::move(str));
            return true;
        }
        if (c == 't') { if (!literal("true")) return false; out = Json::Bool(true); return true; }
        if (c == 'f') { if (!literal("false")) return false; out = Json::Bool(false); return true; }
        if (c == 'n') { if (!literal("null")) return false; out = Json::Null(); return true; }
        return number(out);
    }
    bool hex4(uint32_t& v) {
        if (pos_ + 4 > s_.size()) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }
    static void appendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) out += static_cast<char>(cp);
        else if (cp <= 0x7FF) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp <= 0xFFFF) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }
    bool string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char e = s_[pos_++];
                switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() &&
                        s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        uint32_t lo = 0;
                        if (!hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) return false;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    }
                    appendUtf8(out, cp);
                    break;
                }
                default: return false;
                }
            } else {
                out += c;
            }
        }
        return false;
    }
    bool number(Json& out) {
        size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ == start) return false;
        try { out = Json::Number(std::stod(s_.substr(start, pos_ - start))); }
        catch (...) { return false; }
        return true;
    }
    bool array(Json& out) {
        ++pos_;
        out = Json::Array();
        skip();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        for (;;) {
            Json v;
            if (!value(v)) return false;
            out.push(std::move(v));
            skip();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ']') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }
    bool object(Json& out) {
        ++pos_;
        out = Json::Object();
        skip();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        for (;;) {
            std::string key;
            if (!string(key)) return false;
            skip();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            Json v;
            if (!value(v)) return false;
            out.obj[std::move(key)] = std::move(v);
            skip();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == '}') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }
    const std::string& s_;
    size_t pos_ = 0;
};
} // namespace

std::optional<Json> Json::parse(const std::string& text, std::string* error) {
    JsonParser p(text);
    Json out;
    if (!p.parse(out, error)) return std::nullopt;
    return out;
}

// ---------------------------------------------------------------------------
// BCrypt / DPAPI / Base64
// ---------------------------------------------------------------------------
std::vector<uint8_t> RandomBytes(size_t count) {
    std::vector<uint8_t> buf(count, 0);
    if (count == 0) return buf;
    NTSTATUS st = ::BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(st)) {
        LogW("Crypto", "BCryptGenRandom failed, NTSTATUS=0x" + std::to_string(static_cast<uint32_t>(st)));
        return {};
    }
    return buf;
}

bool Sha256(const void* data, size_t size, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    NTSTATUS st = ::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st)) { LogE("Crypto", "BCryptOpenAlgorithmProvider(SHA256) failed"); return false; }
    DWORD hashLen = 0, objLen = 0;
    st = ::BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &objLen, 0);
    if (!BCRYPT_SUCCESS(st) || hashLen != 32) {
        ::BCryptCloseAlgorithmProvider(alg, 0);
        LogE("Crypto", "BCryptGetProperty(BCRYPT_HASH_LENGTH) failed");
        return false;
    }
    st = ::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0);
    if (BCRYPT_SUCCESS(st)) {
        st = ::BCryptHashData(hash, static_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(size), 0);
        if (BCRYPT_SUCCESS(st)) st = ::BCryptFinishHash(hash, out, 32, 0);
        ::BCryptDestroyHash(hash);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    if (!BCRYPT_SUCCESS(st)) {
        LogE("Crypto", "BCrypt SHA256 failed, NTSTATUS=0x" + std::to_string(static_cast<uint32_t>(st)));
        return false;
    }
    return true;
}

std::string Sha256Hex(const void* data, size_t size) {
    uint8_t digest[32] = {};
    if (!Sha256(data, size, digest)) return {};
    static const char* kHex = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (uint8_t b : digest) { hex += kHex[b >> 4]; hex += kHex[b & 0xF]; }
    return hex;
}

std::string Sha256File(const std::wstring& path) {
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    ScopedHandle guard(h);
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (!BCRYPT_SUCCESS(::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return {};
    DWORD objLen = 0;
    ::BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &objLen, 0);
    if (objLen != 32 || !BCRYPT_SUCCESS(::BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0))) {
        ::BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }
    std::vector<uint8_t> buf(64 * 1024);
    for (;;) {
        DWORD read = 0;
        if (!::ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr)) {
            LogW("Crypto", "ReadFile failed during SHA256: " + LastErrorString(::GetLastError()));
            ::BCryptDestroyHash(hash);
            ::BCryptCloseAlgorithmProvider(alg, 0);
            return {};
        }
        if (read == 0) break;
        NTSTATUS st = ::BCryptHashData(hash, buf.data(), read, 0);
        if (!BCRYPT_SUCCESS(st)) {
            ::BCryptDestroyHash(hash);
            ::BCryptCloseAlgorithmProvider(alg, 0);
            return {};
        }
    }
    uint8_t digest[32] = {};
    bool ok = BCRYPT_SUCCESS(::BCryptFinishHash(hash, digest, 32, 0));
    ::BCryptDestroyHash(hash);
    ::BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return {};
    static const char* kHex = "0123456789abcdef";
    std::string hex;
    for (uint8_t b : digest) { hex += kHex[b >> 4]; hex += kHex[b & 0xF]; }
    return hex;
}

std::string Base64Encode(const std::vector<uint8_t>& data) {
    static const char* kTable = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) | data[i + 2];
        out += kTable[(v >> 18) & 63]; out += kTable[(v >> 12) & 63];
        out += kTable[(v >> 6) & 63];  out += kTable[v & 63];
        i += 3;
    }
    size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out += kTable[(v >> 18) & 63]; out += kTable[(v >> 12) & 63]; out += "==";
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8);
        out += kTable[(v >> 18) & 63]; out += kTable[(v >> 12) & 63];
        out += kTable[(v >> 6) & 63];  out += '=';
    }
    return out;
}

std::optional<std::vector<uint8_t>> Base64Decode(const std::string& text) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;
    for (char c : text) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        int v = val(c);
        if (v < 0) return std::nullopt;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

bool DpapiProtect(const std::vector<uint8_t>& plain, std::vector<uint8_t>& protectedData) {
    if (plain.empty()) return false;
    DATA_BLOB in{ static_cast<DWORD>(plain.size()), const_cast<BYTE*>(plain.data()) };
    DATA_BLOB out{ 0, nullptr };
    // CRYPTPROTECT_LOCAL_MACHINE：SYSTEM 服务与管理员级 UI 均可解封同一密钥。
    if (!::CryptProtectData(&in, L"StarlingsEndpointSecurity.QuarantineKey.v1", nullptr, nullptr, nullptr,
                            CRYPTPROTECT_LOCAL_MACHINE, &out)) {
        LogE("Crypto", "CryptProtectData failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    protectedData.assign(out.pbData, out.pbData + out.cbData);
    ::LocalFree(out.pbData);
    // 不修改调用方缓冲区：调用方在加密完成后自行清零密钥。
    return true;
}

bool DpapiUnprotect(const std::vector<uint8_t>& protectedData, std::vector<uint8_t>& plain) {
    if (protectedData.empty()) return false;
    DATA_BLOB in{ static_cast<DWORD>(protectedData.size()), const_cast<BYTE*>(protectedData.data()) };
    DATA_BLOB out{ 0, nullptr };
    if (!::CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out)) {
        LogE("Crypto", "CryptUnprotectData failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    plain.assign(out.pbData, out.pbData + out.cbData);
    ::LocalFree(out.pbData);
    return true;
}

// ---------------------------------------------------------------------------
// EventBus
// ---------------------------------------------------------------------------
Json EventRecord::ToJson() const {
    Json j = Json::Object();
    j["type"] = Json::String(type);
    j["level"] = Json::String(level);
    j["message"] = Json::String(message);
    j["path"] = Json::String(path);
    j["threat"] = Json::String(threat);
    j["timestamp"] = Json::String(timestamp.empty() ? NowIso() : timestamp);
    return j;
}

void EventBus::Subscribe(Sink sink) {
    std::lock_guard<std::mutex> lock(mu_);
    sinks_.push_back(std::move(sink));
}

void EventBus::Publish(EventRecord record) {
    std::vector<Sink> copy;
    {
        std::lock_guard<std::mutex> lock(mu_);
        copy = sinks_;
    }
    for (const auto& sink : copy) {
        try { sink(record); } catch (...) { LogW("EventBus", "Sink threw an exception"); }
    }
}

} // namespace av
