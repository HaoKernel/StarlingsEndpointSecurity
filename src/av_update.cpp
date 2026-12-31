#include "av_update.h"

#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <vector>

#pragma comment(lib, "winhttp.lib")

namespace av {

namespace {
struct WinHttpHandle {
    HINTERNET h = nullptr;
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET v) : h(v) {}
    ~WinHttpHandle() { if (h) ::WinHttpCloseHandle(h); }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    HINTERNET get() const { return h; }
    explicit operator bool() const { return h != nullptr; }
};

bool ParseUrl(const std::wstring& url, URL_COMPONENTSW& uc, std::wstring& host,
              std::wstring& path, bool& https) {
    wchar_t scheme[32] = {};
    wchar_t hostBuf[256] = {};
    wchar_t pathBuf[4096] = {};
    wchar_t extraBuf[1024] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszScheme = scheme; uc.dwSchemeLength = 32;
    uc.lpszHostName = hostBuf; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = pathBuf; uc.dwUrlPathLength = 4096;
    uc.lpszExtraInfo = extraBuf; uc.dwExtraInfoLength = 1024;
    if (!::WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &uc)) {
        LogW("Update", "WinHttpCrackUrl failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    if (uc.nPort == 0) uc.nPort = https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    host.assign(hostBuf, uc.dwHostNameLength);
    path.assign(pathBuf, uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength > 0 && uc.lpszExtraInfo) path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (path.empty()) path = L"/";
    https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    return !host.empty();
}

bool HttpRequest(const std::string& url, int timeoutMs,
                 std::function<bool(const uint8_t*, size_t, uint64_t, uint64_t)> onChunk,
                 std::string* error) {
    std::wstring wurl = WideFromUtf8(url);
    URL_COMPONENTSW uc = {};
    std::wstring host, path;
    bool https = (wurl.rfind(L"https://", 0) == 0);
    if (!ParseUrl(wurl, uc, host, path, https)) {
        if (error) *error = "invalid URL";
        return false;
    }

    WinHttpHandle session(::WinHttpOpen(L"StarlingsEndpointSecurity/1000",
                                        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        if (error) *error = "WinHttpOpen failed: " + LastErrorString(::GetLastError());
        return false;
    }
    ::WinHttpSetTimeouts(session.get(), timeoutMs, timeoutMs, timeoutMs, timeoutMs);

    WinHttpHandle connect(::WinHttpConnect(session.get(), host.c_str(), uc.nPort, 0));
    if (!connect) {
        if (error) *error = "WinHttpConnect failed: " + LastErrorString(::GetLastError());
        return false;
    }
    DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;
    WinHttpHandle req(::WinHttpOpenRequest(connect.get(), L"GET", path.c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
    if (!req) {
        if (error) *error = "WinHttpOpenRequest failed: " + LastErrorString(::GetLastError());
        return false;
    }
    if (!::WinHttpSendRequest(req.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                              WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        if (error) *error = "WinHttpSendRequest failed: " + LastErrorString(::GetLastError());
        return false;
    }
    if (!::WinHttpReceiveResponse(req.get(), nullptr)) {
        if (error) *error = "WinHttpReceiveResponse failed: " + LastErrorString(::GetLastError());
        return false;
    }
    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!::WinHttpQueryHeaders(req.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                               WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                               WINHTTP_NO_HEADER_INDEX) || status < 200 || status >= 300) {
        if (error) *error = "HTTP status " + std::to_string(status);
        LogW("Update", "HTTP request failed: " + *error + " url=" + url);
        return false;
    }
    DWORD total = 0;
    DWORD totalSize = sizeof(total);
    ::WinHttpQueryHeaders(req.get(), WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                          WINHTTP_HEADER_NAME_BY_INDEX, &total, &totalSize, WINHTTP_NO_HEADER_INDEX);
    uint64_t received = 0;
    for (;;) {
        DWORD available = 0;
        if (!::WinHttpQueryDataAvailable(req.get(), &available)) {
            if (error) *error = "WinHttpQueryDataAvailable failed: " + LastErrorString(::GetLastError());
            return false;
        }
        if (available == 0) break;
        std::vector<uint8_t> buf(std::min<DWORD>(available, 64 * 1024));
        DWORD got = 0;
        if (!::WinHttpReadData(req.get(), buf.data(), static_cast<DWORD>(buf.size()), &got) || got == 0) {
            if (error) *error = "WinHttpReadData failed: " + LastErrorString(::GetLastError());
            return false;
        }
        received += got;
        if (onChunk && !onChunk(buf.data(), got, received, total)) {
            if (error) *error = "download cancelled or write failed";
            return false;
        }
    }
    return true;
}
} // namespace

Json UpdateInfo::ToJson() const {
    Json j = Json::Object();
    j["build_version"] = Json::String(buildVersion);
    j["current_build"] = Json::String(kBuildVersion);
    j["setup_download_url"] = Json::String(setupDownloadUrl);
    j["has_download"] = Json::Bool(HasDownload());
    j["newer"] = Json::Bool(UpdateChecker::IsNewer(buildVersion));
    j["checked_at"] = Json::String(checkedAt);
    j["error"] = Json::String(error);
    return j;
}

std::string UpdateChecker::VersionUrl() {
    wchar_t buf[1024] = {};
    DWORD n = ::GetEnvironmentVariableW(L"SES_VERSION_URL", buf, 1024);
    if (n > 0 && n < 1024) return Utf8FromWide(std::wstring(buf, n));
    return kVersionUrl;
}

bool UpdateChecker::Check(UpdateInfo& info, int timeoutMs) const {
    info = UpdateInfo{};
    info.checkedAt = NowIso();
    std::string body;
    std::string err;
    bool ok = HttpRequest(VersionUrl(), timeoutMs,
        [&](const uint8_t* data, size_t len, uint64_t, uint64_t) {
            if (body.size() + len > 1024 * 1024) return false;
            body.append(reinterpret_cast<const char*>(data), len);
            return true;
        }, &err);
    if (!ok) {
        info.error = err;
        LogW("Update", "Check version failed: " + err);
        return false;
    }
    auto parsed = Json::parse(body);
    if (!parsed || parsed->type != Json::Type::Array || parsed->arr.empty()) {
        info.error = "version.json is not a non-empty JSON array";
        LogW("Update", info.error);
        return false;
    }
    const Json& first = parsed->arr[0];
    info.buildVersion = first["buildversion"].asString();
    info.setupDownloadUrl = first["setupdownloadurl"].asString();
    if (info.buildVersion.empty()) {
        info.error = "missing buildversion field";
        return false;
    }
    LogI("Update", "Version check: remote build=" + info.buildVersion +
                   ", current build=" + kBuildVersion +
                   ", download=" + (info.HasDownload() ? info.setupDownloadUrl : "null"));
    return true;
}

bool UpdateChecker::IsNewer(const std::string& remoteBuild) {
    auto digits = [](const std::string& s) {
        return !s.empty() && std::all_of(s.begin(), s.end(),
            [](unsigned char c) { return std::isdigit(c) != 0; });
    };
    if (digits(remoteBuild) && digits(kBuildVersion)) {
        try {
            return std::stoull(remoteBuild) > std::stoull(kBuildVersion);
        } catch (...) {}
    }
    return remoteBuild != kBuildVersion;
}

bool UpdateChecker::Download(const std::string& url, const std::wstring& destPath,
                             std::function<void(uint64_t, uint64_t)> progress, int timeoutMs) {
    if (url.empty() || url == "null") return false;
    if (url.rfind("https://", 0) != 0 && url.rfind("http://", 0) != 0) {
        LogW("Update", "Unsupported download scheme: " + url);
        return false;
    }
    std::error_code ec;
    std::filesystem::path dp(destPath);
    if (dp.has_parent_path()) std::filesystem::create_directories(dp.parent_path(), ec);
    ScopedHandle file(::CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        LogE("Update", "CreateFileW failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    constexpr uint64_t kMaxDownload = 256ULL * 1024 * 1024;
    bool ok = HttpRequest(url, timeoutMs,
        [&](const uint8_t* data, size_t len, uint64_t received, uint64_t total) {
            if (received > kMaxDownload) return false;
            DWORD off = 0;
            while (off < len) {
                DWORD written = 0;
                if (!::WriteFile(file.get(), data + off, static_cast<DWORD>(len - off),
                                 &written, nullptr) || written == 0) return false;
                off += written;
            }
            if (progress) progress(received, total);
            return true;
        }, nullptr);
    file.reset();
    if (!ok) {
        ::DeleteFileW(destPath.c_str());
        LogW("Update", "Download failed: " + url);
    } else {
        LogI("Update", "Downloaded update to " + Utf8FromWide(destPath));
    }
    return ok;
}

} // namespace av
