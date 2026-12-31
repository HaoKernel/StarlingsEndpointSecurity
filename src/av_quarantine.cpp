#include "av_quarantine.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iterator>

namespace av {

Json QuarantineItem::ToJson() const {
    Json j = Json::Object();
    j["id"] = Json::String(id);
    j["original_path"] = Json::String(originalPath);
    j["file_name"] = Json::String(fileName);
    j["quarantine_date"] = Json::String(quarantinedAt);
    j["file_size"] = Json::Number(static_cast<double>(size));
    j["threat_name"] = Json::String(threatName);
    j["threat_level"] = Json::String(threatLevel);
    j["sha256"] = Json::String(sha256);
    j["nonce"] = Json::String(nonceB64);
    j["tag"] = Json::String(tagB64);
    j["key_dpapi"] = Json::String(keyDpapiB64);
    return j;
}

QuarantineItem QuarantineItem::FromJson(const Json& j) {
    QuarantineItem item;
    item.id = j["id"].asString();
    item.originalPath = j["original_path"].asString();
    item.fileName = j["file_name"].asString();
    item.quarantinedAt = j["quarantine_date"].asString();
    item.size = static_cast<uint64_t>(j["file_size"].asNumber());
    item.threatName = j["threat_name"].asString();
    item.threatLevel = j["threat_level"].asString();
    item.sha256 = j["sha256"].asString();
    item.nonceB64 = j["nonce"].asString();
    item.tagB64 = j["tag"].asString();
    item.keyDpapiB64 = j["key_dpapi"].asString();
    return item;
}

QuarantineManager::QuarantineManager(std::wstring dir) : dir_(std::move(dir)) {}

bool QuarantineManager::Init() {
    std::error_code ec;
    if (!std::filesystem::exists(dir_, ec)) {
        if (!std::filesystem::create_directories(dir_, ec)) {
            LogE("Quarantine", "CreateDirectory failed: " + Utf8FromWide(dir_) + " - " + ec.message());
            return false;
        }
    }
    LogI("Quarantine", "Quarantine directory ready: " + Utf8FromWide(dir_));
    return true;
}

std::wstring QuarantineManager::QuarantinePath(const std::string& id) const {
    return dir_ + L"\\" + WideFromUtf8(id) + L".quarantine";
}

std::wstring QuarantineManager::MetaPath(const std::string& id) const {
    return dir_ + L"\\" + WideFromUtf8(id) + L".json";
}

bool QuarantineManager::AesGcmEncrypt(const std::vector<uint8_t>& key,
                                      const std::vector<uint8_t>& nonce,
                                      const std::vector<uint8_t>& plain,
                                      std::vector<uint8_t>& cipher,
                                      std::vector<uint8_t>& tag) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    NTSTATUS st = ::BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st)) { LogE("Quarantine", "Open AES provider failed"); return false; }
    st = ::BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                             reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                             static_cast<ULONG>(sizeof(wchar_t) * (std::wcslen(BCRYPT_CHAIN_MODE_GCM) + 1)), 0);
    if (BCRYPT_SUCCESS(st)) {
        st = ::BCryptGenerateSymmetricKey(alg, &hKey, nullptr, 0,
                                          const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0);
    }
    if (!BCRYPT_SUCCESS(st)) {
        ::BCryptCloseAlgorithmProvider(alg, 0);
        LogE("Quarantine", "Generate AES-GCM key failed");
        return false;
    }
    tag.assign(16, 0);
    cipher.assign(std::max<size_t>(1, plain.size()), 0);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce.data());
    info.cbNonce = static_cast<ULONG>(nonce.size());
    info.pbTag = tag.data();
    info.cbTag = static_cast<ULONG>(tag.size());
    DWORD done = 0;
    st = ::BCryptEncrypt(hKey, plain.empty() ? nullptr : const_cast<PUCHAR>(plain.data()),
                         static_cast<ULONG>(plain.size()), &info, nullptr, 0,
                         cipher.data(), static_cast<ULONG>(cipher.size()), &done, 0);
    ::BCryptDestroyKey(hKey);
    ::BCryptCloseAlgorithmProvider(alg, 0);
    if (!BCRYPT_SUCCESS(st) || done != plain.size()) {
        LogE("Quarantine", "BCryptEncrypt(GCM) failed, NTSTATUS=0x" +
                           std::to_string(static_cast<uint32_t>(st)));
        return false;
    }
    cipher.resize(done);
    return true;
}

bool QuarantineManager::AesGcmDecrypt(const std::vector<uint8_t>& key,
                                      const std::vector<uint8_t>& nonce,
                                      const std::vector<uint8_t>& cipher,
                                      const std::vector<uint8_t>& tag,
                                      std::vector<uint8_t>& plain) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    NTSTATUS st = ::BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st)) { LogE("Quarantine", "Open AES provider failed"); return false; }
    st = ::BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                             reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                             static_cast<ULONG>(sizeof(wchar_t) * (std::wcslen(BCRYPT_CHAIN_MODE_GCM) + 1)), 0);
    if (BCRYPT_SUCCESS(st)) {
        st = ::BCryptGenerateSymmetricKey(alg, &hKey, nullptr, 0,
                                          const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0);
    }
    if (!BCRYPT_SUCCESS(st)) {
        ::BCryptCloseAlgorithmProvider(alg, 0);
        LogE("Quarantine", "Generate AES-GCM key failed");
        return false;
    }
    plain.assign(std::max<size_t>(1, cipher.size()), 0);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce.data());
    info.cbNonce = static_cast<ULONG>(nonce.size());
    info.pbTag = const_cast<PUCHAR>(tag.data());
    info.cbTag = static_cast<ULONG>(tag.size());
    DWORD done = 0;
    st = ::BCryptDecrypt(hKey, cipher.empty() ? nullptr : const_cast<PUCHAR>(cipher.data()),
                         static_cast<ULONG>(cipher.size()), &info, nullptr, 0,
                         plain.data(), static_cast<ULONG>(plain.size()), &done, 0);
    ::BCryptDestroyKey(hKey);
    ::BCryptCloseAlgorithmProvider(alg, 0);
    if (!BCRYPT_SUCCESS(st) || done != cipher.size()) {
        LogE("Quarantine", "BCryptDecrypt(GCM) failed (tag mismatch?), NTSTATUS=0x" +
                           std::to_string(static_cast<uint32_t>(st)));
        plain.clear();
        return false;
    }
    plain.resize(done);
    return true;
}

bool QuarantineManager::SecureOverwrite(const std::wstring& path, int passes) {
    ScopedHandle file(::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) return false;
    LARGE_INTEGER size = {};
    if (!::GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0) return false;
    std::vector<uint8_t> chunk(static_cast<size_t>(std::min<int64_t>(size.QuadPart, 64 * 1024)));
    for (int p = 0; p < passes; ++p) {
        LARGE_INTEGER zero = {};
        if (!::SetFilePointerEx(file.get(), zero, nullptr, FILE_BEGIN)) return false;
        int64_t remaining = size.QuadPart;
        while (remaining > 0) {
            auto rnd = RandomBytes(chunk.size());
            if (rnd.size() != chunk.size()) return false;
            DWORD toWrite = static_cast<DWORD>(std::min<int64_t>(remaining, chunk.size()));
            DWORD written = 0;
            if (!::WriteFile(file.get(), rnd.data(), toWrite, &written, nullptr) || written != toWrite)
                return false;
            remaining -= written;
        }
        if (!::FlushFileBuffers(file.get())) return false;
    }
    file.reset();
    return ::DeleteFileW(path.c_str()) != FALSE;
}

bool QuarantineManager::Quarantine(const std::wstring& path, const std::string& threatName,
                                   const std::string& threatLevel, QuarantineItem& out) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        LogW("Quarantine", "Source not a regular file: " + Utf8FromWide(path));
        return false;
    }
    ScopedHandle src(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!src) {
        LogW("Quarantine", "Open source failed: " + Utf8FromWide(path) + " - " + LastErrorString(::GetLastError()));
        return false;
    }
    LARGE_INTEGER li = {};
    if (!::GetFileSizeEx(src.get(), &li) || li.QuadPart < 0 || li.QuadPart > 256LL * 1024 * 1024) {
        LogW("Quarantine", "File size invalid or > 256MB: " + Utf8FromWide(path));
        return false;
    }
    std::vector<uint8_t> plain(static_cast<size_t>(li.QuadPart));
    size_t off = 0;
    while (off < plain.size()) {
        DWORD got = 0;
        if (!::ReadFile(src.get(), plain.data() + off,
                        static_cast<DWORD>(std::min<size_t>(plain.size() - off, 64 * 1024)),
                        &got, nullptr) || got == 0) {
            LogE("Quarantine", "Read source failed: " + Utf8FromWide(path));
            return false;
        }
        off += got;
    }
    src.reset();

    auto key = RandomBytes(32);
    auto nonce = RandomBytes(12);
    if (key.size() != 32 || nonce.size() != 12) return false;
    std::vector<uint8_t> keyDpapi;
    if (!DpapiProtect(key, keyDpapi)) return false;
    std::vector<uint8_t> cipher, tag;
    if (!AesGcmEncrypt(key, nonce, plain, cipher, tag)) return false;
    SecureZeroMemory(key.data(), key.size());

    uint64_t ts = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    // Base64 可能包含 '/'（Windows 路径分隔符），转换为文件系统安全字符。
    std::string token = Base64Encode(RandomBytes(6));
    for (char& c : token) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    token.erase(std::remove(token.begin(), token.end(), '='), token.end());
    std::string id = std::to_string(ts) + "_" + token;

    std::wstring qPath = QuarantinePath(id);
    std::wstring mPath = MetaPath(id);
    {
        ScopedHandle dst(::CreateFileW(qPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!dst) {
            LogE("Quarantine", "Create quarantine file failed: " + LastErrorString(::GetLastError()));
            return false;
        }
        size_t woff = 0;
        while (woff < cipher.size()) {
            DWORD written = 0;
            if (!::WriteFile(dst.get(), cipher.data() + woff,
                             static_cast<DWORD>(std::min<size_t>(cipher.size() - woff, 64 * 1024)),
                             &written, nullptr) || written == 0) {
                LogE("Quarantine", "Write quarantine file failed");
                ::DeleteFileW(qPath.c_str());
                return false;
            }
            woff += written;
        }
    }
    std::filesystem::path fp(path);
    out = {};
    out.id = id;
    out.originalPath = Utf8FromWide(path);
    out.fileName = Utf8FromWide(fp.filename().wstring());
    out.quarantinedAt = NowIso();
    out.size = static_cast<uint64_t>(plain.size());
    out.threatName = threatName;
    out.threatLevel = threatLevel;
    out.sha256 = Sha256Hex(plain.data(), plain.size());
    out.nonceB64 = Base64Encode(nonce);
    out.tagB64 = Base64Encode(tag);
    out.keyDpapiB64 = Base64Encode(keyDpapi);

    std::ofstream meta(mPath, std::ios::binary | std::ios::trunc);
    if (!meta) {
        LogE("Quarantine", "Create metadata file failed");
        ::DeleteFileW(qPath.c_str());
        return false;
    }
    meta << out.ToJson().dump();
    meta.close();
    if (!meta) {
        ::DeleteFileW(qPath.c_str());
        ::DeleteFileW(mPath.c_str());
        return false;
    }
    if (!::DeleteFileW(path.c_str())) {
        LogW("Quarantine", "Original file locked, cannot delete yet: " + Utf8FromWide(path) +
                           " - " + LastErrorString(::GetLastError()));
        ::DeleteFileW(qPath.c_str());
        ::DeleteFileW(mPath.c_str());
        return false;
    }
    LogI("Quarantine", "Quarantined " + out.originalPath + " -> " + id + " [" + threatName + "]");
    return true;
}

std::vector<QuarantineItem> QuarantineManager::List() const {
    std::vector<QuarantineItem> items;
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(dir_, ec)) {
        if (ec) break;
        if (entry.path().extension() != L".json") continue;
        std::ifstream f(entry.path(), std::ios::binary);
        if (!f) continue;
        std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        auto j = Json::parse(text);
        if (!j) continue;
        items.push_back(QuarantineItem::FromJson(*j));
    }
    std::sort(items.begin(), items.end(), [](const QuarantineItem& a, const QuarantineItem& b) {
        return a.quarantinedAt > b.quarantinedAt;
    });
    return items;
}

bool QuarantineManager::Get(const std::string& id, QuarantineItem& out) const {
    if (id.empty() || id.find("..") != std::string::npos || id.find('\\') != std::string::npos ||
        id.find('/') != std::string::npos) return false;
    std::ifstream f(MetaPath(id), std::ios::binary);
    if (!f) return false;
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    auto j = Json::parse(text);
    if (!j) return false;
    out = QuarantineItem::FromJson(*j);
    return out.id == id;
}

bool QuarantineManager::Restore(const std::string& id) {
    QuarantineItem item;
    if (!Get(id, item)) return false;
    auto keyDpapi = Base64Decode(item.keyDpapiB64);
    auto nonce = Base64Decode(item.nonceB64);
    auto tag = Base64Decode(item.tagB64);
    if (!keyDpapi || !nonce || !tag || nonce->size() != 12 || tag->size() != 16) return false;
    std::vector<uint8_t> key;
    if (!DpapiUnprotect(*keyDpapi, key) || key.size() != 32) return false;

    std::ifstream qf(QuarantinePath(id), std::ios::binary);
    if (!qf) return false;
    std::vector<uint8_t> cipher((std::istreambuf_iterator<char>(qf)), std::istreambuf_iterator<char>());
    qf.close();
    std::vector<uint8_t> plain;
    if (!AesGcmDecrypt(key, *nonce, cipher, *tag, plain)) return false;
    SecureZeroMemory(key.data(), key.size());

    std::wstring dest = WideFromUtf8(item.originalPath);
    std::error_code ec;
    if (dest.empty() || dest.find(L"..") != std::wstring::npos) return false;
    std::filesystem::path dp(dest);
    if (dp.has_parent_path()) std::filesystem::create_directories(dp.parent_path(), ec);
    {
        ScopedHandle out(::CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!out) {
            LogE("Quarantine", "Restore target already exists or cannot create: " + item.originalPath);
            return false;
        }
        size_t off = 0;
        while (off < plain.size()) {
            DWORD written = 0;
            if (!::WriteFile(out.get(), plain.data() + off,
                             static_cast<DWORD>(std::min<size_t>(plain.size() - off, 64 * 1024)),
                             &written, nullptr) || written == 0) {
                LogE("Quarantine", "Write restored file failed");
                ::DeleteFileW(dest.c_str());
                return false;
            }
            off += written;
        }
    }
    ::DeleteFileW(QuarantinePath(id).c_str());
    ::DeleteFileW(MetaPath(id).c_str());
    LogI("Quarantine", "Restored " + id + " -> " + item.originalPath);
    return true;
}

bool QuarantineManager::Delete(const std::string& id) {
    QuarantineItem item;
    if (!Get(id, item)) return false;
    bool q = ::DeleteFileW(QuarantinePath(id).c_str()) != FALSE;
    bool m = ::DeleteFileW(MetaPath(id).c_str()) != FALSE;
    LogI("Quarantine", "Deleted quarantine item " + id + " (cipher=" + (q ? "ok" : "fail") +
                       ", meta=" + (m ? "ok" : "fail") + ")");
    return q && m;
}

bool QuarantineManager::Destroy(const std::string& id) {
    QuarantineItem item;
    if (!Get(id, item)) return false;
    std::wstring qPath = QuarantinePath(id);
    bool ok = SecureOverwrite(qPath, 3);
    bool meta = ::DeleteFileW(MetaPath(id).c_str()) != FALSE;
    LogI("Quarantine", "Securely destroyed " + id + " (overwrite=" + (ok ? "ok" : "failed") +
                       ", meta=" + (meta ? "ok" : "failed") + ")");
    return ok && meta;
}

} // namespace av
