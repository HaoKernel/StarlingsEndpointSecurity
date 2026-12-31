#pragma once

// 隔离区：AES-256-GCM 加密存储 + DPAPI 保护密钥 + JSON 元数据。
// 目录与 JSON 结构参考 MelixLab/XIGUASecurity10x 的
// antivirus-ui/src-tauri/src/quarantine.rs::QuarantineManager；
// 加密由参考项目的循环 XOR（密钥与密文同目录）升级为 AES-GCM + DPAPI。
// 彻底销毁（随机覆写）参考 87owo/PYAS 的 PYAS_Shredder.py::_overwrite_file。

#include "av_common.h"

namespace av {

struct QuarantineItem {
    std::string id;
    std::string originalPath;   // UTF-8
    std::string fileName;
    std::string quarantinedAt;
    uint64_t size = 0;
    std::string threatName;
    std::string threatLevel;
    std::string sha256;
    std::string nonceB64;
    std::string tagB64;
    std::string keyDpapiB64;

    Json ToJson() const;
    static QuarantineItem FromJson(const Json& j);
};

class QuarantineManager {
public:
    explicit QuarantineManager(std::wstring dir = ProgramDataDir() + L"\\Quarantine");
    bool Init();

    // 读取原文件 -> AES-GCM 加密写入 <id>.quarantine -> 写 <id>.json -> 删除原文件。
    bool Quarantine(const std::wstring& path, const std::string& threatName,
                    const std::string& threatLevel, QuarantineItem& out);
    std::vector<QuarantineItem> List() const;
    bool Get(const std::string& id, QuarantineItem& out) const;
    bool Restore(const std::string& id);
    bool Delete(const std::string& id);
    bool Destroy(const std::string& id);

    std::wstring Dir() const { return dir_; }

private:
    std::wstring QuarantinePath(const std::string& id) const;
    std::wstring MetaPath(const std::string& id) const;
    static bool AesGcmEncrypt(const std::vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                              const std::vector<uint8_t>& plain, std::vector<uint8_t>& cipher,
                              std::vector<uint8_t>& tag);
    static bool AesGcmDecrypt(const std::vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                              const std::vector<uint8_t>& cipher, const std::vector<uint8_t>& tag,
                              std::vector<uint8_t>& plain);
    static bool SecureOverwrite(const std::wstring& path, int passes);

    std::wstring dir_;
};

} // namespace av
