#pragma once

// 版本更新模块：从 version.json 读取 buildversion 与 setupdownloadurl。
// 默认地址：https://github.com/HaoKernel/StarlingsEndpointSecurity/raw/refs/heads/main/version.json
// 可通过环境变量 SES_VERSION_URL 指向国内镜像，便于网络受限环境使用。
// 全部使用 Windows 公开 WinHTTP API，带超时、错误日志与失败降级。

#include "av_common.h"

#include <functional>
#include <string>

namespace av {

struct UpdateInfo {
    std::string buildVersion;
    std::string setupDownloadUrl;
    std::string checkedAt;
    std::string error;

    // version.json 示例中 "setupdownloadurl":"null" 表示暂无安装包发布。
    bool HasDownload() const {
        return !setupDownloadUrl.empty() && setupDownloadUrl != "null" &&
               setupDownloadUrl != "None" && setupDownloadUrl != "[]";
    }
    Json ToJson() const;
};

class UpdateChecker {
public:
    // 读取 version.json 数组首元素；失败时返回 false 并填充 info.error。
    bool Check(UpdateInfo& info, int timeoutMs = 10000) const;

    // 比较远端 build 号是否高于当前 kBuildVersion（纯数字优先，非数字按字符串比较）。
    static bool IsNewer(const std::string& remoteBuild);

    // 下载安装包到 destPath；progress 回调参数为 (已下载字节, 总字节)。
    static bool Download(const std::string& url, const std::wstring& destPath,
                         std::function<void(uint64_t, uint64_t)> progress = nullptr,
                         int timeoutMs = 30000);

    static std::string VersionUrl();
};

} // namespace av
