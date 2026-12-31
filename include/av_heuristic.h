#pragma once

// 银狐木马（Silver Fox / 针对财税、金融、政务人员的钓鱼木马）全链路启发式引擎。
// 覆盖三层：
//   1. 文件静态启发：PE 结构/节区熵/导入表/签名/版本信息伪装/诱饵文件名，
//      脚本（PowerShell/VBS/JS/HTA/BAT）、LNK 快捷方式、Office 宏文档、ZIP/ISO 压缩包。
//   2. 命令行行为启发：Office/WPS 派生脚本宿主、PowerShell 编码/下载/反射加载、
//      mshta/rundll32/regsvr32/certutil/bitsadmin/wmic/schtasks 等 LOLBin 组合，
//      以及针对本产品服务与安装目录的篡改命令。
//   3. 统一输出评分与命中信号，供扫描流水线、实时进程监控与自保护注册表监控复用。

#include "av_common.h"

namespace av {

struct HeuristicSignal {
    std::string id;
    std::string desc;
    int weight = 0;
};

struct HeuristicResult {
    int score = 0;                       // 0..100
    std::string verdict = "clean";       // clean / suspicious / malicious
    std::string family;                  // 例如 SilverFox.PE / SilverFox.Script
    std::string summary;                 // 首要命中信号摘要
    std::vector<HeuristicSignal> signals;
    Json ToJson() const;
};

struct BehaviorInput {
    std::string imagePath;
    std::string commandLine;
    std::string parentImage;
    uint32_t pid = 0;
};

// 可调启发阈值：恶意/可疑两档，按文件类型与行为分别配置，供服务端设置界面修改并持久化。
struct HeuristicConfig {
    int peMalicious = 70;
    int peSuspicious = 40;
    int scriptMalicious = 70;
    int scriptSuspicious = 40;
    int lnkMalicious = 65;
    int lnkSuspicious = 38;
    int officeMalicious = 65;
    int officeSuspicious = 38;
    int archiveMalicious = 60;
    int archiveSuspicious = 38;
    int behaviorMalicious = 60;
    int behaviorSuspicious = 35;

    static HeuristicConfig Default() { return HeuristicConfig{}; }
    static HeuristicConfig FromJson(const Json& j);
    Json ToJson() const;
    // 将阈值裁剪到合法区间，并保证 suspicious < malicious。
    void Clamp();
};

class HeuristicEngine {
public:
    HeuristicResult ScanFile(const std::wstring& path) const;
    HeuristicResult EvaluateBehavior(const BehaviorInput& input) const;

    // 线程安全的全局阈值读写（扫描线程与 IPC 线程并发访问）。
    static HeuristicConfig GetConfig();
    static void SetConfig(const HeuristicConfig& config);

    // 供进程监控、注册表/启动项自保护直接调用的纯函数。
    static HeuristicResult EvaluateCommandLine(const std::string& imagePath,
                                               const std::string& commandLine,
                                               const std::string& parentImage);

    // 校验 Authenticode 签名是否受信任（离线缓存，不联网吊销检查）。
    static bool IsSignedTrusted(const std::wstring& path);

    // 路径/文件名辅助判断（输入需为小写或内部会转小写）。
    static bool IsUserWritablePath(const std::string& pathOrCommand);
    static bool HasLureName(const std::string& lowerText);
    static bool HasDoubleExtension(const std::string& lowerFileName);

private:
    HeuristicResult ScanPe(const std::wstring& path, const std::string& lowerPath,
                           const std::vector<uint8_t>& data) const;
    HeuristicResult ScanScript(const std::string& lowerPath, const std::vector<uint8_t>& data) const;
    HeuristicResult ScanLnk(const std::string& lowerPath, const std::vector<uint8_t>& data) const;
    HeuristicResult ScanOffice(const std::string& lowerPath, const std::vector<uint8_t>& data) const;
    HeuristicResult ScanArchive(const std::string& lowerPath, const std::vector<uint8_t>& data) const;
};

} // namespace av
