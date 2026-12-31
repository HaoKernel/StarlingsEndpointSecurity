#pragma once

// 用户态沙箱：Job Object + 受限令牌（Low IL / 禁用特权）+ 限时行为观察。
// 说明：两个参考项目均未使用此方案（西瓜杀毒调用外部 Sandboxie Start.exe，
// PYAS 未找到对应实现），属于本原型基于 Windows 公开 API 的设计，
// 标注"未经参考项目验证"。

#include "av_common.h"

namespace av {

struct SandboxReport {
    std::string imagePath;
    uint32_t pid = 0;
    bool started = false;
    bool timedOut = false;
    uint32_t exitCode = 0;
    uint32_t childProcesses = 0;
    uint32_t limitViolations = 0;
    uint64_t durationMs = 0;
    double score = 0.0;
    std::string verdict;
    Json ToJson() const;
};

class JobSandbox {
public:
    // 在隔离 Job 中以受限令牌运行可疑样本，timeoutMs 后强制终止并汇总行为信号。
    SandboxReport Run(const std::wstring& imagePath, int timeoutMs = 12000);
};

} // namespace av
