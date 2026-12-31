#pragma once

// ONNX Runtime C++ API 行为评分。
// 使用 ORT_API_MANUAL_INIT + LoadLibraryW("OrtGetApiBase") 动态初始化，
// 因此不需要 onnxruntime.lib；DLL 或模型缺失时 Available() 为 false，
// 扫描流水线自动降级为纯 YARA（符合第二阶段要求）。

#include "av_common.h"

#include <array>
#include <memory>
#include <optional>

#define ORT_API_MANUAL_INIT
#include <onnxruntime/core/session/onnxruntime_cxx_api.h>

namespace av {

class BehaviorModel {
public:
    BehaviorModel();
    ~BehaviorModel();
    BehaviorModel(const BehaviorModel&) = delete;
    BehaviorModel& operator=(const BehaviorModel&) = delete;

    bool Load(const std::wstring& modelPath);
    bool Available() const { return loaded_; }
    std::string Status() const { return status_; }

    // 返回 [0,1] 恶意概率；模型不可用时返回 nullopt（调用方降级为纯 YARA）。
    std::optional<float> ScoreFile(const std::wstring& path) const;

    static constexpr size_t kFeatureDim = 16;
    static std::array<float, kFeatureDim> ExtractFeatures(const std::vector<uint8_t>& data);

private:
    bool EnsureRuntime();
    void Shutdown();

    ScopedHandle dll_;
    std::unique_ptr<Ort::Env> env_;
    std::unique_ptr<Ort::Session> session_;
    std::unique_ptr<Ort::SessionOptions> options_;
    std::string inputName_;
    std::string outputName_;
    bool loaded_ = false;
    std::string status_ = "uninitialized";
};

} // namespace av
