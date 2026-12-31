#include "av_ml.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <iterator>

namespace av {

namespace {
// 与下方 lower 缓冲区比对，因此必须全部小写。
const char* kSuspiciousApis[] = {
    "virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection",
    "loadlibrarya", "loadlibraryw", "getprocaddress", "urldownloadtofile",
    "internetopena", "httpsendrequesta", "regsetvalueexw", "createservicew",
    "openscmanagerw", "adjusttokenprivileges", "cryptencrypt", "setwindowshooksexw"
};
} // namespace

BehaviorModel::BehaviorModel() = default;

BehaviorModel::~BehaviorModel() { Shutdown(); }

bool BehaviorModel::EnsureRuntime() {
    if (env_) return true;
    std::wstring dllPath = ExeDir() + L"onnxruntime.dll";
    HANDLE h = ::LoadLibraryW(dllPath.c_str());
    if (!h) h = ::LoadLibraryW(L"onnxruntime.dll");
    if (!h) {
        status_ = "onnxruntime.dll not found";
        LogW("ML", "LoadLibraryW(onnxruntime.dll) failed: " + LastErrorString(::GetLastError()) +
                   "; degrading to YARA-only");
        return false;
    }
    dll_.reset(h);
    auto getBase = reinterpret_cast<const OrtApiBase* (ORT_API_CALL*)()>(
        ::GetProcAddress(reinterpret_cast<HMODULE>(h), "OrtGetApiBase"));
    if (!getBase) {
        status_ = "OrtGetApiBase not exported";
        LogE("ML", "GetProcAddress(OrtGetApiBase) failed; degrading to YARA-only");
        Shutdown();
        return false;
    }
    const OrtApiBase* base = getBase();
    const OrtApi* api = base ? base->GetApi(ORT_API_VERSION) : nullptr;
    if (!api) {
        status_ = "ORT_API_VERSION unsupported";
        LogE("ML", base ? "OrtGetApiBase::GetApi returned null" : "OrtGetApiBase returned null");
        Shutdown();
        return false;
    }
    Ort::InitApi(api);
    LogI("ML", std::string("ONNX Runtime loaded: ") + base->GetVersionString());
    return true;
}

void BehaviorModel::Shutdown() {
    loaded_ = false;
    session_.reset();
    options_.reset();
    env_.reset();
    dll_.reset();
}

bool BehaviorModel::Load(const std::wstring& modelPath) {
    Shutdown();
    if (!EnsureRuntime()) return false;
    try {
        env_ = std::make_unique<Ort::Env>(ORT_LOGGING_LEVEL_WARNING, "StarlingsEndpointSecurity");
        options_ = std::make_unique<Ort::SessionOptions>();
        options_->SetIntraOpNumThreads(2);
        options_->SetGraphOptimizationLevel(ORT_ENABLE_BASIC);
        session_ = std::make_unique<Ort::Session>(*env_, modelPath.c_str(), *options_);

        Ort::AllocatorWithDefaultOptions allocator;
        auto inName = session_->GetInputNameAllocated(0, allocator);
        auto outName = session_->GetOutputNameAllocated(0, allocator);
        inputName_ = inName.get();
        outputName_ = outName.get();
        auto typeInfo = session_->GetInputTypeInfo(0);
        auto tensorInfo = typeInfo.GetTensorTypeAndShapeInfo();
        if (tensorInfo.GetElementCount() != static_cast<size_t>(kFeatureDim)) {
            status_ = "unexpected model input shape";
            LogE("ML", "Expected " + std::to_string(kFeatureDim) + " input features, got " +
                       std::to_string(tensorInfo.GetElementCount()));
            Shutdown();
            return false;
        }
        loaded_ = true;
        status_ = "loaded: " + Utf8FromWide(modelPath);
        LogI("ML", "ONNX model loaded: " + status_);
        return true;
    } catch (const Ort::Exception& e) {
        status_ = std::string("ORT error: ") + e.what();
        LogW("ML", status_ + "; degrading to YARA-only");
        Shutdown();
        return false;
    } catch (const std::exception& e) {
        status_ = std::string("load error: ") + e.what();
        LogW("ML", status_ + "; degrading to YARA-only");
        Shutdown();
        return false;
    }
}

std::array<float, BehaviorModel::kFeatureDim> BehaviorModel::ExtractFeatures(
    const std::vector<uint8_t>& data) {
    std::array<float, kFeatureDim> f{};
    if (data.empty()) return f;

    f[0] = std::min(1.0f, static_cast<float>(std::log10(static_cast<double>(data.size()) + 1.0)) / 8.0f);

    // 字节直方图熵
    uint64_t hist[256] = {};
    for (uint8_t b : data) ++hist[b];
    double entropy = 0.0;
    for (uint64_t c : hist) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / data.size();
        entropy -= p * std::log2(p);
    }
    f[1] = static_cast<float>(entropy / 8.0);
    f[2] = static_cast<float>(hist[0]) / data.size();
    size_t printable = 0;
    for (int b = 32; b < 127; ++b) printable += hist[b];
    f[3] = static_cast<float>(printable) / data.size();

    // PE 头基础特征（仅解析已确认的 DOS/PE 结构偏移）
    bool isPe = data.size() > 0x40 && data[0] == 'M' && data[1] == 'Z';
    f[4] = isPe ? 1.0f : 0.0f;
    if (isPe) {
        uint32_t peOff = data[0x3C] | (data[0x3D] << 8) | (data[0x3E] << 16) | (data[0x3F] << 24);
        if (static_cast<size_t>(peOff) + 24 < data.size() &&
            data[peOff] == 'P' && data[peOff + 1] == 'E' && data[peOff + 2] == 0 && data[peOff + 3] == 0) {
            uint16_t machine = static_cast<uint16_t>(data[peOff + 4] | (data[peOff + 5] << 8));
            uint16_t numSections = static_cast<uint16_t>(data[peOff + 6] | (data[peOff + 7] << 8));
            uint32_t entryRva = data[peOff + 16] | (data[peOff + 17] << 8) |
                                (data[peOff + 18] << 16) | (data[peOff + 19] << 24);
            uint16_t optSize = static_cast<uint16_t>(data[peOff + 20] | (data[peOff + 21] << 8));
            f[5] = static_cast<float>(numSections) / 16.0f;
            f[6] = machine == 0x8664 ? 1.0f : 0.0f;
            f[7] = static_cast<float>(std::min(1.0, static_cast<double>(entryRva) / (16.0 * 1024 * 1024)));
            f[8] = static_cast<float>(std::min(1.0, static_cast<double>(optSize) / 1024.0));
            size_t optOff = static_cast<size_t>(peOff) + 24;
            if (optOff + 2 < data.size()) {
                uint16_t magic = static_cast<uint16_t>(data[optOff] | (data[optOff + 1] << 8));
                f[9] = magic == 0x20B ? 1.0f : 0.0f;
            }
        }
    }

    // 可疑 API 字符串命中比例（不区分大小写，仅扫描前 4MB 以限制耗时）
    size_t scanLen = std::min<size_t>(data.size(), 4 * 1024 * 1024);
    std::string lower;
    lower.reserve(scanLen);
    for (size_t i = 0; i < scanLen; ++i) {
        uint8_t c = data[i];
        lower.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c + 32) : c));
    }
    int hits = 0;
    for (const char* api : kSuspiciousApis) {
        if (lower.find(api) != std::string::npos) ++hits;
    }
    f[10] = static_cast<float>(hits) / static_cast<float>(std::size(kSuspiciousApis));

    // 尾部附加数据 / 高字节密度 / 可打印宽字符密度
    size_t highBytes = 0;
    for (int b = 128; b < 256; ++b) highBytes += hist[b];
    f[11] = static_cast<float>(highBytes) / data.size();
    size_t sample = std::min<size_t>(scanLen, 8192);
    size_t widePrintable = 0;
    for (size_t i = 1; i < sample; i += 2) {
        if (data[i] == 0 && data[i - 1] >= 32 && data[i - 1] < 127) ++widePrintable;
    }
    f[12] = static_cast<float>(widePrintable) / (sample / 2.0f + 1.0f);
    f[13] = static_cast<float>(std::min(1.0, static_cast<double>(data.size()) / (10.0 * 1024 * 1024)));
    f[14] = (data.size() >= 2 && data[0] == 'M' && data[1] == 'Z') ? f[1] : 0.0f;
    f[15] = static_cast<float>(hits >= 3 ? 1 : 0);
    return f;
}

std::optional<float> BehaviorModel::ScoreFile(const std::wstring& path) const {
    if (!loaded_ || !session_) return std::nullopt;
    ScopedHandle file(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) return std::nullopt;
    LARGE_INTEGER size = {};
    if (!::GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0 || size.QuadPart > 64LL * 1024 * 1024)
        return std::nullopt;
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart));
    DWORD got = 0;
    if (!::ReadFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) ||
        got != bytes.size()) return std::nullopt;

    try {
        auto features = ExtractFeatures(bytes);
        std::array<int64_t, 2> inputDims = { 1, static_cast<int64_t>(kFeatureDim) };
        Ort::MemoryInfo memInfo = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        Ort::Value input = Ort::Value::CreateTensor<float>(
            memInfo, features.data(), features.size(), inputDims.data(), inputDims.size());
        const char* inputNames[] = { inputName_.c_str() };
        const char* outputNames[] = { outputName_.c_str() };
        auto outputs = session_->Run(Ort::RunOptions{nullptr}, inputNames, &input, 1, outputNames, 1);
        if (outputs.empty() || !outputs[0].IsTensor()) return std::nullopt;
        float* values = outputs[0].GetTensorMutableData<float>();
        size_t count = outputs[0].GetTensorTypeAndShapeInfo().GetElementCount();
        if (count == 0) return std::nullopt;
        float score = (count >= 2) ? values[1] : values[0];
        return std::min(1.0f, std::max(0.0f, score));
    } catch (const Ort::Exception& e) {
        LogW("ML", "ONNX inference failed: " + std::string(e.what()));
        return std::nullopt;
    }
}

} // namespace av
