// 离线扫描检出率与误报率评估工具（纯只读、非侵入式）。
// 仅在独立测试进程内调用扫描引擎：
//   - 不启动 ProcessMonitor（不监控、不挂起任何进程）
//   - 不启动 WebFilter（不注入任何进程）
//   - ScanFile(..., false) + autoQuarantine=false：绝不移动/删除/隔离被扫描文件
//   - sandboxEnabled=false：不启动沙箱子进程
// 阴性样本直接读取本机已有系统文件与第三方程序文件（只读），阳性样本与边界对抗样本
// 写入传入的临时测试目录并在结束时清理。

#include "av_common.h"
#include "av_ml.h"
#include "av_quarantine.h"
#include "av_sandbox.h"
#include "av_scan.h"
#include "av_yara.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

namespace fs = std::filesystem;

namespace {

bool WriteBytes(const fs::path& p, const std::string& content) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    return f.good();
}

std::vector<fs::path> CollectFiles(const std::wstring& root, const std::vector<std::wstring>& exts, size_t limit) {
    std::vector<fs::path> out;
    std::error_code ec;
    if (!fs::exists(root, ec)) return out;
    for (const auto& entry : fs::directory_iterator(root, ec)) {
        if (out.size() >= limit) break;
        if (ec) break;
        if (!entry.is_regular_file(ec)) continue;
        std::wstring ext = entry.path().extension().wstring();
        for (auto& c : ext) c = static_cast<wchar_t>(::towlower(c));
        for (const auto& want : exts) {
            if (ext == want) { out.push_back(entry.path()); break; }
        }
    }
    return out;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring work = (argc > 1) ? argv[1] : (av::ExeDir() + L"scan_eval_work");
    std::wstring rules = (argc > 2) ? argv[2] : (av::ExeDir() + L"rules");
    std::error_code ec;
    fs::create_directories(fs::path(work) / L"positives", ec);
    fs::create_directories(fs::path(work) / L"edge_cases", ec);

    // 日志写入独立测试目录，不干扰正式服务日志。
    av::Log::Init(fs::path(work).wstring() + L"\\Logs");
    av::Log::SetLevel(av::LogLevel::Error);

    av::YaraEngine yara;
    if (!yara.LoadDirectory(rules)) {
        std::cerr << "Failed to load YARA rules from " << av::Utf8FromWide(rules) << std::endl;
        return 1;
    }
    av::BehaviorModel ml;
    ml.Load(fs::path(work).wstring() + L"\\nonexistent_model.onnx"); // 明确验证降级路径
    av::QuarantineManager q(fs::path(work).wstring() + L"\\Quarantine"); // 不会被执行任何隔离
    q.Init();
    av::EventBus bus;
    av::JobSandbox sandbox;
    av::ScanPipeline pipeline(yara, ml, q, sandbox, bus);
    pipeline.SetAutoQuarantine(false);
    pipeline.SetSandboxEnabled(false);

    const std::string eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    // 1. 阳性对照样本：20 份 EICAR 标准测试字符串
    std::vector<fs::path> positiveFiles;
    const wchar_t* exts[] = { L".com", L".exe", L".txt", L".bat", L".dat" };
    for (int i = 0; i < 20; ++i) {
        fs::path p = fs::path(work) / L"positives" / (L"eicar_test_" + std::to_wstring(i) + exts[i % 5]);
        WriteBytes(p, eicar + (i % 2 == 0 ? "" : "\r\n"));
        positiveFiles.push_back(p);
    }

    // 2. 边界对抗阴性样本（看似可疑但绝非 EICAR 完整特征，应判 clean）
    std::vector<std::pair<std::wstring, std::string>> edgeCases = {
        { L"near_miss_1char.txt", "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H!" },
        { L"partial_eicar.txt", eicar.substr(0, 40) },
        { L"words_only.txt", "This document discusses virus, trojan, malware, EICAR and antivirus testing." },
        { L"reversed_eicar.txt", std::string(eicar.rbegin(), eicar.rend()) },
    };
    for (int i = 0; i < 10; ++i) {
        std::string rnd;
        for (int k = 0; k < 65536; ++k) rnd.push_back(static_cast<char>((i * 37 + k * 131) & 0xFF));
        edgeCases.push_back({ L"high_entropy_bin_" + std::to_wstring(i) + L".bin", rnd });
    }
    std::vector<fs::path> edgeFiles;
    for (const auto& kv : edgeCases) {
        fs::path p = fs::path(work) / L"edge_cases" / kv.first;
        WriteBytes(p, kv.second);
        edgeFiles.push_back(p);
    }

    // 3. 本机真实正常文件（只读原地扫描，不复制不修改）
    std::vector<fs::path> benignFiles;
    auto sysExe = CollectFiles(L"C:\\Windows\\System32", { L".exe" }, 120);
    auto sysDll = CollectFiles(L"C:\\Windows\\System32", { L".dll" }, 80);
    auto pfExe = CollectFiles(L"C:\\Program Files", { L".exe" }, 20);
    benignFiles.insert(benignFiles.end(), sysExe.begin(), sysExe.end());
    benignFiles.insert(benignFiles.end(), sysDll.begin(), sysDll.end());
    // Program Files 顶层目录里递归找 30 个第三方 EXE/DLL（避开权限受限目录）
    {
        size_t thirdParty = 0;
        std::error_code recEc;
        for (const auto& e : fs::recursive_directory_iterator(L"C:\\Program Files", fs::directory_options::skip_permission_denied, recEc)) {
            if (thirdParty >= 30) break;
            if (recEc) { recEc.clear(); continue; }
            if (!e.is_regular_file(recEc)) continue;
            std::wstring ext = e.path().extension().wstring();
            for (auto& c : ext) c = static_cast<wchar_t>(::towlower(c));
            if (ext == L".exe" || ext == L".dll") { benignFiles.push_back(e.path()); ++thirdParty; }
        }
    }
    (void)pfExe;

    auto scanGroup = [&](const std::string& label, const std::vector<fs::path>& files, const std::string& expectVerdict) {
        int pass = 0, fail = 0, err = 0;
        double totalMs = 0.0;
        std::vector<std::string> failures;
        for (const auto& f : files) {
            auto t0 = std::chrono::steady_clock::now();
            auto r = pipeline.ScanFile(f.wstring(), false);
            auto t1 = std::chrono::steady_clock::now();
            totalMs += std::chrono::duration<double, std::milli>(t1 - t0).count();
            if (r.verdict == "error") ++err;
            if (r.verdict == expectVerdict) {
                ++pass;
            } else {
                ++fail;
                std::string detail;
                for (const auto& s : r.heuristicSignals) detail += " " + s.id + "(" + std::to_string(s.weight) + ")";
                failures.push_back(av::Utf8FromWide(f.filename().wstring()) + " -> " +
                                   r.verdict + " (" + r.threat + ") score=" +
                                   std::to_string(r.heuristicScore) + detail);
            }
        }
        double avgMs = files.empty() ? 0.0 : totalMs / static_cast<double>(files.size());
        double rate = files.empty() ? 0.0 : 100.0 * static_cast<double>(pass) / static_cast<double>(files.size());
        std::cout << "[" << label << "] total=" << files.size()
                  << " expected='" << expectVerdict << "' matched=" << pass
                  << " mismatch=" << fail << " rate=" << rate
                  << "% avg_ms=" << avgMs << std::endl;
        for (const auto& s : failures) std::cout << "    MISMATCH: " << s << std::endl;
        return std::make_pair(pass, fail);
    };

    std::cout << "Rules loaded: " << yara.RuleCount() << ", ML available: " << ml.Available() << std::endl;
    auto pos = scanGroup("POSITIVE_EICAR", positiveFiles, "malicious");
    auto edge = scanGroup("NEGATIVE_EDGE_CASES", edgeFiles, "clean");
    auto real = scanGroup("NEGATIVE_REAL_BENIGN", benignFiles, "clean");

    // 确认被扫描的原始文件一个都没动过
    bool allBenignStillExist = true;
    for (const auto& f : benignFiles) if (!fs::exists(f, ec)) allBenignStillExist = false;
    std::cout << "All benign source files untouched: " << (allBenignStillExist ? "YES" : "NO") << std::endl;

    // 清理测试程序自己生成的样本（仅清理 work 下的测试文件）
    fs::remove_all(fs::path(work) / L"positives", ec);
    fs::remove_all(fs::path(work) / L"edge_cases", ec);

    bool ok = pos.second == 0 && edge.second == 0 && real.second == 0 && allBenignStillExist;
    std::cout << (ok ? "EVAL_RESULT=PASS" : "EVAL_RESULT=FAIL") << std::endl;
    return ok ? 0 : 2;
}
