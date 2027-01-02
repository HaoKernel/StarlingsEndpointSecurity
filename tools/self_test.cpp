// StarlingsEndpointSecurity 核心模块非侵入式自测：YARA / 隔离区 / ML 降级 / 沙箱 / IPC。
// 仅在项目指定的临时目录内读写文件，不安装服务、不修改系统配置。

#include "av_common.h"
#include "av_ipc.h"
#include "av_ml.h"
#include "av_quarantine.h"
#include "av_sandbox.h"
#include "av_scheduler.h"
#include "av_update.h"
#include "av_webfilter.h"
#include "av_yara.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#pragma comment(lib, "ws2_32.lib")

#include <filesystem>
#include <fstream>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <string>

namespace {

int g_passed = 0;
int g_failed = 0;

void Check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) {
        ++g_passed;
        std::cout << "[PASS] " << name;
    } else {
        ++g_failed;
        std::cout << "[FAIL] " << name;
    }
    if (!detail.empty()) std::cout << " - " << detail;
    std::cout << std::endl;
}

bool WriteText(const std::wstring& path, const std::string& text) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    return f.good();
}

std::string ReadText(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return "";
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring base = (argc > 1) ? argv[1] : (av::ExeDir() + L"selftest_work");
    std::wstring rulesDir = (argc > 2) ? argv[2] : (av::ExeDir() + L"rules");
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    av::Log::Init(base + L"\\Logs");
    av::Log::SetLevel(av::LogLevel::Debug);

    const std::string eicar =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    // 1. YARA 规则编译与 EICAR 命中
    av::YaraEngine yara;
    bool rulesLoaded = yara.LoadDirectory(rulesDir);
    Check("YARA LoadDirectory", rulesLoaded, "rules=" + std::to_string(yara.RuleCount()));
    std::wstring sample = base + L"\\eicar.com";
    Check("Write EICAR sample", WriteText(sample, eicar));
    auto matches = yara.ScanFile(sample);
    bool hit = false;
    for (const auto& m : matches) if (m.identifier == "EICAR_Test_File") hit = true;
    Check("YARA EICAR match", hit, "matches=" + std::to_string(matches.size()));

    // 2. ML 降级：模型不存在时 Available()==false，ScoreFile 返回 nullopt
    av::BehaviorModel ml;
    bool mlLoaded = ml.Load(base + L"\\does_not_exist.onnx");
    Check("ML missing model degrades", !mlLoaded && !ml.Available() && !ml.ScoreFile(sample), ml.Status());

    // 3. 隔离区：加密 -> 恢复 -> 加密 -> 彻底销毁 -> 加密 -> 删除
    av::QuarantineManager q(base + L"\\Quarantine");
    Check("Quarantine Init", q.Init());
    av::QuarantineItem item;
    bool quarantined = q.Quarantine(sample, "EICAR_Test_File", "high", item);
    Check("Quarantine AES-GCM", quarantined && !std::filesystem::exists(sample), item.id);
    Check("Quarantine metadata JSON", !item.id.empty() && item.sha256.size() == 64 &&
                                          !item.keyDpapiB64.empty() && item.size == eicar.size());
    Check("Quarantine List", q.List().size() == 1);
    Check("Quarantine Restore", q.Restore(item.id) && ReadText(sample) == eicar);

    av::QuarantineItem item2;
    bool q2 = q.Quarantine(sample, "EICAR_Test_File", "high", item2);
    Check("Quarantine second pass", q2 && !item2.id.empty());
    Check("Quarantine Destroy", q.Destroy(item2.id) &&
                                   !std::filesystem::exists(q.Dir() + L"\\" +
                                       av::WideFromUtf8(item2.id) + L".quarantine") &&
                                   !std::filesystem::exists(q.Dir() + L"\\" +
                                       av::WideFromUtf8(item2.id) + L".json"));

    Check("Recreate EICAR sample", WriteText(sample, eicar));
    av::QuarantineItem item3;
    bool q3 = q.Quarantine(sample, "EICAR_Test_File", "high", item3);
    Check("Quarantine third pass", q3);
    Check("Quarantine Delete", q.Delete(item3.id) && q.List().empty());
    std::filesystem::remove(sample, ec);

    // 4. 沙箱：以受限令牌在 Job 中运行短命系统程序
    av::JobSandbox sandbox;
    auto report = sandbox.Run(L"C:\\Windows\\System32\\hostname.exe", 8000);
    Check("Sandbox restricted Job", report.started && report.pid != 0,
          "pid=" + std::to_string(report.pid) + " verdict=" + report.verdict +
          " score=" + std::to_string(report.score));

    // 5. IPC：命名管道请求/响应与事件广播
    av::EventBus bus;
    std::wstring testPipe = L"\\\\.\\pipe\\StarlingsSelfTest_" + std::to_wstring(::GetCurrentProcessId());
    av::IpcServer server(bus, testPipe);
    server.SetCommandHandler([](const av::Json& req) {
        av::Json resp = av::Json::Object();
        resp["echo"] = av::Json::String(req["cmd"].asString());
        resp["ok"] = av::Json::Bool(true);
        return resp;
    });
    Check("IPC server start", server.Start());
    av::IpcClient client(testPipe);
    bool connected = client.Connect(2000);
    Check("IPC client connect (requires elevated token)", connected);
    if (connected) {
        av::Json req = av::Json::Object();
        req["cmd"] = av::Json::String("ping");
        auto resp = client.Request(req, 3000);
        Check("IPC request/response", resp && resp->operator[]("ok").asBool() &&
                                          resp->operator[]("data").operator[]("echo").asString() == "ping");
        client.Disconnect();
    }
    server.Stop();

    // 6. 网页过滤规则裁决（不启动注入线程，避免影响本机进程）
    av::WebFilterManager wf(bus);
    bool ruleAdded = wf.AddRule("domain", "bad.test") &&
                     wf.AddRule("keyword", "danger-path");
    std::string reason;
    bool blockedDomain = wf.ShouldBlock("http://bad.test/index.html", "bad.test", reason);
    bool blockedSub = wf.ShouldBlock("https://sub.bad.test/a", "sub.bad.test", reason);
    bool blockedKeyword = wf.ShouldBlock("http://good.test/danger-path", "good.test", reason);
    bool allowed = !wf.ShouldBlock("https://example.com/ok", "example.com", reason);
    Check("WebFilter rule decisions", ruleAdded && blockedDomain && blockedSub &&
                                          blockedKeyword && allowed,
          "rules=" + std::to_string(wf.Rules().size()));
    Check("WebFilter remove rule", wf.RemoveRule("domain", "bad.test") &&
                                       !wf.ShouldBlock("http://bad.test/", "bad.test", reason));
    Check("WebFilter status JSON (injection disabled)", !wf.Status()["enabled"].asBool() &&
          wf.Status()["injected_count"].asNumber(1.0) == 0.0);

    // 7. 更新版本比较与 version.json 字段解析
    const int buildNum = std::atoi(av::kBuildVersion);
    const std::string newerBuild = std::to_string(buildNum + 1);
    const std::string sameBuild = av::kBuildVersion;
    const std::string olderBuild = std::to_string(std::max(1, buildNum - 1));
    Check("Update IsNewer", av::UpdateChecker::IsNewer(newerBuild) &&
                                !av::UpdateChecker::IsNewer(sameBuild) &&
                                !av::UpdateChecker::IsNewer(olderBuild));
    av::UpdateInfo ui;
    ui.buildVersion = newerBuild;
    ui.setupDownloadUrl = "null";
    Check("UpdateInfo null download", !ui.HasDownload() &&
                                          ui.ToJson()["newer"].asBool() &&
                                          ui.ToJson()["setup_download_url"].asString() == "null");
    ui.setupDownloadUrl = "https://example.com/setup.exe";
    Check("UpdateInfo valid download", ui.HasDownload());
    Check("VersionUrl configured", av::UpdateChecker::VersionUrl() == av::kVersionUrl);

    // 7.5 定时扫描配置：JSON 往返一致 + 非法值 Clamp 归一
    {
        av::SchedulerConfig def = av::SchedulerConfig::Default();
        def.Clamp();
        Check("Scheduler default targets non-empty", !def.targets.empty() &&
                                                      def.timeOfDay == L"12:00" && def.days == L"daily");
        av::Json j = def.ToJson();
        auto parsed = av::Json::parse(j.dump());
        av::SchedulerConfig round = parsed ? av::SchedulerConfig::FromJson(*parsed) : av::SchedulerConfig::Default();
        Check("Scheduler config JSON round-trip", parsed && round == def);
        av::SchedulerConfig bad;
        bad.timeOfDay = L"99:99";
        bad.days = L"never";
        bad.targets = { L"C:\\", L"", L"no\\such\\dir\\" };
        bad.Clamp();
        Check("Scheduler clamp invalid values", bad.timeOfDay == L"12:00" && bad.days == L"daily" &&
                                                bad.targets.size() == 2 && bad.targets[0] == L"C:");
        av::SchedulerConfig weekly;
        weekly.days = L"wed";
        weekly.timeOfDay = L"9:5";
        weekly.Clamp();
        Check("Scheduler clamp normalizes time", weekly.timeOfDay == L"09:05" && weekly.days == L"wed");
    }

    // 8. 更新模块端到端：本地回环 HTTP 服务返回与 GitHub version.json 相同格式的负载
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (listener != INVALID_SOCKET &&
            ::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != SOCKET_ERROR &&
            ::listen(listener, 1) != SOCKET_ERROR) {
            sockaddr_in bound = {};
            int boundLen = sizeof(bound);
            if (::getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &boundLen) == 0) {
                const char* payload = "[{\"buildversion\":\"1000\",\"setupdownloadurl\":\"null\"}]";
                std::thread srv([listener, payload] {
                    SOCKET c = ::accept(listener, nullptr, nullptr);
                    if (c != INVALID_SOCKET) {
                        char req[2048];
                        ::recv(c, req, sizeof(req), 0);
                        std::string resp = std::string("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ") +
                                           std::to_string(std::strlen(payload)) +
                                           "\r\nConnection: close\r\n\r\n" + payload;
                        ::send(c, resp.data(), static_cast<int>(resp.size()), 0);
                        ::closesocket(c);
                    }
                });
                std::wstring url = L"http://127.0.0.1:" + std::to_wstring(ntohs(bound.sin_port)) + L"/version.json";
                ::SetEnvironmentVariableW(L"SES_VERSION_URL", url.c_str());
                av::UpdateChecker updater;
                av::UpdateInfo remote;
                bool fetched = updater.Check(remote, 3000);
                Check("Update HTTP fetch & parse", fetched && remote.buildVersion == "1000" &&
                                                       !remote.HasDownload(), remote.error);
                ::SetEnvironmentVariableW(L"SES_VERSION_URL", nullptr);
                srv.join();
            }
        } else {
            Check("Update HTTP fetch & parse", false, "loopback server setup failed");
        }
        if (listener != INVALID_SOCKET) ::closesocket(listener);
        WSACleanup();
    }

    std::cout << "Summary: passed=" << g_passed << " failed=" << g_failed << std::endl;
    return g_failed == 0 ? 0 : 1;
}
