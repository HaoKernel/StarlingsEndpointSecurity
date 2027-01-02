#include "av_service.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace av {

namespace {
ServiceApp* g_app = nullptr;
DWORD kCheckPoint = 1;

std::wstring HeuristicConfigPath() { return ProgramDataDir() + L"\\heuristic.json"; }

void LoadHeuristicConfig() {
    std::ifstream in(HeuristicConfigPath(), std::ios::binary);
    if (!in) return;
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    auto parsed = Json::parse(text);
    if (!parsed) {
        LogW("Service", "heuristic.json parse failed; using default thresholds");
        return;
    }
    HeuristicEngine::SetConfig(HeuristicConfig::FromJson(*parsed));
    LogI("Service", "Loaded heuristic thresholds from heuristic.json");
}

void SaveHeuristicConfig(const HeuristicConfig& cfg) {
    std::ofstream out(HeuristicConfigPath(), std::ios::binary | std::ios::trunc);
    if (!out) {
        LogW("Service", "Failed to persist heuristic.json");
        return;
    }
    out << cfg.ToJson().dump();
}

std::wstring Pad2(int v) {
    return v < 10 ? L"0" + std::to_wstring(v) : std::to_wstring(v);
}

// 将 Logs 目录下的 *.log 合并导出到 Exports 目录，供用户反馈问题或归档。
Json ExportLogs() {
    namespace fs = std::filesystem;
    const std::wstring logDir = ProgramDataDir() + L"\\Logs";
    const std::wstring exportDir = ProgramDataDir() + L"\\Exports";
    std::error_code ec;
    fs::create_directories(exportDir, ec);
    SYSTEMTIME st = {};
    ::GetLocalTime(&st);
    const std::wstring fileName = L"starlings-logs-" + std::to_wstring(st.wYear) + Pad2(st.wMonth) +
                                  Pad2(st.wDay) + L"-" + Pad2(st.wHour) + Pad2(st.wMinute) +
                                  Pad2(st.wSecond) + L".log";
    const std::wstring dest = exportDir + L"\\" + fileName;
    std::ofstream out(dest, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot create log export file");
    out << "# StarlingsEndpointSecurity log export " << NowIso() << " build " << kBuildVersion << "\r\n";
    int files = 0;
    double bytes = 0.0;
    if (fs::exists(logDir, ec)) {
        for (const auto& entry : fs::directory_iterator(logDir, ec)) {
            if (!entry.is_regular_file()) continue;
            std::wstring ext = entry.path().extension().wstring();
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
            if (ext != L".log") continue;
            std::ifstream in(entry.path().wstring(), std::ios::binary);
            if (!in) continue;
            out << "\r\n===== " << Utf8FromWide(entry.path().filename().wstring()) << " =====\r\n";
            std::string line;
            while (std::getline(in, line)) {
                out << line << "\r\n";
                bytes += static_cast<double>(line.size() + 2);
            }
            ++files;
        }
    }
    out.flush();
    Json d = Json::Object();
    d["ok"] = Json::Bool(true);
    d["path"] = Json::String(Utf8FromWide(dest));
    d["files"] = Json::Number(files);
    d["bytes"] = Json::Number(bytes);
    return d;
}

bool SetStatus(SERVICE_STATUS_HANDLE h, DWORD currentState, DWORD checkpoint, DWORD waitHint) {
    if (!h) return false;
    SERVICE_STATUS st = {};
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    st.dwCurrentState = currentState;
    st.dwControlsAccepted = (currentState == SERVICE_START_PENDING) ? 0 :
        (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN);
    st.dwWin32ExitCode = NO_ERROR;
    st.dwServiceSpecificExitCode = 0;
    st.dwCheckPoint = checkpoint;
    st.dwWaitHint = waitHint;
    return ::SetServiceStatus(h, &st) != FALSE;
}
} // namespace

bool InstallService(const std::wstring& exePath) {
    // 维护标记：让已有守护进程在升级安装期间暂停互保与恢复。
    SetMaintenanceMode(true);
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        LogE("Service", "OpenSCManagerW failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    // 服务二进制路径统一使用带引号格式，与守护进程校验规则保持一致。
    std::wstring binPath = L"\"" + exePath + L"\"";
    SC_HANDLE svc = ::CreateServiceW(
        scm, kServiceName, kServiceDisplayName,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD err = ::GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = ::OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG | SERVICE_START);
            if (svc) {
                ::ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                       SERVICE_ERROR_NORMAL, binPath.c_str(),
                                       nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            }
        } else {
            LogE("Service", "CreateServiceW failed: " + LastErrorString(err));
            ::CloseServiceHandle(scm);
            return false;
        }
    }
    bool ok = svc != nullptr;
    if (svc) {
        SERVICE_STATUS st = {};
        if (!::QueryServiceStatus(svc, &st) || st.dwCurrentState != SERVICE_RUNNING) {
            if (!::StartServiceW(svc, 0, nullptr)) {
                LogW("Service", "StartServiceW failed: " + LastErrorString(::GetLastError()));
                ok = false;
            }
        }
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    // 注册并启动守护服务（与主服务互保）；守护程序与主服务位于同一安装目录。
    bool guardOk = InstallGuardService(ExeDir() + kGuardExeName);
    SetMaintenanceMode(false);
    LogI("Service", std::string("InstallService ") + (ok ? "succeeded" : "failed") +
                        " guard=" + (guardOk ? "ok" : "failed"));
    return ok;
}

bool UninstallService() {
    // 先写入维护标记放行守护进程，再依次移除守护服务与主服务。
    SetMaintenanceMode(true);
    RemoveGuardService();
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { SetMaintenanceMode(false); return false; }
    SC_HANDLE svc = ::OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        ::CloseServiceHandle(scm);
        SetMaintenanceMode(false);
        return false;
    }
    SERVICE_STATUS st = {};
    if (::QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ::ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 20 && st.dwCurrentState != SERVICE_STOPPED; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            ::QueryServiceStatus(svc, &st);
        }
    }
    bool ok = ::DeleteService(svc) != FALSE;
    ::CloseServiceHandle(svc);
    ::CloseServiceHandle(scm);
    SetMaintenanceMode(false);
    LogI("Service", std::string("UninstallService ") + (ok ? "succeeded" : "failed"));
    return ok;
}

bool IsServiceRunning() {
    SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = ::OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS st = {};
        if (::QueryServiceStatus(svc, &st)) running = st.dwCurrentState == SERVICE_RUNNING;
        ::CloseServiceHandle(svc);
    }
    ::CloseServiceHandle(scm);
    return running;
}

ServiceApp::ServiceApp()
    : ipc_(bus_),
      quarantine_(ProgramDataDir() + L"\\Quarantine"),
      pipeline_(yara_, ml_, quarantine_, sandbox_, bus_),
      monitor_(pipeline_, bus_),
      webfilter_(bus_),
      updater_(),
      selfprotect_(bus_, false),
      scheduler_(pipeline_, bus_) {}

ServiceApp::~ServiceApp() { Shutdown(); }

void WINAPI ServiceApp::StaticServiceMain(DWORD argc, LPWSTR* argv) {
    if (g_app) g_app->ServiceMain(argc, argv);
}

DWORD WINAPI ServiceApp::StaticHandlerEx(DWORD code, DWORD, LPVOID, LPVOID) {
    if (g_app) g_app->HandlerEx(code);
    return NO_ERROR;
}

BOOL WINAPI ServiceApp::StaticConsoleHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT ||
        ctrlType == CTRL_SHUTDOWN_EVENT) {
        if (g_app) g_app->Stop();
        return TRUE;
    }
    return FALSE;
}

int ServiceApp::Run(int argc, wchar_t** argv) {
    g_app = this;
    if (argc > 1) {
        std::wstring arg = argv[1];
        if (arg == L"--install") {
            Log::Init();
            return InstallService(ExeDir() + L"StarlingsEndpointSecuritySvc.exe") ? 0 : 1;
        }
        if (arg == L"--uninstall") {
            Log::Init();
            return UninstallService() ? 0 : 1;
        }
        if (arg == L"--unprotect") {
            Log::Init();
            bool ok = UnprotectDirectoryTree(ExeDir());
            ok &= UnprotectDirectoryTree(ProgramDataDir());
            if (ok) {
                LogI("Service", "Protected DACLs restored on install and data directories");
            } else {
                LogE("Service", "Unprotect failed on at least one directory");
            }
            return ok ? 0 : 1;
        }
        if (arg == L"--console") {
            // WIN32 子系统无默认控制台，尝试附着父进程控制台；停止由 Ctrl+C 处理器驱动，
            // 不依赖 std::cin，避免从资源管理器或管道启动时立即退出。
            consoleMode_ = true;
            ::AttachConsole(ATTACH_PARENT_PROCESS);
            Log::Init();
            ::SetConsoleCtrlHandler(&StaticConsoleHandler, TRUE);
            Initialize();
            LogI("Service", "Running in console mode (press Ctrl+C to stop)");
            std::cout << "StarlingsEndpointSecurity service running in console mode. Press Ctrl+C to stop." << std::endl;
            while (!stopping_) std::this_thread::sleep_for(std::chrono::milliseconds(250));
            ::SetConsoleCtrlHandler(&StaticConsoleHandler, FALSE);
            Shutdown();
            return 0;
        }
    }
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), &ServiceApp::StaticServiceMain },
        { nullptr, nullptr }
    };
    if (!::StartServiceCtrlDispatcherW(table)) {
        LogE("Service", "StartServiceCtrlDispatcherW failed: " + LastErrorString(::GetLastError()));
        return 1;
    }
    return 0;
}

void ServiceApp::ServiceMain(DWORD, LPWSTR*) {
    statusHandle_ = ::RegisterServiceCtrlHandlerExW(kServiceName, &StaticHandlerEx, nullptr);
    if (!statusHandle_) return;
    SetStatus(statusHandle_, SERVICE_START_PENDING, kCheckPoint++, 5000);
    Initialize();
    if (stopping_) {
        SetStatus(statusHandle_, SERVICE_STOPPED, 0, 0);
        return;
    }
    SetStatus(statusHandle_, SERVICE_RUNNING, 0, 0);
    LogI("Service", "StarlingsEndpointSecuritySvc running as Windows service");
    while (!stopping_) std::this_thread::sleep_for(std::chrono::milliseconds(250));
    Shutdown();
    SetStatus(statusHandle_, SERVICE_STOPPED, 0, 0);
}

void ServiceApp::HandlerEx(DWORD controlCode) {
    if (controlCode == SERVICE_CONTROL_STOP || controlCode == SERVICE_CONTROL_SHUTDOWN ||
        controlCode == SERVICE_CONTROL_PRESHUTDOWN) {
        if (statusHandle_) SetStatus(statusHandle_, SERVICE_STOP_PENDING, kCheckPoint++, 5000);
        Stop();
    }
}

void ServiceApp::Stop() { stopping_.store(true); }

void ServiceApp::Initialize() {
    if (initialized_.exchange(true)) return;
    startTime_ = std::chrono::steady_clock::now();
    Log::Init();
    bus_.Subscribe([this](const EventRecord& r) {
        Log::Write(r.level == "error" ? LogLevel::Error :
                   (r.level == "warn" ? LogLevel::Warn : LogLevel::Info), "Event", r.message);
        ipc_.Broadcast(r);
    });
    quarantine_.Init();
    std::wstring rulesDir = ExeDir() + L"rules";
    if (!yara_.LoadDirectory(rulesDir)) {
        LogW("Service", "No YARA rules loaded from " + Utf8FromWide(rulesDir));
    }
    std::wstring modelPath = ExeDir() + L"models\\behavior.onnx";
    if (!ml_.Load(modelPath)) {
        LogW("Service", "ML model unavailable; scanning with YARA only");
    }
    LoadHeuristicConfig();
    scheduler_.Start();
    monitor_.Start();
    webfilter_.Start();
    ipc_.SetCommandHandler([this](const Json& req) { return HandleCommand(req); });
    ipc_.Start();
    // 严格模式自保护：收紧进程/目录 ACL，启动注册表、启动项、调试器监控与守护进程互保。
    selfprotect_.Start(consoleMode_);
    EventRecord ev;
    ev.type = "service";
    ev.level = "info";
    ev.message = "StarlingsEndpointSecurity service started (YARA rules=" + std::to_string(yara_.RuleCount()) +
                 ", ML=" + (ml_.Available() ? "active" : "degraded/YARA-only") + ")";
    bus_.Publish(ev);
}

void ServiceApp::Shutdown() {
    if (!initialized_.exchange(false)) return;
    stopping_.store(true);
    scheduler_.Stop();
    selfprotect_.Stop();
    monitor_.Stop();
    webfilter_.Stop();
    ipc_.Stop();
    LogI("Service", "StarlingsEndpointSecurity service stopped");
}

Json ServiceApp::HandleCommand(const Json& req) {
    std::string cmd = req["cmd"].asString();
    Json data = Json::Object();
    if (cmd == "status") {
        data["service"] = Json::String("running");
        data["yara_rules"] = Json::Number(static_cast<double>(yara_.RuleCount()));
        data["ml_available"] = Json::Bool(ml_.Available());
        data["ml_status"] = Json::String(ml_.Status());
        data["protection"] = Json::Bool(monitor_.Enabled());
        data["sandbox"] = Json::Bool(pipeline_.SandboxEnabled());
        data["auto_quarantine"] = Json::Bool(pipeline_.AutoQuarantine());
        data["scanned"] = Json::Number(static_cast<double>(monitor_.ScannedCount()));
        data["quarantine_count"] = Json::Number(static_cast<double>(quarantine_.List().size()));
        data["uptime_sec"] = Json::Number(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - startTime_).count());
        data["log_path"] = Json::String(Utf8FromWide(Log::LogPath()));
        data["build_version"] = Json::String(kBuildVersion);
        data["webfilter"] = webfilter_.Status();
        data["selfprotect"] = selfprotect_.Status().ToJson();
        data["behavior_hits"] = Json::Number(static_cast<double>(monitor_.BehaviorHits()));
        data["dedup_skipped"] = Json::Number(static_cast<double>(monitor_.DedupSkipped()));
        data["scan_cache_entries"] = Json::Number(static_cast<double>(pipeline_.CacheSize()));
        data["heuristic_config"] = HeuristicEngine::GetConfig().ToJson();
        data["heuristic_engine"] = Json::String("SilverFox full-chain heuristic (PE/Script/LNK/Office/Archive + Behavior)");
        data["schedule"] = scheduler_.Status();
    } else if (cmd == "selfprotect_status") {
        data["selfprotect"] = selfprotect_.Status().ToJson();
    } else if (cmd == "guard_event") {
        // 守护进程上报的恢复/篡改事件，转为普通自保护事件广播给 UI。
        EventRecord ev;
        ev.type = "selfprotect";
        ev.level = req["level"].asString("high");
        ev.message = req["message"].asString("guard event");
        ev.path = req["path"].asString();
        bus_.Publish(ev);
        data["ok"] = Json::Bool(true);
    } else if (cmd == "scan_path") {
        std::wstring path = WideFromUtf8(req["path"].asString());
        if (path.empty() || !std::filesystem::exists(path)) {
            throw std::runtime_error("scan path does not exist");
        }
        std::error_code ec;
        if (std::filesystem::is_directory(path, ec)) {
            DirectoryScanStats stats = pipeline_.ScanDirectory(path, false);
            Json s = Json::Object();
            s["files"] = Json::Number(static_cast<double>(stats.files));
            s["malicious"] = Json::Number(static_cast<double>(stats.malicious));
            s["suspicious"] = Json::Number(static_cast<double>(stats.suspicious));
            s["cached"] = Json::Number(static_cast<double>(stats.cached));
            data["stats"] = std::move(s);
            data["message"] = Json::String("directory scan finished (read-only, no remediation)");
            data["quarantined"] = Json::Number(0.0);
        } else {
            auto r = pipeline_.ScanFile(path, false);
            data["result"] = r.ToJson();
        }
    } else if (cmd == "scan_history") {
        Json arr = Json::Array();
        for (const auto& h : pipeline_.History()) arr.push(h.ToJson());
        data["items"] = std::move(arr);
        data["cache_entries"] = Json::Number(static_cast<double>(pipeline_.CacheSize()));
    } else if (cmd == "scan_history_clear") {
        pipeline_.ClearHistory();
        data["ok"] = Json::Bool(true);
    } else if (cmd == "heuristic_config") {
        data["config"] = HeuristicEngine::GetConfig().ToJson();
        data["defaults"] = HeuristicConfig::Default().ToJson();
    } else if (cmd == "set_heuristic_config") {
        HeuristicConfig cfg = HeuristicConfig::Default();
        if (req["reset"].asBool(false)) {
            cfg = HeuristicConfig::Default();
        } else if (const Json* nested = req.find("config")) {
            cfg = HeuristicConfig::FromJson(*nested);
        } else {
            cfg = HeuristicConfig::FromJson(req);
        }
        cfg.Clamp();
        HeuristicEngine::SetConfig(cfg);
        SaveHeuristicConfig(cfg);
        // 阈值变化后清空扫描缓存，确保新阈值立即生效。
        pipeline_.ClearCache();
        data["config"] = cfg.ToJson();
        data["defaults"] = HeuristicConfig::Default().ToJson();
        EventRecord ev;
        ev.type = "service";
        ev.level = "info";
        ev.message = "Heuristic thresholds updated (PE " + std::to_string(cfg.peMalicious) + "/" +
                     std::to_string(cfg.peSuspicious) + ", Script " + std::to_string(cfg.scriptMalicious) +
                     "/" + std::to_string(cfg.scriptSuspicious) + ", Behavior " +
                     std::to_string(cfg.behaviorMalicious) + "/" + std::to_string(cfg.behaviorSuspicious) + ")";
        bus_.Publish(ev);
    } else if (cmd == "export_logs") {
        data = ExportLogs();
    } else if (cmd == "schedule_get") {
        data["config"] = scheduler_.Config().ToJson();
        data["status"] = scheduler_.Status();
    } else if (cmd == "set_schedule") {
        SchedulerConfig cfg = SchedulerConfig::Default();
        if (const Json* nested = req.find("config")) {
            cfg = SchedulerConfig::FromJson(*nested);
        } else {
            cfg = SchedulerConfig::FromJson(req);
        }
        cfg = scheduler_.SetConfig(cfg);
        data["config"] = cfg.ToJson();
        data["status"] = scheduler_.Status();
    } else if (cmd == "quarantine_get") {
        QuarantineItem item;
        if (!quarantine_.Get(req["id"].asString(), item)) {
            throw std::runtime_error("quarantine item not found");
        }
        data["item"] = item.ToJson();
    } else if (cmd == "quarantine_list") {
        Json arr = Json::Array();
        for (const auto& item : quarantine_.List()) arr.push(item.ToJson());
        data["items"] = std::move(arr);
    } else if (cmd == "quarantine_restore") {
        data["ok"] = Json::Bool(quarantine_.Restore(req["id"].asString()));
    } else if (cmd == "quarantine_delete") {
        data["ok"] = Json::Bool(quarantine_.Delete(req["id"].asString()));
    } else if (cmd == "quarantine_destroy") {
        data["ok"] = Json::Bool(quarantine_.Destroy(req["id"].asString()));
    } else if (cmd == "set_protection") {
        monitor_.SetEnabled(req["enabled"].asBool(true));
        data["protection"] = Json::Bool(monitor_.Enabled());
    } else if (cmd == "set_sandbox") {
        pipeline_.SetSandboxEnabled(req["enabled"].asBool(true));
        data["sandbox"] = Json::Bool(pipeline_.SandboxEnabled());
    } else if (cmd == "set_auto_quarantine") {
        pipeline_.SetAutoQuarantine(req["enabled"].asBool(true));
        data["auto_quarantine"] = Json::Bool(pipeline_.AutoQuarantine());
    } else if (cmd == "sandbox_submit") {
        std::wstring path = WideFromUtf8(req["path"].asString());
        if (path.empty()) throw std::runtime_error("empty sandbox path");
        data["report"] = sandbox_.Run(path).ToJson();
    } else if (cmd == "webfilter_status") {
        data["webfilter"] = webfilter_.Status();
    } else if (cmd == "webfilter_set") {
        // 注入式网页过滤已永久停用，不接受开启；返回当前停用状态。
        webfilter_.SetEnabled(false);
        data["webfilter"] = webfilter_.Status();
    } else if (cmd == "webfilter_add_rule") {
        data["ok"] = Json::Bool(webfilter_.AddRule(req["kind"].asString("domain"),
                                                   req["value"].asString()));
        data["webfilter"] = webfilter_.Status();
    } else if (cmd == "webfilter_remove_rule") {
        data["ok"] = Json::Bool(webfilter_.RemoveRule(req["kind"].asString(),
                                                      req["value"].asString()));
        data["webfilter"] = webfilter_.Status();
    } else if (cmd == "check_update") {
        UpdateInfo info;
        bool ok = updater_.Check(info);
        data["ok"] = Json::Bool(ok);
        data["update"] = info.ToJson();
    } else if (cmd == "download_update") {
        std::string url = req["url"].asString();
        if (url.empty() || url == "null") throw std::runtime_error("no download URL");
        wchar_t tmp[MAX_PATH] = {};
        ::GetTempPathW(MAX_PATH, tmp);
        std::wstring dest = std::wstring(tmp) + L"StarlingsEndpointSecuritySetup.exe";
        data["ok"] = Json::Bool(UpdateChecker::Download(url, dest));
        data["path"] = Json::String(Utf8FromWide(dest));
    } else if (cmd == "stop_service") {
        Stop();
        data["message"] = Json::String("stopping");
    } else {
        throw std::runtime_error("unknown command: " + cmd);
    }
    return data;
}

} // namespace av
