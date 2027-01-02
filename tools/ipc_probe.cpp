// 临时 IPC 探测工具：用项目自身 IpcClient 验证 schedule_get / set_schedule / status。
// 用法：ipc_probe.exe [set|get]
#include "av_ipc.h"
#include "av_scheduler.h"

#include <iostream>

int wmain(int argc, wchar_t** argv) {
    av::IpcClient client(L"\\\\.\\pipe\\StarlingsEndpointSecurityControl");
    if (!client.Connect(3000)) {
        std::cout << "connect failed" << std::endl;
        return 1;
    }
    av::Json req = av::Json::Object();
    std::string mode = (argc > 1 && argv[1][0] == L's') ? "set" : "get";
    req["cmd"] = av::Json::String(mode == "set" ? "set_schedule" : "schedule_get");
    if (mode == "set") {
        av::Json cfg = av::Json::Object();
        cfg["enabled"] = av::Json::Bool(false);
        cfg["auto_scan_removable"] = av::Json::Bool(true);
        cfg["time_of_day"] = av::Json::String("9:5");
        cfg["days"] = av::Json::String("weekdays");
        req["config"] = cfg;
    }
    auto resp = client.Request(req, 10000);
    if (!resp) {
        std::cout << "no response" << std::endl;
        return 1;
    }
    std::cout << av::Utf8FromWide(L"raw: ") << resp->dump().substr(0, 400) << std::endl;
    client.Disconnect();
    return 0;
}
