#pragma once

#include "av_common.h"

#include <condition_variable>
#include <mutex>
#include <thread>

namespace av {

// 命名管道协议：4 字节小端长度前缀 + UTF-8 JSON 帧。
// 参考西瓜杀毒 antivirus-ui/src-tauri/src/av_driver_client.rs 的命名管道 +
// HMAC/鉴权思路，但本原型服务与 UI 之间使用 Windows 令牌提权校验替代
// 共享密钥（源仓库中服务层为 SYSTEM 权限、主程序为普通权限）。
inline constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\StarlingsEndpointSecurityControl";

bool WriteIpcFrame(HANDLE pipe, const std::string& body);
std::optional<std::string> ReadIpcFrame(HANDLE pipe, HANDLE stopEvent = nullptr);

// 校验管道客户端进程是否为已提权管理员或 SYSTEM，防止普通权限进程控制服务。
bool IsCallerTrusted(DWORD pid);

// 服务端：接收 UI 命令并广播事件。
class IpcServer {
public:
    using CommandHandler = std::function<Json(const Json& request)>;
    explicit IpcServer(EventBus& bus, std::wstring pipeName = kPipeName);
    ~IpcServer();
    IpcServer(const IpcServer&) = delete;
    IpcServer& operator=(const IpcServer&) = delete;

    void SetCommandHandler(CommandHandler handler);
    bool Start();
    void Stop();
    void Broadcast(const EventRecord& record);

private:
    void AcceptLoop();
    void ClientLoop(HANDLE pipe, DWORD clientPid);

    EventBus& bus_;
    std::wstring pipeName_;
    CommandHandler handler_;
    std::atomic<bool> running_{false};
    ScopedHandle stopEvent_;
    std::thread acceptThread_;
    struct ClientWorker {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::vector<ClientWorker> clientWorkers_;
    std::mutex clientsMu_;
    std::vector<HANDLE> clients_;
};

// 客户端：请求/响应 + 异步事件订阅。
class IpcClient {
public:
    using EventHandler = std::function<void(const Json& event)>;
    explicit IpcClient(std::wstring pipeName = kPipeName);
    ~IpcClient();
    IpcClient(const IpcClient&) = delete;
    IpcClient& operator=(const IpcClient&) = delete;

    bool Connect(int timeoutMs = 3000);
    void Disconnect();
    bool Connected() const;
    void SetEventHandler(EventHandler handler);
    std::optional<Json> Request(const Json& request, int timeoutMs = 10000);

private:
    void ReaderLoop();

    std::wstring pipeName_;
    ScopedHandle pipe_;
    ScopedHandle stopEvent_;
    std::atomic<bool> running_{false};
    std::thread reader_;
    EventHandler eventHandler_;
    std::mutex pendingMu_;
    std::condition_variable pendingCv_;
    uint64_t nextId_ = 1;
    std::map<uint64_t, Json> responses_;
    std::mutex eventMu_;
};

} // namespace av
