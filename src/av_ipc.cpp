#include "av_ipc.h"

#include <cstring>

namespace av {

namespace {
constexpr DWORD kMaxFrame = 4 * 1024 * 1024;

// 等待重叠 I/O 完成或停止事件；被取消时返回 false。
bool WaitOverlapped(HANDLE pipe, OVERLAPPED& ov, DWORD timeout, HANDLE stopEvent, DWORD& transferred) {
    HANDLE waits[2] = { ov.hEvent, stopEvent };
    DWORD count = stopEvent ? 2 : 1;
    DWORD r = ::WaitForMultipleObjects(count, waits, FALSE, timeout);
    if (r == WAIT_OBJECT_0) {
        if (::GetOverlappedResult(pipe, &ov, &transferred, FALSE)) return true;
        LogW("IPC", "GetOverlappedResult failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    if (r == WAIT_OBJECT_0 + 1 && stopEvent) {
        ::CancelIoEx(pipe, &ov);
        DWORD ignored = 0;
        ::GetOverlappedResult(pipe, &ov, &ignored, TRUE); // 等待取消完成，避免 ov 生命周期竞争
        return false;
    }
    if (r == WAIT_TIMEOUT) {
        ::CancelIoEx(pipe, &ov);
        DWORD ignored = 0;
        ::GetOverlappedResult(pipe, &ov, &ignored, TRUE);
        return false;
    }
    LogW("IPC", "WaitForMultipleObjects failed: " + LastErrorString(::GetLastError()));
    return false;
}
} // namespace

bool WriteIpcFrame(HANDLE pipe, const std::string& body) {
    if (!pipe || pipe == INVALID_HANDLE_VALUE) return false;
    if (body.size() > kMaxFrame) return false;
    uint32_t len = static_cast<uint32_t>(body.size());
    std::string frame;
    frame.reserve(4 + body.size());
    frame.push_back(static_cast<char>(len & 0xFF));
    frame.push_back(static_cast<char>((len >> 8) & 0xFF));
    frame.push_back(static_cast<char>((len >> 16) & 0xFF));
    frame.push_back(static_cast<char>((len >> 24) & 0xFF));
    frame += body;

    OVERLAPPED ov = {};
    ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;
    DWORD written = 0;
    BOOL ok = ::WriteFile(pipe, frame.data(), static_cast<DWORD>(frame.size()), &written, &ov);
    DWORD err = ::GetLastError();
    bool result = false;
    if (ok || err == ERROR_IO_PENDING) {
        result = WaitOverlapped(pipe, ov, 5000, nullptr, written);
    } else {
        LogW("IPC", "WriteFile failed: " + LastErrorString(err));
    }
    ::CloseHandle(ov.hEvent);
    if (!result || written != frame.size()) {
        LogW("IPC", "WriteIpcFrame incomplete (" + std::to_string(written) + "/" +
                    std::to_string(frame.size()) + ")");
        return false;
    }
    LogD("IPC", "WriteIpcFrame " + std::to_string(frame.size()) + " bytes");
    return true;
}

std::optional<std::string> ReadIpcFrame(HANDLE pipe, HANDLE stopEvent) {
    if (!pipe || pipe == INVALID_HANDLE_VALUE) return std::nullopt;
    uint8_t lenBuf[4] = {};
    {
        OVERLAPPED ov = {};
        ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return std::nullopt;
        DWORD got = 0;
        BOOL ok = ::ReadFile(pipe, lenBuf, 4, &got, &ov);
        DWORD err = ::GetLastError();
        bool complete = false;
        if (ok || err == ERROR_IO_PENDING) {
            complete = WaitOverlapped(pipe, ov, INFINITE, stopEvent, got);
        }
        ::CloseHandle(ov.hEvent);
        if (!complete) return std::nullopt;
        if (got != 4) return std::nullopt;
    }
    uint32_t len = static_cast<uint32_t>(lenBuf[0]) |
                   (static_cast<uint32_t>(lenBuf[1]) << 8) |
                   (static_cast<uint32_t>(lenBuf[2]) << 16) |
                   (static_cast<uint32_t>(lenBuf[3]) << 24);
    if (len == 0 || len > kMaxFrame) {
        LogW("IPC", "Invalid frame length: " + std::to_string(len));
        return std::nullopt;
    }
    LogD("IPC", "ReadIpcFrame header len=" + std::to_string(len));
    std::string body(len, '\0');
    OVERLAPPED ov = {};
    ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return std::nullopt;
    DWORD got = 0;
    BOOL ok = ::ReadFile(pipe, body.data(), len, &got, &ov);
    DWORD err = ::GetLastError();
    bool complete = false;
    if (ok || err == ERROR_IO_PENDING) {
        complete = WaitOverlapped(pipe, ov, INFINITE, stopEvent, got);
    }
    ::CloseHandle(ov.hEvent);
    if (!complete || got != len) {
        LogW("IPC", "ReadIpcFrame body failed: len=" + std::to_string(len) +
                    " got=" + std::to_string(got) + " err=" + LastErrorString(::GetLastError()));
        return std::nullopt;
    }
    return body;
}

bool IsCallerTrusted(DWORD pid) {
    if (pid == 0) return false;
    ScopedHandle proc(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) {
        LogW("IPC", "OpenProcess failed for client pid=" + std::to_string(pid));
        return false;
    }
    HANDLE tokenRaw = nullptr;
    if (!::OpenProcessToken(proc.get(), TOKEN_QUERY, &tokenRaw)) {
        LogW("IPC", "OpenProcessToken failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    ScopedHandle token(tokenRaw);

    TOKEN_ELEVATION elev = {};
    DWORD ret = 0;
    if (::GetTokenInformation(token.get(), TokenElevation, &elev, sizeof(elev), &ret) && elev.TokenIsElevated) {
        return true;
    }

    DWORD userLen = 0;
    ::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &userLen);
    if (userLen > 0) {
        std::vector<uint8_t> buf(userLen);
        if (::GetTokenInformation(token.get(), TokenUser, buf.data(), userLen, &ret)) {
            auto* user = reinterpret_cast<TOKEN_USER*>(buf.data());
            SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
            PSID systemSid = nullptr;
            if (::AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                                           0, 0, 0, 0, 0, 0, 0, &systemSid)) {
                bool isSystem = ::EqualSid(user->User.Sid, systemSid) != FALSE;
                ::FreeSid(systemSid);
                if (isSystem) return true;
            }
        }
    }
    LogW("IPC", "Rejected untrusted client pid=" + std::to_string(pid));
    return false;
}

// ---------------------------------------------------------------------------
// IpcServer
// ---------------------------------------------------------------------------
IpcServer::IpcServer(EventBus& bus, std::wstring pipeName)
    : bus_(bus), pipeName_(std::move(pipeName)) {
    stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
}

IpcServer::~IpcServer() { Stop(); }

void IpcServer::SetCommandHandler(CommandHandler handler) { handler_ = std::move(handler); }

bool IpcServer::Start() {
    if (running_.exchange(true)) return true;
    ::ResetEvent(stopEvent_.get());
    acceptThread_ = std::thread([this] { AcceptLoop(); });
    LogI("IPC", "Pipe server started: " + Utf8FromWide(pipeName_));
    return true;
}

void IpcServer::Stop() {
    if (!running_.exchange(false)) return;
    ::SetEvent(stopEvent_.get());
    if (acceptThread_.joinable()) acceptThread_.join();
    {
        std::lock_guard<std::mutex> lock(clientsMu_);
        for (HANDLE h : clients_) ::CloseHandle(h);
        clients_.clear();
    }
    for (auto& w : clientWorkers_) if (w.thread.joinable()) w.thread.join();
    clientWorkers_.clear();
    LogI("IPC", "Pipe server stopped");
}

void IpcServer::AcceptLoop() {
    while (running_) {
        HANDLE pipe = ::CreateNamedPipeW(
            pipeName_.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            LogE("IPC", "CreateNamedPipeW failed: " + LastErrorString(::GetLastError()));
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            continue;
        }
        OVERLAPPED ov = {};
        ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL connected = ::ConnectNamedPipe(pipe, &ov);
        DWORD err = ::GetLastError();
        bool ok = false;
        if (!connected && err == ERROR_PIPE_CONNECTED) ok = true;
        else if (!connected && err == ERROR_IO_PENDING) {
            HANDLE waits[2] = { ov.hEvent, stopEvent_.get() };
            DWORD r = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (r == WAIT_OBJECT_0) ok = true;
            else if (r == WAIT_OBJECT_0 + 1) ::CancelIoEx(pipe, &ov);
        }
        ::CloseHandle(ov.hEvent);
        if (!ok || !running_) {
            ::CloseHandle(pipe);
            continue;
        }
        DWORD clientPid = 0;
        ::GetNamedPipeClientProcessId(pipe, &clientPid);
        auto done = std::make_shared<std::atomic<bool>>(false);
        clientWorkers_.push_back({ std::thread([this, pipe, clientPid, done] {
                                       ClientLoop(pipe, clientPid);
                                       done->store(true);
                                   }), done });
        // 清理已结束的线程对象，避免无界增长
        for (auto it = clientWorkers_.begin(); it != clientWorkers_.end(); ) {
            if (it->done->load()) {
                if (it->thread.joinable()) it->thread.join();
                it = clientWorkers_.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void IpcServer::ClientLoop(HANDLE pipe, DWORD clientPid) {
    ScopedHandle guard(pipe);
    if (!IsCallerTrusted(clientPid)) {
        LogW("IPC", "Disconnecting untrusted client pid=" + std::to_string(clientPid));
        ::FlushFileBuffers(pipe);
        ::DisconnectNamedPipe(pipe);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(clientsMu_);
        clients_.push_back(pipe);
    }
    LogI("IPC", "Client connected pid=" + std::to_string(clientPid));
    while (running_) {
        auto body = ReadIpcFrame(pipe, stopEvent_.get());
        if (!body) {
            LogD("IPC", "ClientLoop ReadIpcFrame ended (running=" +
                        std::to_string(running_.load()) + ", stop=" +
                        std::to_string(::WaitForSingleObject(stopEvent_.get(), 0) == WAIT_OBJECT_0) + ")");
            break;
        }
        LogD("IPC", "ClientLoop received " + std::to_string(body->size()) + " bytes");
        auto req = Json::parse(*body);
        if (!req || req->type != Json::Type::Object) {
            LogW("IPC", "Malformed JSON frame from client");
            continue;
        }
        Json response = Json::Object();
        response["id"] = Json::Number((*req)["id"].asNumber(0));
        if (handler_) {
            try {
                response["ok"] = Json::Bool(true);
                response["data"] = handler_(*req);
            } catch (const std::exception& e) {
                response["ok"] = Json::Bool(false);
                response["error"] = Json::String(e.what());
                LogE("IPC", "Command handler threw: " + std::string(e.what()));
            }
        } else {
            response["ok"] = Json::Bool(false);
            response["error"] = Json::String("no command handler");
        }
        if (!WriteIpcFrame(pipe, response.dump())) break;
    }
    {
        std::lock_guard<std::mutex> lock(clientsMu_);
        clients_.erase(std::remove(clients_.begin(), clients_.end(), pipe), clients_.end());
    }
    ::FlushFileBuffers(pipe);
    ::DisconnectNamedPipe(pipe);
    LogI("IPC", "Client disconnected pid=" + std::to_string(clientPid));
}

void IpcServer::Broadcast(const EventRecord& record) {
    std::vector<HANDLE> snapshot;
    {
        std::lock_guard<std::mutex> lock(clientsMu_);
        snapshot = clients_;
    }
    if (snapshot.empty()) return;
    Json msg = Json::Object();
    msg["event"] = Json::String("av_event");
    msg["record"] = record.ToJson();
    std::string frame = msg.dump();
    for (HANDLE h : snapshot) {
        WriteIpcFrame(h, frame);
    }
}

// ---------------------------------------------------------------------------
// IpcClient
// ---------------------------------------------------------------------------
IpcClient::IpcClient(std::wstring pipeName) : pipeName_(std::move(pipeName)) {}

IpcClient::~IpcClient() { Disconnect(); }

bool IpcClient::Connected() const { return static_cast<bool>(pipe_) && running_; }

void IpcClient::SetEventHandler(EventHandler handler) {
    std::lock_guard<std::mutex> lock(eventMu_);
    eventHandler_ = std::move(handler);
}

bool IpcClient::Connect(int timeoutMs) {
    if (Connected()) return true;
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 200) {
        HANDLE h = ::CreateFileW(pipeName_.c_str(), GENERIC_READ | GENERIC_WRITE,
                                 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            pipe_.reset(h);
            if (!stopEvent_) stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
            ::ResetEvent(stopEvent_.get());
            running_ = true;
            reader_ = std::thread([this] { ReaderLoop(); });
            LogI("IPC", "Connected to StarlingsEndpointSecurity service");
            return true;
        }
        DWORD err = ::GetLastError();
        if (err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND) {
            LogW("IPC", "CreateFileW failed: " + LastErrorString(err));
            return false;
        }
        ::WaitNamedPipeW(pipeName_.c_str(), 200);
    }
    LogW("IPC", "Timed out connecting to service pipe");
    return false;
}

void IpcClient::Disconnect() {
    running_ = false;
    if (stopEvent_) ::SetEvent(stopEvent_.get());
    if (reader_.joinable()) reader_.join();
    pipe_.reset();
    {
        std::lock_guard<std::mutex> lock(pendingMu_);
        responses_.clear();
        pendingCv_.notify_all();
    }
}

std::optional<Json> IpcClient::Request(const Json& request, int timeoutMs) {
    if (!Connected()) {
        LogW("IPC", "Request failed: not connected");
        return std::nullopt;
    }
    uint64_t id = nextId_++;
    Json req = request;
    req["id"] = Json::Number(static_cast<double>(id));
    if (!WriteIpcFrame(pipe_.get(), req.dump())) {
        running_ = false;
        if (stopEvent_) ::SetEvent(stopEvent_.get());
        return std::nullopt;
    }
    std::unique_lock<std::mutex> lock(pendingMu_);
    bool arrived = pendingCv_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                                       [&] { return responses_.count(id) > 0 || !running_; });
    if (!arrived) {
        LogW("IPC", "Request " + std::to_string(id) + " timed out");
        return std::nullopt;
    }
    auto it = responses_.find(id);
    if (it == responses_.end()) {
        LogW("IPC", "Request " + std::to_string(id) + " aborted (running=" +
                    std::to_string(running_.load()) + ")");
        return std::nullopt;
    }
    Json result = std::move(it->second);
    responses_.erase(it);
    return result;
}

void IpcClient::ReaderLoop() {
    while (running_) {
        auto body = ReadIpcFrame(pipe_.get(), stopEvent_.get());
        if (!body) {
            LogD("IPC", "Client ReaderLoop ended (stop=" +
                        std::to_string(::WaitForSingleObject(stopEvent_.get(), 0) == WAIT_OBJECT_0) + ")");
            break;
        }
        LogD("IPC", "Client ReaderLoop received " + std::to_string(body->size()) + " bytes");
        auto msg = Json::parse(*body);
        if (!msg || msg->type != Json::Type::Object) continue;
        const Json* ev = msg->find("event");
        if (ev && ev->asString() == "av_event") {
            EventHandler handler;
            {
                std::lock_guard<std::mutex> lock(eventMu_);
                handler = eventHandler_;
            }
            if (handler) {
                try { handler((*msg)["record"]); } catch (...) {}
            }
            continue;
        }
        const Json* id = msg->find("id");
        if (id && id->type == Json::Type::Number) {
            {
                std::lock_guard<std::mutex> lock(pendingMu_);
                responses_[static_cast<uint64_t>(id->num)] = std::move(*msg);
            }
            pendingCv_.notify_all();
        }
    }
    running_ = false;
    pendingCv_.notify_all();
}

} // namespace av
