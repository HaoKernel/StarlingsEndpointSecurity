#include "av_sandbox.h"

#include <algorithm>
#include <chrono>

namespace av {

Json SandboxReport::ToJson() const {
    Json j = Json::Object();
    j["image_path"] = Json::String(imagePath);
    j["pid"] = Json::Number(pid);
    j["started"] = Json::Bool(started);
    j["timed_out"] = Json::Bool(timedOut);
    j["exit_code"] = Json::Number(exitCode);
    j["child_processes"] = Json::Number(childProcesses);
    j["limit_violations"] = Json::Number(limitViolations);
    j["duration_ms"] = Json::Number(static_cast<double>(durationMs));
    j["score"] = Json::Number(score);
    j["verdict"] = Json::String(verdict);
    return j;
}

namespace {
bool CreateLowIntegrityRestrictedToken(ScopedHandle& outToken) {
    HANDLE self = ::GetCurrentProcess();
    HANDLE primary = nullptr;
    if (!::OpenProcessToken(self, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY |
                                   TOKEN_ADJUST_DEFAULT, &primary)) {
        LogE("Sandbox", "OpenProcessToken failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    ScopedHandle primaryGuard(primary);
    HANDLE restricted = nullptr;
    if (!::CreateRestrictedToken(primary, DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr, 0, nullptr, &restricted)) {
        LogE("Sandbox", "CreateRestrictedToken failed: " + LastErrorString(::GetLastError()));
        return false;
    }
    outToken.reset(restricted);

    SID_IDENTIFIER_AUTHORITY mandAuth = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID sid = nullptr;
    if (!::AllocateAndInitializeSid(&mandAuth, 1, SECURITY_MANDATORY_LOW_RID,
                                    0, 0, 0, 0, 0, 0, 0, &sid)) {
        LogE("Sandbox", "AllocateAndInitializeSid(Low IL) failed");
        return false;
    }
    TOKEN_MANDATORY_LABEL label = {};
    label.Label.Sid = sid;
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = ::SetTokenInformation(outToken.get(), TokenIntegrityLevel, &label, sizeof(label));
    ::FreeSid(sid);
    if (!ok) {
        LogE("Sandbox", "SetTokenInformation(TokenIntegrityLevel) failed: " +
                        LastErrorString(::GetLastError()));
        return false;
    }
    return true;
}
} // namespace

SandboxReport JobSandbox::Run(const std::wstring& imagePath, int timeoutMs) {
    SandboxReport report;
    report.imagePath = Utf8FromWide(imagePath);
    auto startedAt = std::chrono::steady_clock::now();

    ScopedHandle token;
    if (!CreateLowIntegrityRestrictedToken(token)) return report;

    ScopedHandle job(::CreateJobObjectW(nullptr, nullptr));
    if (!job) {
        LogE("Sandbox", "CreateJobObjectW failed: " + LastErrorString(::GetLastError()));
        return report;
    }

    ScopedHandle port(::CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1));
    if (!port) {
        LogE("Sandbox", "CreateIoCompletionPort failed: " + LastErrorString(::GetLastError()));
        return report;
    }
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc = {};
    assoc.CompletionKey = job.get();
    assoc.CompletionPort = port.get();
    if (!::SetInformationJobObject(job.get(), JobObjectAssociateCompletionPortInformation,
                                   &assoc, sizeof(assoc))) {
        LogE("Sandbox", "Associate completion port failed: " + LastErrorString(::GetLastError()));
        return report;
    }

    const DWORD limitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                             JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                             JOB_OBJECT_LIMIT_PROCESS_TIME |
                             JOB_OBJECT_LIMIT_JOB_MEMORY;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext = {};
    ext.BasicLimitInformation.LimitFlags = limitFlags;
    ext.BasicLimitInformation.ActiveProcessLimit = 4;
    // JOBOBJECT_BASIC_LIMIT_INFORMATION::PerProcessUserTimeLimit 单位为 100ns，类型为 DWORD。
    ext.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = 5000ULL * 10000ULL; // 5 秒用户态 CPU 时间
    ext.JobMemoryLimit = 256ULL * 1024 * 1024;                              // 256 MB
    if (!::SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &ext, sizeof(ext))) {
        LogE("Sandbox", "SetInformationJobObject(ExtendedLimit) failed: " +
                        LastErrorString(::GetLastError()));
        return report;
    }
    // 通知限制使用独立结构，LimitFlags 仅接受 JOB_OBJECT_NOTIFICATION_LIMIT_VALID_FLAGS 子集。
    JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION notify = {};
    notify.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_JOB_TIME;
    notify.JobMemoryLimit = ext.JobMemoryLimit;
    notify.PerJobUserTimeLimit.QuadPart = 10000ULL * 10000ULL; // 10 秒作业用户态 CPU 时间
    if (!::SetInformationJobObject(job.get(), JobObjectNotificationLimitInformation, &notify, sizeof(notify))) {
        LogW("Sandbox", "SetInformationJobObject(NotificationLimit) failed: " +
                        LastErrorString(::GetLastError()));
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    BOOL created = ::CreateProcessAsUserW(
        token.get(), imagePath.c_str(), nullptr, nullptr, nullptr, FALSE,
        DETACHED_PROCESS | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!created) {
        LogW("Sandbox", "CreateProcessAsUserW failed: " + Utf8FromWide(imagePath) + " - " +
                        LastErrorString(::GetLastError()));
        return report;
    }
    ScopedHandle hProcess(pi.hProcess), hThread(pi.hThread);
    report.started = true;
    report.pid = pi.dwProcessId;

    if (!::AssignProcessToJobObject(job.get(), hProcess.get())) {
        LogE("Sandbox", "AssignProcessToJobObject failed: " + LastErrorString(::GetLastError()));
        ::TerminateProcess(hProcess.get(), 1);
        return report;
    }
    LogI("Sandbox", "Launched " + report.imagePath + " (PID=" + std::to_string(report.pid) +
                    ") in restricted Job for " + std::to_string(timeoutMs) + "ms");

    bool zeroActive = false;
    for (;;) {
        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startedAt).count();
        if (elapsedMs >= timeoutMs) { report.timedOut = true; break; }
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED* ov = nullptr;
        DWORD wait = static_cast<DWORD>(std::min<int64_t>(100, timeoutMs - elapsedMs));
        if (!::GetQueuedCompletionStatus(port.get(), &bytes, &key, &ov, wait)) continue;
        if (reinterpret_cast<HANDLE>(key) != job.get()) continue;
        switch (bytes) {
        case JOB_OBJECT_MSG_NEW_PROCESS:
            ++report.childProcesses;
            break;
        case JOB_OBJECT_MSG_EXIT_PROCESS:
        case JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS:
            break;
        case JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO:
            zeroActive = true;
            break;
        case JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT:
        case JOB_OBJECT_MSG_JOB_MEMORY_LIMIT:
        case JOB_OBJECT_MSG_END_OF_PROCESS_TIME:
            ++report.limitViolations;
            break;
        default:
            break;
        }
        if (zeroActive) break;
    }
    report.durationMs = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - startedAt).count());
    // JOB_OBJECT_MSG_NEW_PROCESS 也会为主进程发送一次，需扣除以避免所有样本被误计为派生子进程。
    if (report.childProcesses > 0) --report.childProcesses;
    if (report.timedOut) ::TerminateJobObject(job.get(), 1);
    DWORD code = 1;
    ::GetExitCodeProcess(hProcess.get(), &code);
    report.exitCode = code;
    report.score = std::min(1.0, report.childProcesses * 0.25 +
                                 report.limitViolations * 0.35 +
                                 (report.timedOut ? 0.40 : 0.0) +
                                 ((code != 0 && !report.timedOut) ? 0.10 : 0.0));
    report.verdict = report.score >= 0.60 ? "malicious" :
                     (report.score >= 0.30 ? "suspicious" : "clean");
    LogI("Sandbox", "Finished " + report.imagePath + ": score=" +
                    std::to_string(report.score) + " verdict=" + report.verdict +
                    " children=" + std::to_string(report.childProcesses) +
                    " limits=" + std::to_string(report.limitViolations) +
                    " timedOut=" + (report.timedOut ? "yes" : "no"));
    return report;
}

} // namespace av
