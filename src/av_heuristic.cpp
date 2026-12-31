#include "av_heuristic.h"

#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <winver.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <set>
#include <unordered_set>

namespace av {

namespace {

// 全局可调阈值快照（默认值与原硬编码阈值一致）；由 HeuristicEngine::SetConfig 更新。
std::mutex g_configMu;
HeuristicConfig g_config;

HeuristicConfig SnapshotConfig() {
    std::lock_guard<std::mutex> lock(g_configMu);
    return g_config;
}

// ---------------------------------------------------------------------------
// 基础工具
// ---------------------------------------------------------------------------
std::string LowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string BaseNameLower(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    std::string name = pos == std::string::npos ? path : path.substr(pos + 1);
    return LowerAscii(name);
}

std::string ExtLower(const std::string& lowerPath) {
    std::string name = BaseNameLower(lowerPath);
    size_t dot = name.find_last_of('.');
    return dot == std::string::npos ? "" : name.substr(dot + 1);
}

uint16_t ReadU16(const std::vector<uint8_t>& d, size_t off) {
    if (off + 2 > d.size()) return 0;
    return static_cast<uint16_t>(d[off] | (d[off + 1] << 8));
}

uint32_t ReadU32(const std::vector<uint8_t>& d, size_t off) {
    if (off + 4 > d.size()) return 0;
    return static_cast<uint32_t>(d[off]) | (static_cast<uint32_t>(d[off + 1]) << 8) |
           (static_cast<uint32_t>(d[off + 2]) << 16) | (static_cast<uint32_t>(d[off + 3]) << 24);
}

uint64_t ReadU64(const std::vector<uint8_t>& d, size_t off) {
    if (off + 8 > d.size()) return 0;
    return static_cast<uint64_t>(ReadU32(d, off)) | (static_cast<uint64_t>(ReadU32(d, off + 4)) << 32);
}

bool ReadFileBytes(const std::wstring& path, size_t maxBytes, std::vector<uint8_t>& out) {
    ScopedHandle file(::CreateFileW(path.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) return false;
    LARGE_INTEGER size = {};
    if (!::GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0) return false;
    uint64_t want = std::min<uint64_t>(static_cast<uint64_t>(size.QuadPart), maxBytes);
    out.resize(static_cast<size_t>(want));
    DWORD got = 0;
    if (!::ReadFile(file.get(), out.data(), static_cast<DWORD>(out.size()), &got, nullptr)) return false;
    out.resize(got);
    return !out.empty();
}

double EntropyBytes(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    uint64_t hist[256] = {};
    for (size_t i = 0; i < len; ++i) ++hist[data[i]];
    double e = 0.0;
    for (uint64_t c : hist) {
        if (!c) continue;
        double p = static_cast<double>(c) / static_cast<double>(len);
        e -= p * std::log2(p);
    }
    return e;
}

bool ContainsAny(const std::string& text, std::initializer_list<const char*> needles) {
    for (const char* n : needles) {
        if (text.find(n) != std::string::npos) return true;
    }
    return false;
}

const char* FirstMatch(const std::string& text, std::initializer_list<const char*> needles) {
    for (const char* n : needles) {
        if (text.find(n) != std::string::npos) return n;
    }
    return nullptr;
}

void Add(HeuristicResult& r, const char* id, const char* desc, int weight) {
    r.signals.push_back({ id, desc, weight });
    r.score += weight;
}

void Finalize(HeuristicResult& r, const std::string& familyPrefix,
              int maliciousThreshold = 70, int suspiciousThreshold = 40) {
    r.score = std::max(0, std::min(100, r.score));
    if (r.score >= maliciousThreshold) {
        r.verdict = "malicious";
        r.family = familyPrefix;
    } else if (r.score >= suspiciousThreshold) {
        r.verdict = "suspicious";
        r.family = familyPrefix + ".Suspicious";
    } else {
        r.verdict = "clean";
        r.family.clear();
    }
    if (r.verdict != "clean" && !r.signals.empty()) {
        const HeuristicSignal* top = &r.signals.front();
        for (const auto& s : r.signals) {
            if (s.weight > top->weight) top = &s;
        }
        r.summary = top->desc;
    }
}

// 将文件内容展平为小写文本：识别 UTF-16LE（PowerShell 常见）并转为 UTF-8，其余按 ASCII 小写。
std::string FlattenText(const std::vector<uint8_t>& data, size_t maxBytes) {
    size_t len = std::min(data.size(), maxBytes);
    if (len == 0) return {};
    size_t probe = std::min<size_t>(len, 4096);
    size_t oddZeros = 0, evenZeros = 0;
    for (size_t i = 0; i + 1 < probe; i += 2) {
        if (data[i + 1] == 0) ++oddZeros;
        if (data[i] == 0) ++evenZeros;
    }
    bool utf16 = probe >= 8 && oddZeros > probe / 8 && oddZeros > evenZeros * 2;
    if (utf16) {
        std::wstring w;
        w.reserve(len / 2);
        for (size_t i = 0; i + 1 < len; i += 2) {
            w.push_back(static_cast<wchar_t>(data[i] | (data[i + 1] << 8)));
        }
        return LowerAscii(Utf8FromWide(w));
    }
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = data[i];
        if (c == 0) continue;
        out.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c));
    }
    return out;
}

// 判断路径/命令行是否位于用户可写目录（银狐常见投递位置）。
bool UserWritableImpl(const std::string& lower) {
    static const char* kDirs[] = {
        "\\appdata\\", "/appdata/", "\\temp\\", "/temp/", "\\downloads\\", "/downloads/",
        "\\users\\public\\", "/users/public/", "\\programdata\\", "/programdata/",
        "\\wechat files\\", "/wechat files/", "\\tencent files\\", "/tencent files/",
        "\\telegram desktop\\", "/telegram desktop/", "\\qq\\", "/qq/",
        "\\$recycle.bin\\", "\\windows\\temp\\", "\\desktop\\", "/desktop/"
    };
    for (const char* d : kDirs) {
        if (lower.find(d) != std::string::npos) return true;
    }
    return false;
}

bool LureImpl(const std::string& lower) {
    static const char* kWords[] = {
        u8"税务", u8"发票", u8"金税", u8"电子税务局", u8"财税", u8"财务", u8"稽查", u8"补贴",
        u8"退税", u8"社保", u8"医保", u8"工资", u8"薪资", u8"名单", u8"年报", u8"汇算",
        u8"清缴", u8"凭证", u8"开票", u8"申报", u8"银行", u8"网银", u8"银联", u8"客服",
        u8"通知", u8"邀请函", u8"补贴名单", u8"企业名单", u8"个体工商户", u8"工商户",
        u8"增值税", u8"个人所得税", u8"企业所得税", u8"财政", u8"国库", u8"清算",
        "invoice", "fapiao", "jinshui", "shuiwu", "tax-refund", "tax_refund", "salary-list",
        "payroll", "taxnotice", "tax-notice", "refund-list"
    };
    for (const char* w : kWords) {
        if (lower.find(w) != std::string::npos) return true;
    }
    return false;
}

bool DoubleExtImpl(const std::string& lowerFileName) {
    static const char* kDocs[] = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
        ".png", ".gif", ".txt", ".zip", ".rar", ".mp4", ".mp3", ".csv", ".wps", ".et"
    };
    static const char* kExecs[] = {
        ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".lnk", ".js", ".vbs", ".hta", ".msi"
    };
    for (const char* d : kDocs) {
        size_t p = lowerFileName.find(d);
        while (p != std::string::npos) {
            std::string rest = lowerFileName.substr(p + std::strlen(d));
            for (const char* e : kExecs) {
                if (rest == e) return true;
            }
            p = lowerFileName.find(d, p + 1);
        }
    }
    return false;
}

// 读取 PE 版本信息资源（CompanyName/ProductName/FileDescription/OriginalFilename）。
std::string ReadVersionStrings(const std::wstring& path) {
    DWORD dummy = 0;
    DWORD size = ::GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (size == 0) return {};
    std::vector<uint8_t> buf(size);
    if (!::GetFileVersionInfoW(path.c_str(), 0, size, buf.data())) return {};
    struct LangCp { WORD lang; WORD cp; };
    LangCp* trans = nullptr;
    UINT transLen = 0;
    std::wstring out;
    if (::VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                         reinterpret_cast<void**>(&trans), &transLen) && trans && transLen >= sizeof(LangCp)) {
        wchar_t sub[64] = {};
        static const wchar_t* kFields[] = { L"CompanyName", L"ProductName", L"FileDescription", L"OriginalFilename" };
        for (const wchar_t* field : kFields) {
            swprintf_s(sub, L"\\StringFileInfo\\%04x%04x\\%s", trans[0].lang, trans[0].cp, field);
            wchar_t* val = nullptr;
            UINT valLen = 0;
            if (::VerQueryValueW(buf.data(), sub, reinterpret_cast<void**>(&val), &valLen) && val && valLen) {
                out += val;
                out += L" ";
            }
        }
    }
    return LowerAscii(Utf8FromWide(out));
}

// ---------------------------------------------------------------------------
// 脚本 / 命令行共用规则：PowerShell 编码、下载、反射加载、防御规避等
// ---------------------------------------------------------------------------
void ScoreScriptText(const std::string& lower, HeuristicResult& r) {
    bool psEncoded = ContainsAny(lower, { "-encodedcommand", "-enc ", " -enc", "-e ", "encodedcommand" }) ||
                     lower.find("frombase64string") != std::string::npos;
    if (psEncoded) {
        Add(r, "ps_encoded", u8"PowerShell 编码命令 / FromBase64String", 28);
    }
    if (ContainsAny(lower, { "downloadstring", "downloadfile", "invoke-webrequest", "start-bitstransfer",
                             "net.webclient", "system.net.webclient", "urlopen", "xmlhttp", "winhttprequest",
                             "internetopen", "urldownloadtofile" })) {
        Add(r, "download_cradle", u8"脚本下载载荷（DownloadString/WebClient/WebRequest 等）", 22);
    }
    if (ContainsAny(lower, { "invoke-expression", "iex ", "iex(", "iex $", "invoke-command" })) {
        Add(r, "invoke_expression", u8"动态执行表达式（IEX / Invoke-Expression）", 15);
    }
    if (ContainsAny(lower, { "-executionpolicy bypass", "-exec bypass", "-ep bypass", "executionpolicy unrestricted",
                             "set-executionpolicy bypass" })) {
        Add(r, "ps_bypass", u8"绕过 PowerShell 执行策略", 12);
    }
    if (ContainsAny(lower, { "-windowstyle hidden", "-w hidden", "windowstyle hidden", "createobject(\"wscript.shell\").run",
                             "run \"powershell", ", 0, false", ",0,false" })) {
        Add(r, "hidden_window", u8"隐藏窗口执行", 12);
    }
    if (ContainsAny(lower, { "virtualalloc", "createremotethread", "writeprocessmemory", "ntunmapviewofsection",
                             "reflect", "assembly.load", "add-type", "dllimport", "callwindowproc",
                             "rtlmovememory", "marshal.copy", "getdelegateforfunctionpointer" })) {
        Add(r, "memory_exec", u8"内存加载 / 反射执行 / Shellcode 调用", 25);
    }
    if (ContainsAny(lower, { "amsiutils", "amsiinitfailed", "amsi.dll", "amsicontext", "amsiopen",
                             "amsiscanbuffer", "etw", "ntsetinformationprocess" })) {
        Add(r, "amsi_bypass", u8"AMSI / ETW 绕过特征", 25);
    }
    if (ContainsAny(lower, { "set-mppreference", "add-mppreference", "disableantispyware", "disablerealtimemonitoring",
                             "disablescriptscanning", "disbaleantispyware", "netsh advfirewall set",
                             "vssadmin delete shadows", "vssadmin.exe delete", "wevtutil cl", "wevtutil.exe cl",
                             "bcdedit /set", "wbadmin delete", "cipher /w" })) {
        Add(r, "defense_evasion", u8"关闭/破坏安全防护（Defender/防火墙/卷影/日志）", 28);
    }
    if (ContainsAny(lower, { "schtasks", "currentversion\\run", "currentversion\\runonce", "new-scheduledtask",
                             "register-scheduledtask", "winlogon", "userinit", "startup\\", "start menu\\programs\\startup",
                             "wmi eventfilter", "__eventfilter", "commandlineeventconsumer" })) {
        Add(r, "persistence", u8"持久化（计划任务 / Run 键 / 启动项 / WMI 订阅）", 14);
    }
    if (ContainsAny(lower, { "certutil -urlcache", "certutil.exe -urlcache", "certutil -decode", "certutil.exe -decode",
                             "certutil -decodehex", "bitsadmin /transfer", "mshta http", "mshta https",
                             "mshta javascript:", "mshta vbscript:", "regsvr32 /s /i:http", "scrobj.dll",
                             "rundll32 javascript:", "rundll32.exe javascript:", "installutil", "regasm ", "regsvcs " })) {
        Add(r, "lolbin_chain", u8"LOLBin 下载/执行链（certutil/bitsadmin/mshta/regsvr32 等）", 22);
    }
    if (ContainsAny(lower, { "charcode", "[char]", "-bxor", "convert.tobase64string", "replace(\"", "reverse()",
                             "substring(", "gzipstream", "deflate", "frombase64string" })) {
        Add(r, "obfuscation", u8"脚本混淆 / 编码载荷", 10);
    }
    if (LureImpl(lower)) {
        Add(r, "lure_text", u8"脚本含财税/补贴/名单等银狐诱饵关键词", 10);
    }
}

// ---------------------------------------------------------------------------
// PE 启发
// ---------------------------------------------------------------------------
struct PeSection {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawPtr = 0;
    uint32_t characteristics = 0;
};

} // namespace

HeuristicConfig HeuristicConfig::FromJson(const Json& j) {
    HeuristicConfig c = Default();
    auto readInt = [&j](const char* key, int& out) {
        if (const Json* v = j.find(key)) {
            if (v->type == Json::Type::Number) out = static_cast<int>(v->num);
        }
    };
    readInt("pe_malicious", c.peMalicious);
    readInt("pe_suspicious", c.peSuspicious);
    readInt("script_malicious", c.scriptMalicious);
    readInt("script_suspicious", c.scriptSuspicious);
    readInt("lnk_malicious", c.lnkMalicious);
    readInt("lnk_suspicious", c.lnkSuspicious);
    readInt("office_malicious", c.officeMalicious);
    readInt("office_suspicious", c.officeSuspicious);
    readInt("archive_malicious", c.archiveMalicious);
    readInt("archive_suspicious", c.archiveSuspicious);
    readInt("behavior_malicious", c.behaviorMalicious);
    readInt("behavior_suspicious", c.behaviorSuspicious);
    c.Clamp();
    return c;
}

Json HeuristicConfig::ToJson() const {
    Json j = Json::Object();
    j["pe_malicious"] = Json::Number(peMalicious);
    j["pe_suspicious"] = Json::Number(peSuspicious);
    j["script_malicious"] = Json::Number(scriptMalicious);
    j["script_suspicious"] = Json::Number(scriptSuspicious);
    j["lnk_malicious"] = Json::Number(lnkMalicious);
    j["lnk_suspicious"] = Json::Number(lnkSuspicious);
    j["office_malicious"] = Json::Number(officeMalicious);
    j["office_suspicious"] = Json::Number(officeSuspicious);
    j["archive_malicious"] = Json::Number(archiveMalicious);
    j["archive_suspicious"] = Json::Number(archiveSuspicious);
    j["behavior_malicious"] = Json::Number(behaviorMalicious);
    j["behavior_suspicious"] = Json::Number(behaviorSuspicious);
    return j;
}

void HeuristicConfig::Clamp() {
    auto clampPair = [](int& malicious, int& suspicious) {
        if (malicious < 30) malicious = 30;
        if (malicious > 100) malicious = 100;
        if (suspicious < 10) suspicious = 10;
        if (suspicious > 99) suspicious = 99;
        // 可疑阈值必须严格低于恶意阈值，避免同一分数同时落入两档。
        if (suspicious >= malicious) suspicious = malicious > 10 ? malicious - 1 : 10;
    };
    clampPair(peMalicious, peSuspicious);
    clampPair(scriptMalicious, scriptSuspicious);
    clampPair(lnkMalicious, lnkSuspicious);
    clampPair(officeMalicious, officeSuspicious);
    clampPair(archiveMalicious, archiveSuspicious);
    clampPair(behaviorMalicious, behaviorSuspicious);
}

HeuristicConfig HeuristicEngine::GetConfig() {
    return SnapshotConfig();
}

void HeuristicEngine::SetConfig(const HeuristicConfig& config) {
    HeuristicConfig copy = config;
    copy.Clamp();
    std::lock_guard<std::mutex> lock(g_configMu);
    g_config = copy;
}

Json HeuristicResult::ToJson() const {
    Json j = Json::Object();
    j["score"] = Json::Number(score);
    j["verdict"] = Json::String(verdict);
    j["family"] = Json::String(family);
    j["summary"] = Json::String(summary);
    Json arr = Json::Array();
    for (const auto& s : signals) {
        Json o = Json::Object();
        o["id"] = Json::String(s.id);
        o["desc"] = Json::String(s.desc);
        o["weight"] = Json::Number(s.weight);
        arr.push(std::move(o));
    }
    j["signals"] = std::move(arr);
    return j;
}

bool HeuristicEngine::IsSignedTrusted(const std::wstring& path) {
    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();
    WINTRUST_DATA data = {};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &fileInfo;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // 不做联网吊销检查（fdwRevocationChecks = WTD_REVOKE_NONE），仅校验内嵌签名链。
    data.dwProvFlags = 0;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = ::WinVerifyTrust(nullptr, &action, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    ::WinVerifyTrust(nullptr, &action, &data);
    if (status == ERROR_SUCCESS) return true;

    // 许多 Windows 系统文件使用“目录签名（catalog）”而非内嵌签名，WinVerifyTrust 直接校验
    // 文件会返回 TRUST_E_NOSIGNATURE；这里再用 CryptCAT 系列 API 检查文件哈希是否在系统目录中。
    ScopedHandle file(::CreateFileW(path.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) return false;
    HCATADMIN catAdmin = nullptr;
    if (!::CryptCATAdminAcquireContext2(&catAdmin, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) {
        // 旧系统不支持 SHA256 目录上下文时退回默认（SHA1）上下文
        if (!::CryptCATAdminAcquireContext(&catAdmin, nullptr, 0)) return false;
    }
    DWORD hashLen = 0;
    ::CryptCATAdminCalcHashFromFileHandle2(catAdmin, file.get(), &hashLen, nullptr, 0);
    bool cataloged = false;
    if (hashLen > 0 && hashLen <= 256) {
        std::vector<BYTE> hash(hashLen);
        if (::CryptCATAdminCalcHashFromFileHandle2(catAdmin, file.get(), &hashLen, hash.data(), 0)) {
            HCATINFO info = ::CryptCATAdminEnumCatalogFromHash(catAdmin, hash.data(), hashLen, 0, nullptr);
            if (info) {
                cataloged = true;
                ::CryptCATAdminReleaseCatalogContext(catAdmin, info, 0);
            }
        }
    }
    ::CryptCATAdminReleaseContext(catAdmin, 0);
    return cataloged;
}

bool HeuristicEngine::IsUserWritablePath(const std::string& pathOrCommand) {
    return UserWritableImpl(LowerAscii(pathOrCommand));
}

bool HeuristicEngine::HasLureName(const std::string& lowerText) {
    return LureImpl(LowerAscii(lowerText));
}

bool HeuristicEngine::HasDoubleExtension(const std::string& lowerFileName) {
    return DoubleExtImpl(BaseNameLower(lowerFileName));
}

HeuristicResult HeuristicEngine::ScanPe(const std::wstring& path, const std::string& lowerPath,
                                        const std::vector<uint8_t>& d) const {
    HeuristicResult r;
    const HeuristicConfig cfg = SnapshotConfig();
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') return r;
    uint32_t peOff = ReadU32(d, 0x3C);
    if (peOff + 24 > d.size() || d[peOff] != 'P' || d[peOff + 1] != 'E' ||
        d[peOff + 2] != 0 || d[peOff + 3] != 0) {
        Add(r, "malformed_pe", u8"PE 头损坏或不完整", 15);
        Finalize(r, "SilverFox.PE", cfg.peMalicious, cfg.peSuspicious);
        return r;
    }
    uint16_t numSections = ReadU16(d, peOff + 6);
    uint16_t optSize = ReadU16(d, peOff + 20);
    size_t opt = static_cast<size_t>(peOff) + 24;
    if (opt + 2 > d.size()) return r;
    uint16_t magic = ReadU16(d, opt);
    bool is64 = magic == 0x20B;
    bool is32 = magic == 0x10B;
    if (!is64 && !is32) {
        Add(r, "malformed_pe", u8"PE 可选头 magic 异常", 15);
        Finalize(r, "SilverFox.PE", cfg.peMalicious, cfg.peSuspicious);
        return r;
    }
    uint32_t entryRva = ReadU32(d, opt + 16);
    uint32_t numRva = ReadU32(d, opt + (is64 ? 108 : 92));
    size_t dataDir = opt + (is64 ? 112 : 96);
    auto dirRva = [&](size_t index) -> uint32_t {
        if (index >= numRva) return 0;
        return ReadU32(d, dataDir + index * 8);
    };
    auto dirSize = [&](size_t index) -> uint32_t {
        if (index >= numRva) return 0;
        return ReadU32(d, dataDir + index * 8 + 4);
    };
    (void)dirSize;

    // 节区表
    std::vector<PeSection> sections;
    size_t secOff = opt + optSize;
    for (uint16_t i = 0; i < numSections && i < 96; ++i) {
        size_t o = secOff + static_cast<size_t>(i) * 40;
        if (o + 40 > d.size()) break;
        PeSection s;
        char name[9] = {};
        std::memcpy(name, d.data() + o, 8);
        s.name = name;
        s.virtualSize = ReadU32(d, o + 8);
        s.virtualAddress = ReadU32(d, o + 12);
        s.rawSize = ReadU32(d, o + 16);
        s.rawPtr = ReadU32(d, o + 20);
        s.characteristics = ReadU32(d, o + 36);
        sections.push_back(s);
    }
    auto rvaToOff = [&](uint32_t rva) -> size_t {
        for (const auto& s : sections) {
            uint32_t span = std::max(s.virtualSize, s.rawSize);
            if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
                uint32_t delta = rva - s.virtualAddress;
                if (delta >= s.rawSize) return 0;
                size_t off = static_cast<size_t>(s.rawPtr) + delta;
                return off < d.size() ? off : 0;
            }
        }
        return 0;
    };

    // 节区异常：高熵、RWX、加壳节名
    int highEntropySections = 0;
    int rwxSections = 0;
    bool packerName = false;
    static const char* kPackers[] = { "upx0", "upx1", "upx2", ".aspack", ".adata", ".vmp0", ".vmp1",
                                      ".themida", ".petite", ".mpress", ".nsp0", ".enigma", ".packed" };
    uint32_t maxRawEnd = 0;
    for (const auto& s : sections) {
        std::string nm = LowerAscii(s.name);
        for (const char* p : kPackers) {
            if (nm.rfind(p, 0) == 0) packerName = true;
        }
        if (s.rawSize >= 4096 && s.rawPtr + s.rawSize <= d.size()) {
            double e = EntropyBytes(d.data() + s.rawPtr, s.rawSize);
            if (e >= 7.2) ++highEntropySections;
        }
        bool wr = (s.characteristics & 0x80000000u) != 0;
        bool ex = (s.characteristics & 0x20000000u) != 0;
        if (wr && ex && s.rawSize >= 512) ++rwxSections;
        maxRawEnd = std::max(maxRawEnd, s.rawPtr + s.rawSize);
    }
    if (packerName) Add(r, "packer_section", u8"已知加壳/保护器节名", 18);
    if (highEntropySections > 0) {
        Add(r, "high_entropy_section", u8"高熵节区（加密/压缩载荷）",
            12 + std::min(12, (highEntropySections - 1) * 6));
    }
    if (rwxSections > 0) Add(r, "rwx_section", u8"可写可执行（RWX）节区", 12);

    // 入口点不在任何节区（壳/手工映射常见）
    bool entryInSection = false;
    for (const auto& s : sections) {
        uint32_t span = std::max(s.virtualSize, s.rawSize);
        if (entryRva >= s.virtualAddress && entryRva < s.virtualAddress + span) entryInSection = true;
    }
    if (!sections.empty() && !entryInSection) Add(r, "entry_outside", u8"入口点位于节区之外", 18);

    // 覆盖数据（overlay）
    if (maxRawEnd > 0 && d.size() > static_cast<size_t>(maxRawEnd) + 65536) {
        size_t overlayLen = d.size() - maxRawEnd;
        if (EntropyBytes(d.data() + maxRawEnd, overlayLen) >= 7.0) {
            Add(r, "overlay_high_entropy", u8"文件尾部附加高熵数据（overlay）", 12);
        }
    }

    // 导入表解析（仅解析真正的导入函数，避免把 DLL 导出表误算为导入）
    std::unordered_set<std::string> imports;
    auto readCString = [&](size_t off, size_t maxLen) -> std::string {
        if (off == 0 || off >= d.size()) return {};
        std::string s;
        for (size_t i = off; i < d.size() && s.size() < maxLen && d[i] != 0; ++i) {
            s.push_back(static_cast<char>(d[i]));
        }
        return LowerAscii(s);
    };
    uint32_t importRva = dirRva(1);
    if (importRva) {
        size_t off = rvaToOff(importRva);
        for (size_t i = 0; off && off + 20 <= d.size() && i < 512; ++i, off += 20) {
            uint32_t oft = ReadU32(d, off);
            uint32_t nameRva = ReadU32(d, off + 12);
            uint32_t ft = ReadU32(d, off + 16);
            if (!oft && !nameRva && !ft) break;
            uint32_t thunkRva = oft ? oft : ft;
            if (!thunkRva) continue;
            size_t thunkOff = rvaToOff(thunkRva);
            if (!thunkOff) continue;
            for (size_t j = 0; j < 1024 && thunkOff + (is64 ? 8 : 4) <= d.size(); ++j) {
                uint64_t th = is64 ? ReadU64(d, thunkOff + j * 8) : ReadU32(d, thunkOff + j * 4);
                if (!th) break;
                uint64_t high = is64 ? 0x8000000000000000ULL : 0x80000000ULL;
                if (th & high) continue;
                size_t nameOff = rvaToOff(static_cast<uint32_t>(th & ~high));
                if (nameOff && nameOff + 2 < d.size()) {
                    std::string fn = readCString(nameOff + 2, 128);
                    if (!fn.empty()) imports.insert(fn);
                }
            }
        }
    }
    auto hasImp = [&](const char* n) { return imports.count(n) != 0; };
    auto any = [&](std::initializer_list<const char*> names) {
        for (const char* n : names) if (hasImp(n)) return true;
        return false;
    };
    if (hasImp("virtualallocex") && hasImp("writeprocessmemory") && any({ "createremotethread", "ntcreatethread", "rtlcreateuserthread" })) {
        Add(r, "remote_injection_imports", u8"导入远程注入 API（VirtualAllocEx+WriteProcessMemory+CreateRemoteThread）", 22);
    }
    if (any({ "ntunmapviewofsection", "zwunmapviewofsection" })) {
        Add(r, "process_hollowing_import", u8"导入进程镂空 API（NtUnmapViewOfSection）", 20);
    }
    if (any({ "urldownloadtofilea", "urldownloadtofilew", "internetopena", "internetopenw", "winhttpopen" }) &&
        any({ "internetreadfile", "winhttpsendrequest", "winhttpconnect", "httpsendrequesta", "httpsendrequestw" })) {
        Add(r, "download_imports", u8"导入网络下载 API", 12);
    }
    if (any({ "setwindowshookexa", "setwindowshookexw" })) Add(r, "hook_import", u8"导入全局钩子 API（SetWindowsHookEx）", 10);
    if (any({ "getasynckeystate", "getkeyboardstate" }) && any({ "setwindowshookexa", "setwindowshookexw", "getforegroundwindow" })) {
        Add(r, "keylog_import", u8"导入键盘记录相关 API", 10);
    }
    if (any({ "cryptencrypt", "cryptgenkey" }) && any({ "findfirstfilew", "findnextfilew" })) {
        Add(r, "ransom_import", u8"导入文件遍历 + 加密 API", 14);
    }
    if (any({ "adjusttokenprivileges" }) && any({ "lookupprivilegevaluea", "lookupprivilegevaluew" })) {
        Add(r, "privilege_import", u8"导入令牌提权 API", 8);
    }

    // 签名与版本信息
    bool trusted = IsSignedTrusted(path);
    std::string ver = ReadVersionStrings(path);
    bool hasVer = !ver.empty();
    bool lure = LureImpl(lowerPath);
    bool userWritable = UserWritableImpl(lowerPath);
    bool doubleExt = DoubleExtImpl(BaseNameLower(lowerPath));
    if (lure) Add(r, "lure_name", u8"文件名/路径含财税、补贴、名单等银狐诱饵关键词", 12);
    if (userWritable) Add(r, "user_writable_path", u8"位于临时目录/下载/聊天软件接收目录等用户可写路径", 10);
    if (doubleExt) Add(r, "double_extension", u8"双扩展名伪装（如 .pdf.exe / .docx.scr）", 20);
    // 银狐典型投递链组合：财税诱饵名 + 用户可写目录 + 未签名 / 双扩展名。
    if (lure && userWritable && !trusted) {
        Add(r, "lure_delivery_chain", u8"诱饵文件名 + 用户可写目录 + 无有效签名（银狐投递链）", 12);
    }
    if (doubleExt && lure && userWritable) {
        Add(r, "double_ext_chain", u8"双扩展名 + 财税诱饵名 + 用户可写目录（高置信银狐投递）", 20);
    }
    if (hasVer) {
        static const char* kBrands[] = {
            "microsoft", "google", "adobe", "tencent", "alipay", "taobao", "wechat", "icbc", "ccb", "abc", "boc", "cmb",
            "bank of china", "industrial and commercial", "china construction", "agricultural bank",
            u8"银联", u8"工商银行", u8"建设银行", u8"农业银行", u8"中国银行", u8"招商银行",
            u8"国家税务总局", u8"电子税务局", u8"腾讯", u8"微信", u8"支付宝", u8"钉钉", "kingsoft", u8"金山"
        };
        for (const char* b : kBrands) {
            if (ver.find(b) != std::string::npos) {
                if (!trusted) Add(r, "publisher_masquerade", u8"版本信息冒充知名厂商/银行/税务机构但无有效签名", 25);
                break;
            }
        }
        if (LureImpl(ver)) Add(r, "version_lure", u8"版本信息含财税/补贴等诱饵描述", 10);
    }

    // 内嵌可疑字符串（配置、释放载荷、脚本片段）
    std::string flat = FlattenText(d, std::min<size_t>(d.size(), 4 * 1024 * 1024));
    if (ContainsAny(flat, { "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression" })) {
        Add(r, "embedded_ps", u8"可执行文件内嵌 PowerShell 编码/下载/执行片段", 12);
    }
    if (ContainsAny(flat, { "currentversion\\run", "schtasks /create", "vssadmin delete shadows", "bcdedit /set" })) {
        Add(r, "embedded_persistence", u8"可执行文件内嵌持久化/破坏命令", 10);
    }
    if (ContainsAny(flat, { "set-mppreference", "disablerealtimemonitoring", "amsiinitfailed", "amsi.dll" })) {
        Add(r, "embedded_evasion", u8"可执行文件内嵌安全软件规避片段", 14);
    }
    if (LureImpl(flat)) Add(r, "embedded_lure", u8"可执行文件内嵌财税/补贴/名单诱饵文案", 8);

    // 仅当存在其他异常时才累计“未签名/无版本信息”，避免把普通未签名程序直接判可疑。
    int baseScore = r.score;
    if (baseScore >= 12) {
        if (!trusted) Add(r, "unsigned", u8"无有效 Authenticode 数字签名", 5);
        if (!hasVer) Add(r, "no_version_info", u8"缺少版本信息资源", 5);
    }
    if (trusted) Add(r, "signed_trusted", u8"Authenticode 签名校验通过（降低评分）", -45);
    Finalize(r, "SilverFox.PE", cfg.peMalicious, cfg.peSuspicious);
    return r;
}

// ---------------------------------------------------------------------------
// 脚本启发
// ---------------------------------------------------------------------------
HeuristicResult HeuristicEngine::ScanScript(const std::string& lowerPath, const std::vector<uint8_t>& data) const {
    HeuristicResult r;
    std::string text = FlattenText(data, 2 * 1024 * 1024);
    ScoreScriptText(text, r);
    if (LureImpl(lowerPath)) Add(r, "lure_name", u8"脚本文件名/路径含财税、补贴、名单等诱饵关键词", 12);
    if (UserWritableImpl(lowerPath) && r.score > 0) {
        Add(r, "user_writable_path", u8"脚本位于临时目录/下载/聊天软件接收目录", 8);
    }
    const HeuristicConfig cfg = SnapshotConfig();
    Finalize(r, "SilverFox.Script", cfg.scriptMalicious, cfg.scriptSuspicious);
    return r;
}

// ---------------------------------------------------------------------------
// LNK 快捷方式启发
// ---------------------------------------------------------------------------
HeuristicResult HeuristicEngine::ScanLnk(const std::string& lowerPath, const std::vector<uint8_t>& data) const {
    HeuristicResult r;
    if (data.size() < 0x4C || ReadU32(data, 0) != 0x4C) return r;
    // 提取 ASCII 与 UTF-16LE 字符串（LNK 的 CommandLineArguments/IconLocation 等为 StringData）
    std::string text;
    text.reserve(data.size());
    for (size_t i = 0; i < data.size(); ++i) {
        uint8_t c = data[i];
        if (c >= 32 && c < 127) text.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? c + 32 : c));
        else text.push_back('\n');
    }
    std::wstring w;
    for (size_t i = 0; i + 1 < data.size(); i += 2) {
        wchar_t ch = static_cast<wchar_t>(data[i] | (data[i + 1] << 8));
        if (ch >= 32 && ch < 127) w.push_back(static_cast<wchar_t>(towlower(ch)));
    }
    text += "\n" + Utf8FromWide(w);
    text = LowerAscii(text);

    const char* lol = FirstMatch(text, { "powershell", "pwsh", "cmd.exe", "mshta", "rundll32", "regsvr32",
                                         "wscript", "cscript", "certutil", "bitsadmin", "msiexec", "wmic",
                                         "curl", "installutil", "regasm", "regsvcs" });
    if (lol) Add(r, "lnk_lolbin", u8"快捷方式目标/参数指向脚本宿主或 LOLBin", 24);
    if (ContainsAny(text, { "-encodedcommand", "frombase64string", "downloadstring", "downloadfile",
                            "invoke-webrequest", "javascript:", "vbscript:", "scrobj.dll", "-windowstyle hidden",
                            " -w hidden", "http://", "https://", "executionpolicy bypass", " -enc " })) {
        Add(r, "lnk_malicious_args", u8"快捷方式携带编码/下载/远程脚本参数", 22);
    }
    if (UserWritableImpl(text)) Add(r, "lnk_user_path", u8"快捷方式目标位于临时目录/用户可写目录", 12);
    uint32_t showCmd = ReadU32(data, 0x3C);
    if (showCmd == 0 || showCmd == 7) Add(r, "lnk_hidden_window", u8"快捷方式配置为隐藏/最小化窗口启动", 8);
    if (LureImpl(lowerPath)) Add(r, "lure_name", u8"快捷方式文件名含财税、补贴、名单等诱饵关键词", 12);
    if (r.score >= 20 && UserWritableImpl(lowerPath)) {
        Add(r, "lnk_in_user_dir", u8"快捷方式自身位于下载/聊天接收等用户可写目录", 8);
    }
    const HeuristicConfig cfg = SnapshotConfig();
    Finalize(r, "SilverFox.LNK", cfg.lnkMalicious, cfg.lnkSuspicious);
    return r;
}

// ---------------------------------------------------------------------------
// Office 文档 / 宏启发
// ---------------------------------------------------------------------------
HeuristicResult HeuristicEngine::ScanOffice(const std::string& lowerPath, const std::vector<uint8_t>& data) const {
    HeuristicResult r;
    std::string raw(reinterpret_cast<const char*>(data.data()), data.size());
    std::string lowerRaw = LowerAscii(raw);
    std::string flat = FlattenText(data, std::min<size_t>(data.size(), 8 * 1024 * 1024));
    std::string ext = ExtLower(lowerPath);
    bool ole = data.size() > 8 && data[0] == 0xD0 && data[1] == 0xCF && data[2] == 0x11 && data[3] == 0xE0;
    bool macroExt = ext == "docm" || ext == "xlsm" || ext == "pptm" || ext == "dotm" || ext == "xltm" || ext == "potm";
    bool hasVba = lowerRaw.find("vbaproject.bin") != std::string::npos || flat.find("vbaproject") != std::string::npos;
    bool hasAuto = ContainsAny(flat, { "autoopen", "document_open", "workbook_open", "auto_open", "autoexec" }) ||
                   ContainsAny(lowerRaw, { "autoopen", "document_open", "workbook_open", "auto_open" });
    if (hasVba) Add(r, "office_macro", u8"文档包含 VBA 宏工程（vbaProject.bin）", 32);
    if (macroExt) Add(r, "macro_enabled_ext", u8"启用宏的文档扩展名（docm/xlsm/pptm 等）", 12);
    if (hasAuto) Add(r, "macro_autoexec", u8"宏包含 AutoOpen/Document_Open/Workbook_Open 自动执行入口", 26);
    if (ContainsAny(flat, { "createobject", "wscript.shell", "shell(", "powershell", "mshta", "urlmon",
                            "xmlhttp", "adodb.stream", "savetofile", "environ(\"temp\")", "virtualalloc",
                            "createremotethread", "kernel32", "declare ptrsafe", "declare function" })) {
        Add(r, "macro_suspicious_code", u8"宏代码调用 Shell/下载/内存执行等高风险 API", 22);
    }
    if (LureImpl(lowerPath)) Add(r, "lure_name", u8"文档文件名含财税、补贴、名单等诱饵关键词", 12);
    if (UserWritableImpl(lowerPath) && r.score > 0) {
        Add(r, "user_writable_path", u8"文档位于下载/聊天软件接收等用户可写目录", 8);
    }
    if (ole && !hasVba && hasAuto) Add(r, "ole_autoexec", u8"OLE 文档包含自动执行宏入口", 20);
    if (ext == "rtf" && ContainsAny(lowerRaw, { "\\objupdate", "\\objclass", "equation.3", "\\objdata" })) {
        Add(r, "rtf_object", u8"RTF 内嵌可触发对象（objupdate/objclass）", 25);
    }
    const HeuristicConfig cfg = SnapshotConfig();
    Finalize(r, "SilverFox.Document", cfg.officeMalicious, cfg.officeSuspicious);
    return r;
}

// ---------------------------------------------------------------------------
// ZIP / ISO 压缩包启发：检查包内文件名是否包含 LNK/脚本/可执行文件
// ---------------------------------------------------------------------------
HeuristicResult HeuristicEngine::ScanArchive(const std::string& lowerPath, const std::vector<uint8_t>& data) const {
    HeuristicResult r;
    std::set<std::string> names;
    // 扫描可打印 ASCII 串与 UTF-16LE 串中出现的文件名
    auto consider = [&](const std::string& rawName) {
        std::string n = LowerAscii(rawName);
        size_t slash = n.find_last_of("\\/");
        if (slash != std::string::npos) n = n.substr(slash + 1);
        if (n.size() < 4 || n.size() > 160) return;
        static const char* kExts[] = { ".lnk", ".exe", ".scr", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe",
                                       ".hta", ".bat", ".cmd", ".ps1", ".msi", ".wsf", ".wsh", ".url" };
        for (const char* e : kExts) {
            size_t el = std::strlen(e);
            if (n.size() > el && n.compare(n.size() - el, el, e) == 0) {
                names.insert(n);
                break;
            }
        }
    };
    std::string cur;
    for (size_t i = 0; i < data.size(); ++i) {
        uint8_t c = data[i];
        // 允许 UTF-8 多字节字符（>=0x80）作为文件名的一部分，避免中文文件名被截断。
        if ((c >= 32 && c < 127) || c >= 0x80) {
            cur.push_back(static_cast<char>(c));
        } else {
            if (cur.size() >= 4) consider(cur);
            cur.clear();
        }
    }
    if (cur.size() >= 4) consider(cur);
    std::wstring w;
    for (size_t i = 0; i + 1 < data.size(); i += 2) {
        wchar_t ch = static_cast<wchar_t>(data[i] | (data[i + 1] << 8));
        if (ch >= 32 && ch < 127) w.push_back(ch);
        else {
            if (w.size() >= 4) consider(Utf8FromWide(w));
            w.clear();
        }
    }
    if (w.size() >= 4) consider(Utf8FromWide(w));

    bool hasScriptOrLnk = false;
    bool hasExe = false;
    for (const auto& n : names) {
        if (ContainsAny(n, { ".lnk", ".js", ".jse", ".vbs", ".vbe", ".hta", ".bat", ".cmd", ".ps1", ".wsf", ".wsh" })) hasScriptOrLnk = true;
        if (ContainsAny(n, { ".exe", ".scr", ".com", ".pif", ".msi", ".url" })) hasExe = true;
    }
    if (hasScriptOrLnk) Add(r, "archive_script_lnk", u8"压缩包内含 LNK/脚本/HTA 等可直接执行文件", 38);
    else if (hasExe) Add(r, "archive_executable", u8"压缩包内含可执行文件", 24);
    if (LureImpl(lowerPath)) Add(r, "lure_name", u8"压缩包文件名含财税、补贴、名单等诱饵关键词", 14);
    if (UserWritableImpl(lowerPath) && r.score > 0) {
        Add(r, "user_writable_path", u8"压缩包位于下载/聊天软件接收等用户可写目录", 8);
    }
    const HeuristicConfig cfg = SnapshotConfig();
    Finalize(r, "SilverFox.Archive", cfg.archiveMalicious, cfg.archiveSuspicious);
    return r;
}

// ---------------------------------------------------------------------------
// 文件静态启发入口
// ---------------------------------------------------------------------------
HeuristicResult HeuristicEngine::ScanFile(const std::wstring& path) const {
    HeuristicResult empty;
    std::string lowerPath = LowerAscii(Utf8FromWide(path));
    std::string ext = ExtLower(lowerPath);
    static const std::set<std::string> kScriptExts = {
        "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd"
    };
    static const std::set<std::string> kOfficeExts = {
        "doc", "docm", "dotm", "xls", "xlsm", "xltm", "ppt", "pptm", "potm", "rtf", "wps", "et", "dps"
    };
    static const std::set<std::string> kArchiveExts = { "zip", "iso", "img", "rar", "7z" };
    static const std::set<std::string> kPeExts = {
        "exe", "dll", "scr", "com", "pif", "cpl", "ocx", "sys", "drv", "mui"
    };

    bool script = kScriptExts.count(ext) != 0;
    bool office = kOfficeExts.count(ext) != 0;
    bool archive = kArchiveExts.count(ext) != 0;
    bool lnk = ext == "lnk";
    bool peExt = kPeExts.count(ext) != 0;
    if (!script && !office && !archive && !lnk && !peExt) return empty;

    size_t maxBytes = script ? 2 * 1024 * 1024 :
                      (office ? 16 * 1024 * 1024 :
                       (archive ? 32 * 1024 * 1024 : 32 * 1024 * 1024));
    std::vector<uint8_t> data;
    if (!ReadFileBytes(path, maxBytes, data)) return empty;

    // 按魔数优先识别，防止 PE 改名为 .pdf 等双扩展名绕过
    bool isMz = data.size() > 0x40 && data[0] == 'M' && data[1] == 'Z';
    bool isLnk = data.size() >= 0x4C && ReadU32(data, 0) == 0x4C &&
                 data[4] == 0x14 && data[5] == 0x00 && data[6] == 0x00 && data[7] == 0x00;
    bool isZip = data.size() > 4 && data[0] == 'P' && data[1] == 'K';
    if (isMz && !script && !lnk) return ScanPe(path, lowerPath, data);
    if (isLnk || lnk) return ScanLnk(lowerPath, data);
    if (script) return ScanScript(lowerPath, data);
    if (office) return ScanOffice(lowerPath, data);
    if (isZip || archive) return ScanArchive(lowerPath, data);
    if (peExt) return ScanPe(path, lowerPath, data);
    return empty;
}

// ---------------------------------------------------------------------------
// 命令行行为启发
// ---------------------------------------------------------------------------
HeuristicResult HeuristicEngine::EvaluateCommandLine(const std::string& imagePath,
                                                     const std::string& commandLine,
                                                     const std::string& parentImage) {
    HeuristicResult r;
    std::string imgPath = LowerAscii(imagePath);
    std::string img = BaseNameLower(imgPath);
    std::string cmd = LowerAscii(commandLine);
    std::string parent = BaseNameLower(parentImage);
    std::string whole = img + " " + cmd;

    bool imageUserWritable = UserWritableImpl(imgPath);
    bool cmdUserWritable = UserWritableImpl(cmd);
    bool userWritable = imageUserWritable || cmdUserWritable;
    bool lure = LureImpl(img) || LureImpl(cmd);

    static const std::set<std::string> kOffice = {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe",
        "wps.exe", "et.exe", "wpp.exe", "wpsoffice.exe", "acrord32.exe", "acrord64.exe", "acrobat.exe",
        "foxitpdfreader.exe", "foxitreader.exe"
    };
    static const std::set<std::string> kLol = {
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe",
        "installutil.exe", "regasm.exe", "regsvcs.exe", "curl.exe", "schtasks.exe"
    };
    static const std::set<std::string> kScriptHosts = {
        "wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe"
    };

    // 1. Office / WPS / PDF 阅读器派生脚本宿主、LOLBin 或用户可写目录中的可执行文件（银狐经典钓鱼链）
    if (kOffice.count(parent)) {
        if (kLol.count(img)) {
            Add(r, "office_spawn_lolbin", u8"Office/WPS/PDF 阅读器派生脚本宿主或 LOLBin", 45);
        } else if (imageUserWritable) {
            Add(r, "office_spawn_user_exe", u8"Office/WPS/PDF 阅读器派生用户可写目录中的可执行文件", 40);
        }
    }
    // 2. 脚本宿主再派生 powershell/cmd/rundll32
    if ((parent == "wscript.exe" || parent == "cscript.exe" || parent == "mshta.exe") &&
        (img == "powershell.exe" || img == "pwsh.exe" || img == "cmd.exe" || img == "rundll32.exe" || img == "regsvr32.exe")) {
        Add(r, "script_host_chain", u8"脚本宿主继续派生 PowerShell/CMD/Rundll32", 35);
    }
    // 3. 脚本宿主执行用户可写目录中的脚本文件（仅当命令行确实引用脚本文件，避免误伤普通 powershell 命令）
    bool scriptHostInvoked = kScriptHosts.count(img) != 0 ||
                             ContainsAny(cmd, { "powershell", "pwsh", "wscript", "cscript", "mshta" });
    bool scriptExtInCmd = ContainsAny(cmd, { ".vbs", ".js", ".jse", ".vbe", ".wsf", ".hta", ".ps1", ".psm1" });
    if (scriptHostInvoked && (imageUserWritable || (cmdUserWritable && scriptExtInCmd))) {
        Add(r, "script_in_user_dir", u8"脚本宿主执行临时/下载/聊天目录中的脚本", 22);
    }
    if (scriptHostInvoked && cmdUserWritable && scriptExtInCmd) {
        Add(r, "script_user_path", u8"命令行引用用户可写目录中的脚本文件", 25);
    }

    // 4. PowerShell 命令行特征（也覆盖 cmd /c powershell 与脚本内嵌 powershell）
    bool hasPs = whole.find("powershell") != std::string::npos || whole.find("pwsh") != std::string::npos;
    if (hasPs) {
        if (ContainsAny(cmd, { "-encodedcommand", " -enc ", "-enc ", " -e ", "encodedcommand", "frombase64string" })) {
            Add(r, "ps_encoded_cmd", u8"PowerShell 使用编码命令（-EncodedCommand/FromBase64String）", 35);
        }
        if (ContainsAny(cmd, { "downloadstring", "downloadfile", "invoke-webrequest", "start-bitstransfer",
                               "net.webclient", "system.net.webclient", "iwr ", "curl ", "wget " })) {
            Add(r, "ps_download", u8"PowerShell 远程下载载荷", 25);
        }
        if (ContainsAny(cmd, { "invoke-expression", "iex ", "iex(", "iex $", "invoke-command" })) {
            Add(r, "ps_iex", u8"PowerShell 动态执行（IEX/Invoke-Expression）", 15);
        }
        if (ContainsAny(cmd, { "-w hidden", "-windowstyle hidden", "windowstyle hidden" })) {
            Add(r, "ps_hidden", u8"PowerShell 隐藏窗口", 12);
        }
        if (ContainsAny(cmd, { "bypass", "unrestricted", "executionpolicy" })) {
            Add(r, "ps_bypass", u8"PowerShell 绕过执行策略", 12);
        }
        if (ContainsAny(cmd, { "reflect", "assembly.load", "virtualalloc", "createremotethread", "writeprocessmemory",
                               "add-type", "dllimport", "callwindowproc", "rtlmovememory", "marshal.copy" })) {
            Add(r, "ps_memory", u8"PowerShell 内存加载 / 反射执行", 25);
        }
        if (ContainsAny(cmd, { "amsiutils", "amsiinitfailed", "amsi.dll", "amsiopen", "amsiscanbuffer" })) {
            Add(r, "ps_amsi", u8"PowerShell 尝试绕过 AMSI", 25);
        }
        if (ContainsAny(cmd, { "set-mppreference", "add-mppreference", "disableantispyware", "disablerealtimemonitoring" })) {
            Add(r, "ps_disable_av", u8"PowerShell 尝试关闭杀毒/实时防护", 30);
        }
    }

    // 5. LOLBin 特征
    if (img == "mshta.exe") {
        if (ContainsAny(cmd, { "http://", "https://", "javascript:", "vbscript:" })) {
            Add(r, "mshta_remote", u8"mshta 执行远程 HTA 或 javascript:/vbscript: 载荷", 60);
        } else if (userWritable) {
            Add(r, "mshta_user_file", u8"mshta 执行用户可写目录中的 HTA", 30);
        }
    }
    if (img == "rundll32.exe") {
        if (ContainsAny(cmd, { "javascript:", "\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\" })) {
            Add(r, "rundll32_user_dll", u8"rundll32 从用户可写目录或 javascript: 加载 DLL", 35);
        }
    }
    if (img == "regsvr32.exe") {
        if (ContainsAny(cmd, { "/i:http", "scrobj.dll", "\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\" })) {
            Add(r, "regsvr32_squiblydoo", u8"regsvr32 远程脚本/用户可写目录注册（Squiblydoo）", 60);
        }
    }
    if (img == "certutil.exe" && ContainsAny(cmd, { "-urlcache", "-decode", "-decodehex", "-verifyctl" })) {
        Add(r, "certutil_abuse", u8"certutil 下载/解码载荷", 30);
    }
    if (img == "bitsadmin.exe" && ContainsAny(cmd, { "/transfer", "/addfile", "/upload" })) {
        Add(r, "bitsadmin_abuse", u8"bitsadmin 传输载荷", 30);
    }
    if (img == "wmic.exe" && ContainsAny(cmd, { "process call create", "process where", " /node:" })) {
        Add(r, "wmic_exec", u8"wmic 远程/无文件创建进程", 30);
    }
    if (img == "schtasks.exe" && ContainsAny(cmd, { "/create", "-create" })) {
        Add(r, "schtasks_create", u8"schtasks 创建计划任务持久化", 25);
        if (ContainsAny(cmd, { "powershell", "mshta", "cmd /c", "\\temp\\", "\\appdata\\", "\\users\\public\\" })) {
            Add(r, "schtasks_suspicious", u8"计划任务指向脚本宿主或用户可写目录", 20);
        }
    }
    if (img == "reg.exe" && ContainsAny(cmd, { " add ", " add\t" }) &&
        ContainsAny(cmd, { "\\run", "\\runonce", "\\winlogon", "\\image file execution options", "\\services\\" })) {
        Add(r, "reg_persistence", u8"reg add 写入 Run/Winlogon/IFEO/服务等敏感键", 30);
    }
    if (img == "sc.exe") {
        if (ContainsAny(cmd, { " create ", " config " }) && ContainsAny(cmd, { "binpath", "starlings" })) {
            Add(r, "sc_service", u8"sc 创建/修改服务配置", 25);
        }
    }
    if (ContainsAny(whole, { "vssadmin delete shadows", "vssadmin.exe delete shadows", "wbadmin delete catalog",
                             "bcdedit /set", "wevtutil cl", "wevtutil.exe cl", "cipher /w" })) {
        Add(r, "destructive_cmd", u8"删除卷影/日志或修改启动配置（勒索/破坏前兆）", 35);
    }
    if (ContainsAny(whole, { "net stop windefend", "sc stop windefend", "net stop starlings", "sc stop starlings",
                             "taskkill /f /im starlings", "taskkill /im starlings", "sc delete starlings" })) {
        Add(r, "disable_security", u8"尝试停止/删除安全防护服务", 40);
    }
    if (whole.find("starlingsendpointsecurity") != std::string::npos &&
        ContainsAny(whole, { "taskkill", "sc stop", "sc delete", "reg delete", "takeown", "icacls", "del ", "rmdir",
                             "remove-item", "wevtutil", "attrib", "net stop" })) {
        Add(r, "self_tamper", u8"尝试篡改/终止群星终端安全软件", 60);
    }
    if (img == "cmd.exe" && ContainsAny(cmd, { "powershell -enc", "powershell.exe -enc", "powershell -encodedcommand",
                                                "powershell -w hidden", "powershell -windowstyle hidden" })) {
        Add(r, "cmd_ps_encoded", u8"cmd 包装隐藏/编码 PowerShell", 25);
    }

    // 6. 诱饵文件名 + 用户可写路径（银狐常见“税务稽查名单.exe”投递）
    if (lure) Add(r, "lure_process", u8"进程名或命令行含财税/补贴/名单等银狐诱饵关键词", 20);
    if (imageUserWritable && imgPath.find("\\windows\\") == std::string::npos) {
        Add(r, "user_writable_process", u8"进程从临时/下载/聊天接收目录启动", 15);
    }
    // 随机化文件名：8 位以上且数字占比高，或连续 6 位以上字母数字混合且无常见单词
    std::string stem = img;
    size_t dot = stem.find_last_of('.');
    if (dot != std::string::npos) stem = stem.substr(0, dot);
    if (stem.size() >= 8) {
        size_t digits = 0, letters = 0;
        for (char c : stem) {
            if (c >= '0' && c <= '9') ++digits;
            else if (c >= 'a' && c <= 'z') ++letters;
        }
        if (digits >= 4 && letters >= 2 && digits * 2 >= stem.size()) {
            Add(r, "random_name", u8"进程名为随机化字母数字组合", 8);
        }
    }
    // 7. 脚本/文档诱饵名（wscript 执行“补贴名单.vbs”等）
    if (kScriptHosts.count(img) && (lure || (userWritable && ContainsAny(cmd, { ".vbs", ".js", ".jse", ".vbe", ".wsf", ".hta", ".ps1" })))) {
        Add(r, "script_lure", u8"脚本宿主执行带诱饵名称或位于用户目录的脚本", 15);
    }

    const HeuristicConfig cfg = SnapshotConfig();
    Finalize(r, "SilverFox.Behavior", cfg.behaviorMalicious, cfg.behaviorSuspicious);
    return r;
}

HeuristicResult HeuristicEngine::EvaluateBehavior(const BehaviorInput& input) const {
    HeuristicResult r = EvaluateCommandLine(input.imagePath, input.commandLine, input.parentImage);
    return r;
}

} // namespace av
