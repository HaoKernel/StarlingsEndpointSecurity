// 纯 C++17 + Windows WIC 图标转换工具：将 WebP 解码为 BGRA 并输出 PNG / BMP-DIB ICO。
// 用于把用户提供的 WebP 软件图标与按钮图标转换为 Tauri 与 Windows 安装包可用格式。

#include <windows.h>
#include <objbase.h>
#include <wincodec.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")

namespace {

struct Rgba { uint8_t b, g, r, a; };

// 系统 WIC 未注册 WebP 解码器，动态加载 libwebp（本机已有）解码 WebP 为 BGRA。
bool DecodeWebp(const std::wstring& path, uint32_t& w, uint32_t& h, std::vector<Rgba>& out) {
    static HMODULE lib = []() -> HMODULE {
        HMODULE h = ::LoadLibraryW(L"C:\\Program Files\\Netease\\MuMu\\nx_main\\webp.dll");
        if (!h) h = ::LoadLibraryW(L"C:\\Program Files\\qemu\\libwebp-7.dll");
        return h;
    }();
    if (!lib) { std::fprintf(stderr, "libwebp.dll not found\n"); return false; }
    using PGetInfo = int (*)(const uint8_t*, size_t, int*, int*);
    using PDecodeBgra = uint8_t* (*)(const uint8_t*, size_t, int*, int*);
    using PFree = void (*)(void*);
    auto getInfo = reinterpret_cast<PGetInfo>(::GetProcAddress(lib, "WebPGetInfo"));
    auto decode = reinterpret_cast<PDecodeBgra>(::GetProcAddress(lib, "WebPDecodeBGRA"));
    auto freeFn = reinterpret_cast<PFree>(::GetProcAddress(lib, "WebPFree"));
    if (!getInfo || !decode || !freeFn) { std::fprintf(stderr, "libwebp exports missing\n"); return false; }

    FILE* f = _wfopen(path.c_str(), L"rb");
    if (!f) { std::fwprintf(stderr, L"Cannot open %s\n", path.c_str()); return false; }
    std::fseek(f, 0, SEEK_END);
    long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> data(static_cast<size_t>(sz));
    bool readOk = std::fread(data.data(), 1, data.size(), f) == data.size();
    std::fclose(f);
    if (!readOk) return false;
    int iw = 0, ih = 0;
    if (!getInfo(data.data(), data.size(), &iw, &ih) || iw <= 0 || ih <= 0) {
        std::fwprintf(stderr, L"WebPGetInfo failed: %s\n", path.c_str());
        return false;
    }
    uint8_t* bgra = decode(data.data(), data.size(), &iw, &ih);
    if (!bgra) return false;
    w = static_cast<uint32_t>(iw);
    h = static_cast<uint32_t>(ih);
    out.resize(static_cast<size_t>(w) * h);
    std::memcpy(out.data(), bgra, out.size() * 4);
    freeFn(bgra);
    return true;
}

void PushU32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

bool WritePng(const std::wstring& path, uint32_t w, uint32_t h, const std::vector<Rgba>& src) {
    IWICImagingFactory* factory = nullptr;
    HRESULT hr = ::CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return false;
    IWICStream* stream = nullptr;
    IWICBitmapEncoder* encoder = nullptr;
    IWICBitmapFrameEncode* frame = nullptr;
    hr = factory->CreateStream(&stream);
    if (SUCCEEDED(hr)) hr = stream->InitializeFromFilename(path.c_str(), GENERIC_WRITE);
    if (SUCCEEDED(hr)) hr = factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder);
    if (SUCCEEDED(hr)) hr = encoder->Initialize(stream, WICBitmapEncoderNoCache);
    if (SUCCEEDED(hr)) hr = encoder->CreateNewFrame(&frame, nullptr);
    if (SUCCEEDED(hr)) hr = frame->Initialize(nullptr);
    if (SUCCEEDED(hr)) hr = frame->SetSize(w, h);
    WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
    if (SUCCEEDED(hr)) hr = frame->SetPixelFormat(&fmt);
    if (SUCCEEDED(hr)) {
        hr = frame->WritePixels(h, w * 4, static_cast<UINT>(src.size() * 4),
                                reinterpret_cast<BYTE*>(const_cast<Rgba*>(src.data())));
    }
    if (SUCCEEDED(hr)) hr = frame->Commit();
    if (SUCCEEDED(hr)) hr = encoder->Commit();
    if (frame) frame->Release();
    if (encoder) encoder->Release();
    if (stream) stream->Release();
    factory->Release();
    return SUCCEEDED(hr);
}

std::vector<Rgba> ScaleNearest(uint32_t tw, uint32_t th, uint32_t sw, uint32_t sh,
                               const std::vector<Rgba>& src);

std::vector<Rgba> ScaleWic(uint32_t tw, uint32_t th, uint32_t sw, uint32_t sh,
                           const std::vector<Rgba>& src) {
    IWICImagingFactory* factory = nullptr;
    HRESULT hr = ::CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(&factory));
    if (SUCCEEDED(hr)) {
        IWICBitmap* bmp = nullptr;
        IWICBitmapScaler* scaler = nullptr;
        hr = factory->CreateBitmapFromMemory(sw, sh, GUID_WICPixelFormat32bppBGRA,
                                             sw * 4, static_cast<UINT>(src.size() * 4),
                                             reinterpret_cast<BYTE*>(const_cast<Rgba*>(src.data())),
                                             &bmp);
        if (SUCCEEDED(hr)) hr = factory->CreateBitmapScaler(&scaler);
        if (SUCCEEDED(hr)) hr = scaler->Initialize(bmp, tw, th, WICBitmapInterpolationModeHighQualityCubic);
        if (SUCCEEDED(hr)) {
            WICRect rect = { 0, 0, static_cast<INT>(tw), static_cast<INT>(th) };
            std::vector<Rgba> out(static_cast<size_t>(tw) * th);
            hr = scaler->CopyPixels(&rect, tw * 4, static_cast<UINT>(out.size() * 4),
                                    reinterpret_cast<BYTE*>(out.data()));
            if (SUCCEEDED(hr)) {
                if (scaler) scaler->Release();
                if (bmp) bmp->Release();
                factory->Release();
                return out;
            }
        }
        if (scaler) scaler->Release();
        if (bmp) bmp->Release();
        factory->Release();
    }
    return ScaleNearest(tw, th, sw, sh, src);
}

std::vector<Rgba> ScaleNearest(uint32_t tw, uint32_t th, uint32_t sw, uint32_t sh,
                               const std::vector<Rgba>& src) {
    std::vector<Rgba> out(static_cast<size_t>(tw) * th);
    for (uint32_t y = 0; y < th; ++y) {
        uint32_t sy = static_cast<uint32_t>(static_cast<uint64_t>(y) * sh / th);
        for (uint32_t x = 0; x < tw; ++x) {
            uint32_t sx = static_cast<uint32_t>(static_cast<uint64_t>(x) * sw / tw);
            out[static_cast<size_t>(y) * tw + x] = src[static_cast<size_t>(sy) * sw + sx];
        }
    }
    return out;
}

bool WriteIco(const std::wstring& path, const std::vector<uint32_t>& sizes,
              uint32_t sw, uint32_t sh, const std::vector<Rgba>& src) {
    std::vector<std::vector<uint8_t>> dibs;
    for (uint32_t size : sizes) {
        std::vector<Rgba> img = ScaleWic(size, size, sw, sh, src);
        const uint32_t xorBytes = size * size * 4;
        const uint32_t andRowBytes = ((size + 31) / 32) * 4;
        const uint32_t andBytes = andRowBytes * size;
        std::vector<uint8_t> dib;
        dib.reserve(40 + xorBytes + andBytes);
        PushU32(dib, 40);
        PushU32(dib, size);
        PushU32(dib, size * 2);
        dib.push_back(1); dib.push_back(0);
        dib.push_back(32); dib.push_back(0);
        PushU32(dib, 0);
        PushU32(dib, xorBytes + andBytes);
        PushU32(dib, 0); PushU32(dib, 0); PushU32(dib, 0); PushU32(dib, 0);
        for (uint32_t y = size; y-- > 0;) {
            for (uint32_t x = 0; x < size; ++x) {
                const Rgba& c = img[static_cast<size_t>(y) * size + x];
                dib.push_back(c.b); dib.push_back(c.g); dib.push_back(c.r); dib.push_back(c.a);
            }
        }
        for (uint32_t y = size; y-- > 0;) {
            for (uint32_t rb = 0; rb < andRowBytes; ++rb) {
                uint8_t bits = 0;
                for (uint32_t bit = 0; bit < 8; ++bit) {
                    uint32_t x = rb * 8 + bit;
                    if (x < size && img[static_cast<size_t>(y) * size + x].a < 128)
                        bits |= static_cast<uint8_t>(0x80 >> bit);
                }
                dib.push_back(bits);
            }
        }
        dibs.push_back(std::move(dib));
    }
    std::vector<uint8_t> ico = { 0, 0, 1, 0 };
    ico.push_back(static_cast<uint8_t>(dibs.size()));
    ico.push_back(0);
    uint32_t offset = 6 + static_cast<uint32_t>(dibs.size()) * 16;
    for (size_t i = 0; i < dibs.size(); ++i) {
        uint32_t size = sizes[i];
        ico.push_back(static_cast<uint8_t>(size == 256 ? 0 : size));
        ico.push_back(static_cast<uint8_t>(size == 256 ? 0 : size));
        ico.push_back(0); ico.push_back(0);
        ico.push_back(1); ico.push_back(0);
        ico.push_back(32); ico.push_back(0);
        PushU32(ico, static_cast<uint32_t>(dibs[i].size()));
        PushU32(ico, offset);
        offset += static_cast<uint32_t>(dibs[i].size());
    }
    for (const auto& dib : dibs) ico.insert(ico.end(), dib.begin(), dib.end());
    FILE* f = _wfopen(path.c_str(), L"wb");
    if (!f) return false;
    bool ok = std::fwrite(ico.data(), 1, ico.size(), f) == ico.size();
    std::fclose(f);
    return ok;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 4) {
        std::fwprintf(stderr, L"Usage: ConvertIcons <desktop_dir> <icons_out_dir> <assets_out_dir>\n");
        return 1;
    }
    ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    std::wstring desktop = argv[1];
    if (!desktop.empty() && desktop.back() != L'\\') desktop += L'\\';
    std::wstring iconsDir = argv[2];
    std::wstring assetsDir = argv[3];
    ::CreateDirectoryW(iconsDir.c_str(), nullptr);
    ::CreateDirectoryW(assetsDir.c_str(), nullptr);

    uint32_t w = 0, h = 0;
    std::vector<Rgba> shield;
    if (!DecodeWebp(desktop + L"security-shield_icon-icons.com_52819.webp", w, h, shield)) {
        std::fprintf(stderr, "Failed to decode shield WebP\n");
        return 1;
    }
    std::wprintf(L"Decoded shield: %ux%u\n", w, h);
    WritePng(iconsDir + L"\\icon.png", w, h, shield);
    WritePng(iconsDir + L"\\32x32.png", 32, 32, ScaleWic(32, 32, w, h, shield));
    WritePng(iconsDir + L"\\128x128.png", 128, 128, ScaleWic(128, 128, w, h, shield));
    WritePng(iconsDir + L"\\128x128@2x.png", 256, 256, ScaleWic(256, 256, w, h, shield));
    WriteIco(iconsDir + L"\\icon.ico", { 16, 32, 48, 256 }, w, h, shield);
    WritePng(assetsDir + L"\\app_icon.png", 256, 256, ScaleWic(256, 256, w, h, shield));

    uint32_t rw = 0, rh = 0;
    std::vector<Rgba> radar;
    if (DecodeWebp(desktop + L"radar-sweep_38952.webp", rw, rh, radar)) {
        std::wprintf(L"Decoded radar: %ux%u\n", rw, rh);
        WritePng(assetsDir + L"\\scan_radar.png", rw, rh, radar);
    } else {
        std::fprintf(stderr, "Failed to decode radar WebP\n");
        return 1;
    }

    struct CopyItem { const wchar_t* src; const wchar_t* dst; };
    const CopyItem items[] = {
        { L"560914_security-alert-icon.png", L"cat_threats.png" },
        { L"560927_trojan-warning-icon.png", L"cat_scan.png" },
        { L"308168_system-administration-icon.png", L"cat_settings.png" },
        { L"about_3697.png", L"cat_about.png" },
        { L"cloudrefresh_icon-icons.com_54403.png", L"btn_update.png" },
        { L"438791_conversation-icon.png", L"btn_chat.png" },
        { L"311801_disabled-folder-icon.png", L"popup_block.png" },
    };
    for (const auto& it : items) {
        if (!::CopyFileW((desktop + it.src).c_str(), (assetsDir + L"\\" + it.dst).c_str(), FALSE)) {
            std::fwprintf(stderr, L"Copy failed: %s\n", it.src);
            return 1;
        }
    }
    std::wprintf(L"All icons converted and copied.\n");
    ::CoUninitialize();
    return 0;
}
