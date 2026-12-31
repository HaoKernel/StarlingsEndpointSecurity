// 纯 C++17 图片资源生成器：自绘卡巴斯基风格盾牌图标与横幅（PNG + ICO）。
// 不依赖任何第三方图像库；PNG 使用合法 zlib stored deflate 块 + CRC32。

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct RGBA { uint8_t r, g, b, a; };

uint32_t Crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return crc ^ 0xFFFFFFFFu;
}

uint32_t Adler32(const uint8_t* data, size_t len) {
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

void AppendU32BE(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void Chunk(std::vector<uint8_t>& png, const char* type, const std::vector<uint8_t>& payload) {
    AppendU32BE(png, static_cast<uint32_t>(payload.size()));
    size_t start = png.size();
    png.insert(png.end(), payload.begin(), payload.end());
    std::string t(type, 4);
    png.insert(png.end(), t.begin(), t.end());
    uint32_t crc = Crc32(png.data() + start, png.size() - start);
    AppendU32BE(png, crc);
}

std::vector<uint8_t> EncodePng(int w, int h, const std::vector<RGBA>& pixels) {
    std::vector<uint8_t> raw;
    raw.reserve(static_cast<size_t>(h) * (1 + w * 4));
    for (int y = 0; y < h; ++y) {
        raw.push_back(0);
        const uint8_t* row = reinterpret_cast<const uint8_t*>(pixels.data() + static_cast<size_t>(y) * w);
        raw.insert(raw.end(), row, row + w * 4);
    }
    // zlib: CMF=0x78, FLG=0x01, 若干 stored deflate block, Adler32
    std::vector<uint8_t> z;
    z.push_back(0x78);
    z.push_back(0x01);
    size_t pos = 0;
    do {
        size_t block = std::min<size_t>(65535, raw.size() - pos);
        uint16_t len = static_cast<uint16_t>(block);
        uint16_t nlen = static_cast<uint16_t>(~len);
        z.push_back(pos + block >= raw.size() ? 0x01 : 0x00); // BFINAL
        z.push_back(static_cast<uint8_t>(len & 0xFF));
        z.push_back(static_cast<uint8_t>(len >> 8));
        z.push_back(static_cast<uint8_t>(nlen & 0xFF));
        z.push_back(static_cast<uint8_t>(nlen >> 8));
        z.insert(z.end(), raw.begin() + pos, raw.begin() + pos + block);
        pos += block;
    } while (pos < raw.size());
    AppendU32BE(z, Adler32(raw.data(), raw.size()));

    std::vector<uint8_t> png = { 137, 80, 78, 71, 13, 10, 26, 10 };
    std::vector<uint8_t> ihdr;
    AppendU32BE(ihdr, static_cast<uint32_t>(w));
    AppendU32BE(ihdr, static_cast<uint32_t>(h));
    ihdr.insert(ihdr.end(), { 8, 6, 0, 0, 0 });
    Chunk(png, "IHDR", ihdr);
    Chunk(png, "IDAT", z);
    Chunk(png, "IEND", {});
    return png;
}

// 盾牌形状：上半部矩形+圆弧，下半部收敛到尖角
bool InShield(double nx, double ny) {
    // nx,ny in [-1,1]
    if (ny < -0.72 || ny > 0.82) return false;
    double halfWidth = 0.0;
    if (ny < -0.25) {
        halfWidth = 0.62;
        double dy = (ny + 0.25) / 0.47;
        halfWidth *= std::sqrt(std::max(0.0, 1.0 - dy * dy * 0.55));
    } else {
        double t = (ny + 0.25) / 1.07;
        halfWidth = 0.62 * std::pow(std::max(0.0, 1.0 - t), 0.72);
    }
    return std::fabs(nx) <= halfWidth;
}

RGBA Blend(RGBA dst, RGBA src, double alpha) {
    return {
        static_cast<uint8_t>(dst.r * (1 - alpha) + src.r * alpha),
        static_cast<uint8_t>(dst.g * (1 - alpha) + src.g * alpha),
        static_cast<uint8_t>(dst.b * (1 - alpha) + src.b * alpha),
        static_cast<uint8_t>(std::max(static_cast<int>(dst.a), static_cast<int>(src.a * alpha)))
    };
}

std::vector<RGBA> RenderShield(int w, int h, bool banner) {
    std::vector<RGBA> px(static_cast<size_t>(w) * h);
    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            double u = static_cast<double>(x) / w;
            double v = static_cast<double>(y) / h;
            // 深色蓝灰渐变（卡巴斯基风格）
            RGBA c{
                static_cast<uint8_t>(11 + 12 * (1 - v)),
                static_cast<uint8_t>(18 + 20 * (1 - v)),
                static_cast<uint8_t>(30 + 28 * (1 - v)),
                255
            };
            // 中心绿色光晕
            double cx = banner ? 0.10 : 0.5;
            double cy = 0.5;
            double dist = std::hypot((u - cx) * (banner ? (w / static_cast<double>(h)) : 1.0), v - cy);
            double glow = std::exp(-dist * dist * 7.0) * 0.45;
            c = Blend(c, { 24, 210, 120, 255 }, glow);

            // 盾牌绘制
            double sx = banner ? (u - 0.10) * (w / static_cast<double>(h)) * 2.0 : (u - 0.5) * 2.0;
            double sy = (v - 0.5) * 2.0;
            double scale = banner ? 0.95 : 0.80;
            double nx = sx / scale, ny = sy / scale;
            if (InShield(nx, ny)) {
                double edge = std::fabs(nx) / 0.62;
                RGBA fill{
                    static_cast<uint8_t>(18 + 30 * (1 - v)),
                    static_cast<uint8_t>(95 + 90 * (1 - v)),
                    static_cast<uint8_t>(62 + 55 * (1 - v)),
                    255
                };
                c = Blend(c, fill, 0.92);
                if (InShield(nx * 0.86, ny * 0.88)) {
                    c = Blend(c, { 12, 26, 32, 255 }, 0.65);
                }
                // 盾牌内勾形（对勾）
                double qx = (nx + 0.02) * 1.0;
                double qy = (ny + 0.02) * 1.0;
                bool check = false;
                if (qx >= -0.30 && qx <= -0.02 && std::fabs(qy - (-0.02 - (qx + 0.30) * 0.95)) < 0.07) check = true;
                if (qx >= -0.04 && qx <= 0.34 && std::fabs(qy - (-0.28 + (qx + 0.04) * 1.15)) < 0.07) check = true;
                if (check) c = { 90, 245, 160, 255 };
                if (edge > 0.93) c = Blend(c, { 120, 255, 180, 255 }, 0.75);
            }
            // 右侧装饰扫描线（横幅）
            if (banner && u > 0.24) {
                double line = std::fmod(u * 26.0, 1.0);
                if (line < 0.012) c = Blend(c, { 40, 200, 130, 255 }, 0.12);
                double wave = 0.5 + 0.5 * std::sin(u * 18.0 + v * 5.0);
                c = Blend(c, { 20, 160, 110, 255 }, wave * 0.06);
            }
            px[static_cast<size_t>(y) * w + x] = c;
        }
    }
    return px;
}

bool WriteFileBytes(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return f.good();
}

void PushU32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

// Windows RC.exe 不支持 PNG 编码的 ICO 项（RC2176），因此输出标准 BMP/DIB 32 位 ICO：
// BITMAPINFOHEADER(biHeight = 2 * h) + 自底向上 BGRA XOR 位图 + 自底向上 1bpp AND 掩码。
std::vector<uint8_t> EncodeIcoBmp(uint32_t w, uint32_t h, const std::vector<RGBA>& px) {
    const uint32_t xorBytes = w * h * 4;
    const uint32_t andRowBytes = ((w + 31) / 32) * 4;
    const uint32_t andBytes = andRowBytes * h;
    const uint32_t dibBytes = 40 + xorBytes + andBytes;

    std::vector<uint8_t> ico;
    ico.push_back(0); ico.push_back(0);          // reserved
    ico.push_back(1); ico.push_back(0);          // type = ICO
    ico.push_back(1); ico.push_back(0);          // count = 1
    ico.push_back(static_cast<uint8_t>(w));
    ico.push_back(static_cast<uint8_t>(h));
    ico.push_back(0); ico.push_back(0);          // colorCount, reserved
    ico.push_back(1); ico.push_back(0);          // planes
    ico.push_back(32); ico.push_back(0);         // bitCount
    PushU32(ico, dibBytes);
    PushU32(ico, 22);                            // imageOffset

    PushU32(ico, 40);                            // biSize
    PushU32(ico, w);                             // biWidth
    PushU32(ico, h * 2);                         // biHeight (XOR + AND)
    ico.push_back(1); ico.push_back(0);          // biPlanes
    ico.push_back(32); ico.push_back(0);         // biBitCount
    PushU32(ico, 0);                             // biCompression = BI_RGB
    PushU32(ico, xorBytes + andBytes);           // biSizeImage
    PushU32(ico, 0); PushU32(ico, 0);            // biXPelsPerMeter, biYPelsPerMeter
    PushU32(ico, 0); PushU32(ico, 0);            // biClrUsed, biClrImportant

    for (uint32_t y = h; y-- > 0;) {
        for (uint32_t x = 0; x < w; ++x) {
            const RGBA& c = px[static_cast<size_t>(y) * w + x];
            ico.push_back(c.b);
            ico.push_back(c.g);
            ico.push_back(c.r);
            ico.push_back(c.a);
        }
    }
    for (uint32_t y = h; y-- > 0;) {
        for (uint32_t rowByte = 0; rowByte < andRowBytes; ++rowByte) {
            uint8_t bits = 0;
            for (uint32_t bit = 0; bit < 8; ++bit) {
                uint32_t x = rowByte * 8 + bit;
                if (x < w && px[static_cast<size_t>(y) * w + x].a < 128) {
                    bits |= static_cast<uint8_t>(0x80 >> bit);
                }
            }
            ico.push_back(bits);
        }
    }
    return ico;
}

} // namespace

int main(int argc, char** argv) {
    std::string outDir = ".\\";
    if (argc > 1) outDir = argv[1];
    if (!outDir.empty() && outDir.back() != '/' && outDir.back() != '\\') outDir += '\\';

    auto banner = EncodePng(760, 180, RenderShield(760, 180, true));
    auto iconPixels = RenderShield(64, 64, false);
    if (!WriteFileBytes(outDir + "banner.png", banner)) {
        std::fprintf(stderr, "Failed to write banner.png\n");
        return 1;
    }
    std::vector<uint8_t> ico = EncodeIcoBmp(64, 64, iconPixels);
    if (!WriteFileBytes(outDir + "shield.ico", ico)) {
        std::fprintf(stderr, "Failed to write shield.ico\n");
        return 1;
    }
    std::printf("Generated banner.png (%zu bytes) and shield.ico (%zu bytes)\n",
                banner.size(), ico.size());
    return 0;
}
