#include "noescape/minecraft/zip_reader.hpp"

#include "noescape/minecraft/inflate.hpp"

#include <algorithm>
#include <string>

namespace noescape::minecraft {

namespace {
uint16_t U16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t U32(const uint8_t* p) { return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24); }
uint64_t U64(const uint8_t* p) { return static_cast<uint64_t>(U32(p)) | (static_cast<uint64_t>(U32(p + 4)) << 32); }
} // namespace

ZipStatus ZipArchive::Open(const uint8_t* data, size_t size, size_t maxEntries) {
    data_ = data;
    size_ = size;
    base_ = 0;
    entries_.clear();
    if (size < 22) return ZipStatus::NotZip;

    // End of central directory: scan backwards over the maximum comment length.
    size_t eocd = std::string::npos;
    size_t lowest = size > 22 + 65535 ? size - 22 - 65535 : 0;
    for (size_t p = size - 22 + 1; p-- > lowest;) {
        if (U32(data + p) == 0x06054b50) {
            size_t commentLen = U16(data + p + 20);
            if (p + 22 + commentLen <= size) { eocd = p; break; }
        }
    }
    if (eocd == std::string::npos) return ZipStatus::NotZip;

    uint64_t total = U16(data + eocd + 10);
    uint64_t cdSize = U32(data + eocd + 12);
    uint64_t cdOffset = U32(data + eocd + 16);
    size_t cdEnd = eocd;  // the central directory ends where the (zip64) EOCD begins
    if (total == 0xFFFF || cdSize == 0xFFFFFFFFull || cdOffset == 0xFFFFFFFFull) {
        if (eocd < 20 || U32(data + eocd - 20) != 0x07064b50) return ZipStatus::Corrupt;
        uint64_t e64 = U64(data + eocd - 20 + 8);
        if (e64 > size || e64 + 56 > size || U32(data + e64) != 0x06064b50) {
            // a prepended archive shifts the recorded position: look just before the locator
            return ZipStatus::Corrupt;
        }
        total = U64(data + e64 + 32);
        cdSize = U64(data + e64 + 40);
        cdOffset = U64(data + e64 + 48);
        cdEnd = static_cast<size_t>(e64);
    }
    if (total > maxEntries) return ZipStatus::TooLarge;
    if (cdSize > cdEnd) return ZipStatus::Corrupt;
    size_t cenPos = cdEnd - static_cast<size_t>(cdSize);
    if (cdOffset > cenPos) return ZipStatus::Corrupt;
    base_ = cenPos - static_cast<size_t>(cdOffset);

    entries_.reserve(static_cast<size_t>(total));
    size_t p = cenPos;
    for (uint64_t i = 0; i < total; ++i) {
        if (p + 46 > cdEnd || U32(data + p) != 0x02014b50) return ZipStatus::Corrupt;
        ZipEntry e;
        e.flags = U16(data + p + 8);
        e.method = U16(data + p + 10);
        e.crc = U32(data + p + 16);
        e.compressedSize = U32(data + p + 20);
        e.size = U32(data + p + 24);
        size_t nameLen = U16(data + p + 28), extraLen = U16(data + p + 30), commentLen = U16(data + p + 32);
        e.localOffset = U32(data + p + 42);
        if (p + 46 + nameLen + extraLen + commentLen > cdEnd) return ZipStatus::Corrupt;
        e.name.assign(reinterpret_cast<const char*>(data + p + 46), nameLen);
        const uint8_t* extra = data + p + 46 + nameLen;
        // zip64 extended information (0x0001): only the fields whose 32-bit value is 0xFFFFFFFF are present
        for (size_t x = 0; x + 4 <= extraLen;) {
            uint16_t id = U16(extra + x), len = U16(extra + x + 2);
            if (x + 4 + len > extraLen) return ZipStatus::Corrupt;
            if (id == 0x0001) {
                size_t o = x + 4;
                auto take = [&](uint64_t& v, bool need) {
                    if (!need) return true;
                    if (o + 8 > x + 4 + len) return false;
                    v = U64(extra + o);
                    o += 8;
                    return true;
                };
                if (!take(e.size, e.size == 0xFFFFFFFFull) || !take(e.compressedSize, e.compressedSize == 0xFFFFFFFFull) ||
                    !take(e.localOffset, e.localOffset == 0xFFFFFFFFull)) {
                    return ZipStatus::Corrupt;
                }
            }
            x += 4 + len;
        }
        entries_.push_back(std::move(e));
        p += 46 + nameLen + extraLen + commentLen;
    }
    return ZipStatus::Ok;
}

ZipStatus ZipArchive::Read(const ZipEntry& e, size_t maxBytes, std::vector<uint8_t>& out, bool prefixOnly) const {
    out.clear();
    if (e.flags & 0x1) return ZipStatus::Unsupported;  // encrypted
    if (e.method != 0 && e.method != 8) return ZipStatus::Unsupported;
    if (!prefixOnly && e.size > maxBytes) return ZipStatus::TooLarge;
    if (e.localOffset > size_ || e.localOffset + base_ + 30 > size_) return ZipStatus::Corrupt;
    const uint8_t* lh = data_ + base_ + e.localOffset;
    if (U32(lh) != 0x04034b50) return ZipStatus::Corrupt;
    size_t dataStart = base_ + static_cast<size_t>(e.localOffset) + 30 + U16(lh + 26) + U16(lh + 28);
    if (dataStart > size_ || e.compressedSize > size_ - dataStart) return ZipStatus::Corrupt;
    const uint8_t* src = data_ + dataStart;
    size_t srcLen = static_cast<size_t>(e.compressedSize);
    size_t want = prefixOnly ? static_cast<size_t>(std::min<uint64_t>(maxBytes, e.size)) : static_cast<size_t>(e.size);

    if (e.method == 0) {
        if (!prefixOnly && e.compressedSize != e.size) return ZipStatus::Corrupt;
        size_t n = std::min(want, srcLen);
        out.assign(src, src + n);
    } else {
        out.reserve(std::min<size_t>(want, 1u << 20));
        InflateStatus st = Inflate(src, srcLen, out, want, prefixOnly);
        if (st != InflateStatus::Ok) { out.clear(); return st == InflateStatus::TooLarge ? ZipStatus::Corrupt : ZipStatus::Corrupt; }
    }
    if (prefixOnly) return ZipStatus::Ok;
    if (out.size() != e.size) { out.clear(); return ZipStatus::Corrupt; }
    if (Crc32(out.data(), out.size()) != e.crc) { out.clear(); return ZipStatus::Corrupt; }
    return ZipStatus::Ok;
}

} // namespace noescape::minecraft
