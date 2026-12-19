#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace noescape::minecraft {

struct ZipEntry {
    std::string name;
    uint16_t method{0};
    uint16_t flags{0};
    uint32_t crc{0};
    uint64_t compressedSize{0};
    uint64_t size{0};
    uint64_t localOffset{0};  // relative to the start of the archive proper (prepended data excluded)
    bool isDirectory() const { return !name.empty() && name.back() == '/'; }
};

enum class ZipStatus : uint8_t {
    Ok,
    NotZip,       // no end-of-central-directory record
    Corrupt,      // structure inconsistent, CRC or size mismatch, bad data
    Unsupported,  // encryption, unknown compression method
    TooLarge,     // exceeds the caller's limit
};

// Read-only view of a ZIP/JAR held in memory. Like the JVM it trusts the central directory, and it tolerates data
// prepended to the archive (self-extracting stubs).
class ZipArchive {
public:
    // `data` must outlive the archive. Archives with more than maxEntries entries are rejected with TooLarge.
    ZipStatus Open(const uint8_t* data, size_t size, size_t maxEntries = 25000);

    const std::vector<ZipEntry>& entries() const { return entries_; }
    size_t prependedBytes() const { return base_; }

    // Reads an entry. At most maxBytes are produced; a larger entry yields TooLarge. With prefixOnly the first
    // maxBytes are returned (no size/CRC verification), which is enough for magic-number checks.
    ZipStatus Read(const ZipEntry& e, size_t maxBytes, std::vector<uint8_t>& out, bool prefixOnly = false) const;

private:
    const uint8_t* data_{nullptr};
    size_t size_{0};
    size_t base_{0};
    std::vector<ZipEntry> entries_;
};

} // namespace noescape::minecraft
