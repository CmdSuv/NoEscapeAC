#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace noescape::minecraft {

enum class InflateStatus : uint8_t {
    Ok,         // the stream ended (or `maxOut` was reached with allowTruncate)
    Truncated,  // input ended before the final block
    Corrupt,    // invalid code, distance or block
    TooLarge,   // output would exceed maxOut (and allowTruncate is false)
};

// Raw DEFLATE (RFC 1951). Appends to `out`; never writes more than `maxOut` bytes in total. With allowTruncate the
// decoder stops cleanly at maxOut (used to read just the first bytes of an entry).
InflateStatus Inflate(const uint8_t* in, size_t inLen, std::vector<uint8_t>& out, size_t maxOut, bool allowTruncate = false,
                      size_t* consumed = nullptr);

uint32_t Crc32(const uint8_t* data, size_t len, uint32_t seed = 0);

} // namespace noescape::minecraft
