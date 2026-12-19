#include "noescape/minecraft/inflate.hpp"

#include <array>

namespace noescape::minecraft {

namespace {

constexpr int kMaxBits = 15;
constexpr int kFixLCodes = 288;
constexpr int kMaxLCodes = 286;
constexpr int kMaxDCodes = 30;

struct Huffman {
    int16_t count[kMaxBits + 1];
    int16_t symbol[kFixLCodes];
};

// Builds canonical decoding tables; returns <0 for an over-subscribed set, 0 for complete, >0 for incomplete.
int Construct(Huffman& h, const int16_t* length, int n) {
    for (int len = 0; len <= kMaxBits; ++len) h.count[len] = 0;
    for (int s = 0; s < n; ++s) ++h.count[length[s]];
    if (h.count[0] == n) return 0;
    int left = 1;
    for (int len = 1; len <= kMaxBits; ++len) {
        left <<= 1;
        left -= h.count[len];
        if (left < 0) return left;
    }
    int16_t offs[kMaxBits + 1];
    offs[1] = 0;
    for (int len = 1; len < kMaxBits; ++len) offs[len + 1] = static_cast<int16_t>(offs[len] + h.count[len]);
    for (int s = 0; s < n; ++s) {
        if (length[s] != 0) h.symbol[offs[length[s]]++] = static_cast<int16_t>(s);
    }
    return left;
}

struct State {
    const uint8_t* in;
    size_t inLen;
    size_t inPos{0};
    uint32_t bitBuf{0};
    int bitCnt{0};
    std::vector<uint8_t>* out;
    size_t outStart;
    size_t maxOut;
    bool allowTruncate;
    bool outFull{false};
};

// Returns -1 when the input is exhausted.
int Bits(State& s, int need) {
    uint32_t val = s.bitBuf;
    while (s.bitCnt < need) {
        if (s.inPos >= s.inLen) return -1;
        val |= static_cast<uint32_t>(s.in[s.inPos++]) << s.bitCnt;
        s.bitCnt += 8;
    }
    s.bitBuf = val >> need;
    s.bitCnt -= need;
    return static_cast<int>(val & ((1u << need) - 1));
}

int Decode(State& s, const Huffman& h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= kMaxBits; ++len) {
        int b = Bits(s, 1);
        if (b < 0) return -1;
        code |= b;
        int count = h.count[len];
        if (code - count < first) return h.symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -2;  // ran out of codes
}

// 0 ok, 1 truncated input, 2 corrupt, 3 too large, 4 stop (truncate allowed)
int Put(State& s, uint8_t b) {
    if (s.out->size() - s.outStart >= s.maxOut) {
        if (s.allowTruncate) { s.outFull = true; return 4; }
        return 3;
    }
    s.out->push_back(b);
    return 0;
}

constexpr int16_t kLens[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr int16_t kLext[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr int16_t kDists[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
constexpr int16_t kDext[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

int Codes(State& s, const Huffman& lencode, const Huffman& distcode) {
    while (true) {
        int sym = Decode(s, lencode);
        if (sym == -1) return 1;
        if (sym < 0) return 2;
        if (sym < 256) {
            int r = Put(s, static_cast<uint8_t>(sym));
            if (r) return r;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29) return 2;
            int e = Bits(s, kLext[sym]);
            if (e < 0) return 1;
            int len = kLens[sym] + e;
            int dsym = Decode(s, distcode);
            if (dsym == -1) return 1;
            if (dsym < 0 || dsym >= kMaxDCodes) return 2;
            int de = Bits(s, kDext[dsym]);
            if (de < 0) return 1;
            size_t dist = static_cast<size_t>(kDists[dsym]) + static_cast<size_t>(de);
            if (dist > s.out->size() - s.outStart) return 2;
            for (int i = 0; i < len; ++i) {
                int r = Put(s, (*s.out)[s.out->size() - dist]);
                if (r) return r;
            }
        }
    }
}

int Stored(State& s) {
    s.bitBuf = 0;
    s.bitCnt = 0;
    if (s.inPos + 4 > s.inLen) return 1;
    unsigned len = s.in[s.inPos] | (static_cast<unsigned>(s.in[s.inPos + 1]) << 8);
    unsigned nlen = s.in[s.inPos + 2] | (static_cast<unsigned>(s.in[s.inPos + 3]) << 8);
    s.inPos += 4;
    if (len != (~nlen & 0xFFFF)) return 2;
    if (s.inPos + len > s.inLen) return 1;
    for (unsigned i = 0; i < len; ++i) {
        int r = Put(s, s.in[s.inPos++]);
        if (r) return r;
    }
    return 0;
}

int Fixed(State& s) {
    static const std::array<Huffman, 2> tables = [] {
        std::array<Huffman, 2> t{};
        int16_t lengths[kFixLCodes];
        int sym = 0;
        for (; sym < 144; ++sym) lengths[sym] = 8;
        for (; sym < 256; ++sym) lengths[sym] = 9;
        for (; sym < 280; ++sym) lengths[sym] = 7;
        for (; sym < kFixLCodes; ++sym) lengths[sym] = 8;
        Construct(t[0], lengths, kFixLCodes);
        for (sym = 0; sym < kMaxDCodes; ++sym) lengths[sym] = 5;
        Construct(t[1], lengths, kMaxDCodes);
        return t;
    }();
    return Codes(s, tables[0], tables[1]);
}

int Dynamic(State& s) {
    static const int16_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    int nlen = Bits(s, 5), ndist = Bits(s, 5), ncode = Bits(s, 4);
    if (nlen < 0 || ndist < 0 || ncode < 0) return 1;
    nlen += 257; ndist += 1; ncode += 4;
    if (nlen > kMaxLCodes || ndist > kMaxDCodes) return 2;
    int16_t lengths[kMaxLCodes + kMaxDCodes];
    int index = 0;
    for (; index < ncode; ++index) {
        int b = Bits(s, 3);
        if (b < 0) return 1;
        lengths[order[index]] = static_cast<int16_t>(b);
    }
    for (; index < 19; ++index) lengths[order[index]] = 0;
    Huffman lencode, distcode;
    if (Construct(lencode, lengths, 19) != 0) return 2;
    index = 0;
    while (index < nlen + ndist) {
        int sym = Decode(s, lencode);
        if (sym == -1) return 1;
        if (sym < 0) return 2;
        if (sym < 16) {
            lengths[index++] = static_cast<int16_t>(sym);
        } else {
            int len = 0, rep;
            if (sym == 16) {
                if (index == 0) return 2;
                len = lengths[index - 1];
                int b = Bits(s, 2);
                if (b < 0) return 1;
                rep = 3 + b;
            } else if (sym == 17) {
                int b = Bits(s, 3);
                if (b < 0) return 1;
                rep = 3 + b;
            } else {
                int b = Bits(s, 7);
                if (b < 0) return 1;
                rep = 11 + b;
            }
            if (index + rep > nlen + ndist) return 2;
            while (rep--) lengths[index++] = static_cast<int16_t>(len);
        }
    }
    if (lengths[256] == 0) return 2;
    int err = Construct(lencode, lengths, nlen);
    if (err < 0 || (err > 0 && nlen - lencode.count[0] != 1)) return 2;
    err = Construct(distcode, lengths + nlen, ndist);
    if (err < 0 || (err > 0 && ndist - distcode.count[0] != 1)) return 2;
    return Codes(s, lencode, distcode);
}

} // namespace

InflateStatus Inflate(const uint8_t* in, size_t inLen, std::vector<uint8_t>& out, size_t maxOut, bool allowTruncate, size_t* consumed) {
    State s;
    s.in = in;
    s.inLen = inLen;
    s.out = &out;
    s.outStart = out.size();
    s.maxOut = maxOut;
    s.allowTruncate = allowTruncate;
    int last;
    int err = 0;
    do {
        last = Bits(s, 1);
        int type = Bits(s, 2);
        if (last < 0 || type < 0) { err = 1; break; }
        switch (type) {
            case 0: err = Stored(s); break;
            case 1: err = Fixed(s); break;
            case 2: err = Dynamic(s); break;
            default: err = 2; break;
        }
        if (err) break;
    } while (!last);
    if (consumed) *consumed = s.inPos;
    switch (err) {
        case 0: return InflateStatus::Ok;
        case 1: return InflateStatus::Truncated;
        case 3: return InflateStatus::TooLarge;
        case 4: return InflateStatus::Ok;
        default: return InflateStatus::Corrupt;
    }
}

uint32_t Crc32(const uint8_t* data, size_t len, uint32_t seed) {
    static const std::array<uint32_t, 256> table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    uint32_t c = ~seed;
    for (size_t i = 0; i < len; ++i) c = table[(c ^ data[i]) & 0xFF] ^ (c >> 8);
    return ~c;
}

} // namespace noescape::minecraft
