#include "noescape/minecraft/class_parser.hpp"

#include <unordered_set>

namespace noescape::minecraft {

namespace {
uint16_t U16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
} // namespace

ClassSummary ParseClass(const uint8_t* data, size_t size) {
    ClassSummary r;
    auto fail = [&](const char* msg) {
        r.ok = false;
        r.error = msg;
        return r;
    };
    if (size < 10 || data[0] != 0xCA || data[1] != 0xFE || data[2] != 0xBA || data[3] != 0xBE) return fail("not a class file");
    r.major = U16(data + 6);
    size_t cpCount = U16(data + 8);
    if (cpCount == 0) return fail("empty constant pool");
    r.cpEntries = static_cast<uint32_t>(cpCount);

    struct Slot {
        uint8_t tag{0};
        uint16_t a{0}, b{0};  // class/string/nat/ref operands
        uint32_t off{0};      // Utf8: offset of the bytes; len in a
    };
    std::vector<Slot> cp(cpCount);
    size_t pos = 10;
    for (size_t i = 1; i < cpCount; ++i) {
        if (pos >= size) return fail("truncated constant pool");
        uint8_t tag = data[pos++];
        Slot& s = cp[i];
        s.tag = tag;
        auto need = [&](size_t n) { return pos + n <= size; };
        switch (tag) {
            case 1: {
                if (!need(2)) return fail("truncated Utf8");
                uint16_t len = U16(data + pos);
                pos += 2;
                if (!need(len)) return fail("truncated Utf8");
                s.a = len;
                s.off = static_cast<uint32_t>(pos);
                pos += len;
                break;
            }
            case 3: case 4: case 17: case 18:
                if (!need(4)) return fail("truncated constant");
                if (tag == 17 || tag == 18) { s.a = U16(data + pos); s.b = U16(data + pos + 2); }  // (invoke)dynamic: bootstrap, nat
                pos += 4;
                break;
            case 9: case 10: case 11: case 12:
                if (!need(4)) return fail("truncated ref");
                s.a = U16(data + pos);
                s.b = U16(data + pos + 2);
                pos += 4;
                break;
            case 5: case 6:
                if (!need(8)) return fail("truncated long/double");
                pos += 8;
                ++i;  // takes two slots
                break;
            case 7: case 8: case 16: case 19: case 20:
                if (!need(2)) return fail("truncated constant");
                s.a = U16(data + pos);
                pos += 2;
                break;
            case 15:
                if (!need(3)) return fail("truncated method handle");
                pos += 3;
                break;
            default: return fail("unknown constant pool tag");
        }
    }

    auto utf8 = [&](uint16_t idx, size_t limit, bool* cut) -> std::string {
        if (idx == 0 || idx >= cpCount || cp[idx].tag != 1) return {};
        size_t len = cp[idx].a;
        if (len > limit) { if (cut) *cut = true; len = limit; }
        return std::string(reinterpret_cast<const char*>(data + cp[idx].off), len);
    };
    auto className = [&](uint16_t idx) -> std::string {
        if (idx == 0 || idx >= cpCount || cp[idx].tag != 7) return {};
        return utf8(cp[idx].a, 512, nullptr);
    };

    // access_flags, this_class, super_class, interfaces
    if (pos + 8 > size) return fail("truncated class header");
    uint16_t thisIdx = U16(data + pos + 2), superIdx = U16(data + pos + 4), ifaceCount = U16(data + pos + 6);
    pos += 8;
    r.thisClass = className(thisIdx);
    r.declaresClass = !r.thisClass.empty();

    std::unordered_set<std::string> seenRefs;
    auto addRef = [&](std::string ref) {
        if (r.apiRefs.size() >= ClassSummary::kMaxRefs) { r.cut = true; return; }
        if (seenRefs.insert(ref).second) r.apiRefs.push_back(std::move(ref));
    };
    if (superIdx) addRef(className(superIdx));
    for (uint16_t i = 0; i < ifaceCount && pos + 2 <= size; ++i, pos += 2) addRef(className(U16(data + pos)));

    std::unordered_set<std::string> seenStrings;
    for (size_t i = 1; i < cpCount; ++i) {
        const Slot& s = cp[i];
        if (s.tag == 8) {
            if (r.strings.size() >= ClassSummary::kMaxStrings) { r.cut = true; continue; }
            std::string v = utf8(s.a, ClassSummary::kMaxStringBytes, &r.cut);
            if (!v.empty() && seenStrings.insert(v).second) r.strings.push_back(std::move(v));
        } else if (s.tag == 9 || s.tag == 10 || s.tag == 11) {
            std::string owner = className(s.a);
            if (owner.empty() || s.b == 0 || s.b >= cpCount || cp[s.b].tag != 12) continue;
            std::string member = utf8(cp[s.b].a, 256, nullptr);
            if (!member.empty()) addRef(owner + "." + member);
        }
    }
    r.ok = true;
    return r;
}

} // namespace noescape::minecraft
