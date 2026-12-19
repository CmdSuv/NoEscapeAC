#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace noescape::minecraft {

// What the signature catalog needs from one .class file, read from its constant pool (JVMS 4.4). No bytecode is
// executed or even decoded.
struct ClassSummary {
    bool ok{false};
    std::string error;
    uint16_t major{0};
    uint32_t cpEntries{0};
    std::string thisClass;             // internal name, e.g. net/minecraft/client/Minecraft
    bool declaresClass{false};         // this_class resolved to a Class constant with a name
    std::vector<std::string> strings;  // CONSTANT_String values (each cut at kMaxStringBytes)
    std::vector<std::string> apiRefs;  // "owner/Class.member" (method and field refs) plus super/interface names
    bool cut{false};                   // a per-class budget cut the lists
    static constexpr size_t kMaxStringBytes = 4096;
    static constexpr size_t kMaxStrings = 1024;
    static constexpr size_t kMaxRefs = 4096;
};

ClassSummary ParseClass(const uint8_t* data, size_t size);

} // namespace noescape::minecraft
