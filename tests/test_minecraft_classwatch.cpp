#include "tests/test_framework.hpp"
#include "noescape/minecraft/class_watch.hpp"

#include <map>

using namespace noescape::minecraft;

namespace {

const SignatureMatcher& Catalog() {
    static SignatureMatcher m = [] {
        SignatureMatcher x;
        std::string err;
        if (!x.LoadFile(std::string(NOESCAPE_SOURCE_DIR) + "/data/minecraft/craftlime_signatures.v3.0.0.json", &err)) throw std::runtime_error(err);
        return x;
    }();
    return m;
}

// Smallest valid class file: constant pool of Utf8/Class/String entries only.
std::vector<uint8_t> MakeClass(const std::string& name, const std::vector<std::string>& strings = {}) {
    std::vector<uint8_t> cp;
    uint16_t count = 1;
    auto u16 = [](std::vector<uint8_t>& v, unsigned x) { v.push_back(x >> 8); v.push_back(x & 0xFF); };
    auto utf8 = [&](const std::string& s) {
        cp.push_back(1); u16(cp, static_cast<unsigned>(s.size())); cp.insert(cp.end(), s.begin(), s.end());
        return count++;
    };
    uint16_t n = utf8(name);
    uint16_t c = count++; cp.push_back(7); u16(cp, n);
    uint16_t sn = utf8("java/lang/Object");
    uint16_t sc = count++; cp.push_back(7); u16(cp, sn);
    for (const auto& s : strings) {
        uint16_t u = utf8(s);
        cp.push_back(8); u16(cp, u); ++count;
    }
    std::vector<uint8_t> out = {0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65};
    u16(out, count);
    out.insert(out.end(), cp.begin(), cp.end());
    u16(out, 0x21); u16(out, c); u16(out, sc); u16(out, 0); u16(out, 0); u16(out, 0); u16(out, 0);
    return out;
}

void Feed(ClassWatcher& w, const std::string& name, uint64_t loader = 1, bool redefined = false, bool started = true) {
    auto b = MakeClass(name);
    ClassLoadInfo i;
    i.name = name; i.loaderId = loader; i.redefined = redefined; i.gameStarted = started;
    w.OnClassFile(i, b.data(), b.size());
}

}  // namespace

TEST(MinecraftClassWatch, PlatformClassesAreSkippedAndCleanLoadsAreSilent) {
    ClassWatcher w(Catalog());
    Feed(w, "java/lang/String");
    Feed(w, "net/minecraft/client/Minecraft");
    Feed(w, "com/example/mod/Thing");
    ASSERT_EQ(w.Evaluate(true).size(), static_cast<size_t>(0));
    auto s = w.stats();
    ASSERT_EQ(s.classesParsed, 2u);
    ASSERT_EQ(s.classesSkipped, 1u);
}

TEST(MinecraftClassWatch, CheatPackageInMemoryIsEvidenceOnce) {
    ClassWatcher w(Catalog());
    Feed(w, "com/anubis/Main", 7);
    auto o = w.Evaluate(true);
    ASSERT_EQ(o.size(), static_cast<size_t>(1));
    ASSERT_TRUE(o[0].type == noescape::core::DetectionType::MINECRAFT_CHEAT_CLIENT);
    ASSERT_EQ(o[0].verdict, std::string("EVIDENCE"));
    ASSERT_EQ(w.Evaluate(true).size(), static_cast<size_t>(0));
    ASSERT_TRUE(ObservationToJson(o[0]).find("\"type\":\"MINECRAFT_CHEAT_CLIENT\"") != std::string::npos);
}

TEST(MinecraftClassWatch, LoadersAreScoredInIsolation) {
    ClassWatcher w(Catalog());
    Feed(w, "com/example/A", 1);
    Feed(w, "com/anubis/Main", 2);
    auto o = w.Evaluate(true);
    ASSERT_EQ(o.size(), static_cast<size_t>(1));
    ASSERT_TRUE(o[0].subject.find("loader:2") != std::string::npos);
}

TEST(MinecraftClassWatch, RuntimeRedefinitionIsReviewedButStartupIsNot) {
    ClassWatcher w(Catalog());
    Feed(w, "net/minecraft/class_310", 1, true, false);  // premain agent before the game started
    ASSERT_EQ(w.Evaluate(true).size(), static_cast<size_t>(0));
    Feed(w, "net/minecraft/class_310", 1, true, true);
    auto o = w.Evaluate(true);
    ASSERT_EQ(o.size(), static_cast<size_t>(1));
    ASSERT_EQ(o[0].subject, std::string("jvm:redefine"));
    ASSERT_EQ(o[0].verdict, std::string("REVIEW"));
    ASSERT_EQ(w.Evaluate(true).size(), static_cast<size_t>(0));  // same bucket: not repeated
}

TEST(MinecraftClassWatch, GarbageAndOversizeAreCountedNotFatal) {
    ClassWatcher w(Catalog());
    uint8_t junk[] = {1, 2, 3, 4};
    ClassLoadInfo i; i.name = "x/Y";
    w.OnClassFile(i, junk, sizeof junk);
    w.OnClassFile(i, nullptr, 0);
    auto s = w.stats();
    ASSERT_EQ(s.parseFailures, 1u);
    ASSERT_EQ(s.classesSkipped, 1u);
}
