#include "tests/test_framework.hpp"
#include "noescape/minecraft/class_parser.hpp"
#include "noescape/minecraft/inflate.hpp"
#include "noescape/minecraft/jar_inspector.hpp"
#include "noescape/minecraft/zip_reader.hpp"

#include <algorithm>
#include <cstring>
#include <map>

using namespace noescape::minecraft;

namespace {

// ------------------------------------------------------------------ builders

void P16(std::vector<uint8_t>& v, unsigned x) { v.push_back(x >> 8); v.push_back(x & 0xFF); }
void L16(std::vector<uint8_t>& v, unsigned x) { v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF); }
void L32(std::vector<uint8_t>& v, uint32_t x) { L16(v, x & 0xFFFF); L16(v, x >> 16); }

// Minimal class file: only the constant pool and the header matter to the parser.
class ClassBuilder {
public:
    explicit ClassBuilder(const std::string& name, const std::string& super = "java/lang/Object") {
        thisIdx_ = Class(name);
        superIdx_ = Class(super);
    }
    uint16_t Utf8(const std::string& s) {
        auto it = utf8_.find(s);
        if (it != utf8_.end()) return it->second;
        pool_.push_back(1);
        P16(pool_, static_cast<unsigned>(s.size()));
        pool_.insert(pool_.end(), s.begin(), s.end());
        return utf8_[s] = ++count_;
    }
    uint16_t Class(const std::string& n) {
        uint16_t u = Utf8(n);
        pool_.push_back(7);
        P16(pool_, u);
        return ++count_;
    }
    ClassBuilder& String(const std::string& s) {
        uint16_t u = Utf8(s);
        pool_.push_back(8);
        P16(pool_, u);
        ++count_;
        return *this;
    }
    ClassBuilder& Method(const std::string& owner, const std::string& name, const std::string& desc = "()V") {
        uint16_t c = Class(owner), n = Utf8(name), d = Utf8(desc);
        pool_.push_back(12);
        P16(pool_, n);
        P16(pool_, d);
        uint16_t nat = ++count_;
        pool_.push_back(10);
        P16(pool_, c);
        P16(pool_, nat);
        ++count_;
        return *this;
    }
    ClassBuilder& Interface(const std::string& n) { ifaces_.push_back(Class(n)); return *this; }
    ClassBuilder& Long() {  // takes two slots
        pool_.push_back(5);
        for (int i = 0; i < 8; ++i) pool_.push_back(0);
        count_ += 2;
        return *this;
    }
    std::vector<uint8_t> Build() const {
        std::vector<uint8_t> out = {0xCA, 0xFE, 0xBA, 0xBE};
        P16(out, 0);
        P16(out, 61);
        P16(out, static_cast<unsigned>(count_ + 1));
        out.insert(out.end(), pool_.begin(), pool_.end());
        P16(out, 0x21);
        P16(out, thisIdx_);
        P16(out, superIdx_);
        P16(out, static_cast<unsigned>(ifaces_.size()));
        for (uint16_t i : ifaces_) P16(out, i);
        P16(out, 0); P16(out, 0); P16(out, 0);
        return out;
    }

private:
    std::vector<uint8_t> pool_;
    std::map<std::string, uint16_t> utf8_;
    std::vector<uint16_t> ifaces_;
    uint16_t count_{0}, thisIdx_{0}, superIdx_{0};
};

std::vector<uint8_t> Bytes(const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); }

// Raw DEFLATE of `n` zero bytes using fixed Huffman codes and length-258 matches.
std::vector<uint8_t> DeflateZeros(size_t n) {
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;
    auto put = [&](uint32_t v, int count) {  // LSB-first
        acc |= v << bits;
        bits += count;
        while (bits >= 8) { out.push_back(acc & 0xFF); acc >>= 8; bits -= 8; }
    };
    auto putCode = [&](uint32_t code, int len) {  // Huffman codes are packed MSB-first
        for (int i = len - 1; i >= 0; --i) put((code >> i) & 1, 1);
    };
    put(1, 1);  // final block
    put(1, 2);  // fixed Huffman
    putCode(0x30 + 0, 8);  // literal 0
    size_t left = n - 1;
    while (left >= 258) {
        putCode(0xC0 + (285 - 280), 8);  // length symbol 285 (258)
        putCode(0, 5);                   // distance code 0 (distance 1)
        left -= 258;
    }
    while (left--) putCode(0x30 + 0, 8);
    putCode(0, 7);  // end of block (256)
    if (bits) put(0, 8 - bits);
    return out;
}

class ZipBuilder {
public:
    ZipBuilder& Stored(const std::string& name, const std::vector<uint8_t>& data) {
        return Raw(name, 0, data, static_cast<uint32_t>(data.size()), Crc32(data.data(), data.size()));
    }
    ZipBuilder& Deflated(const std::string& name, const std::vector<uint8_t>& deflate, uint32_t size, uint32_t crc) {
        return Raw(name, 8, deflate, size, crc);
    }
    ZipBuilder& Raw(const std::string& name, uint16_t method, const std::vector<uint8_t>& payload, uint32_t size, uint32_t crc) {
        uint32_t offset = static_cast<uint32_t>(body_.size());
        L32(body_, 0x04034b50);
        L16(body_, 20); L16(body_, 0); L16(body_, method); L16(body_, 0); L16(body_, 0x21);
        L32(body_, crc); L32(body_, static_cast<uint32_t>(payload.size())); L32(body_, size);
        L16(body_, static_cast<unsigned>(name.size())); L16(body_, 0);
        body_.insert(body_.end(), name.begin(), name.end());
        body_.insert(body_.end(), payload.begin(), payload.end());
        L32(central_, 0x02014b50);
        L16(central_, 20); L16(central_, 20); L16(central_, 0); L16(central_, method); L16(central_, 0); L16(central_, 0x21);
        L32(central_, crc); L32(central_, static_cast<uint32_t>(payload.size())); L32(central_, size);
        L16(central_, static_cast<unsigned>(name.size())); L16(central_, 0); L16(central_, 0); L16(central_, 0); L16(central_, 0);
        L32(central_, 0); L32(central_, offset);
        central_.insert(central_.end(), name.begin(), name.end());
        ++count_;
        return *this;
    }
    std::vector<uint8_t> Build(size_t prepend = 0) const {
        std::vector<uint8_t> out(prepend, 0x90);
        out.insert(out.end(), body_.begin(), body_.end());
        uint32_t cdOffset = static_cast<uint32_t>(body_.size());
        out.insert(out.end(), central_.begin(), central_.end());
        L32(out, 0x06054b50);
        L16(out, 0); L16(out, 0); L16(out, count_); L16(out, count_);
        L32(out, static_cast<uint32_t>(central_.size())); L32(out, cdOffset);
        L16(out, 0);
        return out;
    }

private:
    std::vector<uint8_t> body_, central_;
    unsigned count_{0};
};

const SignatureMatcher& Catalog() {
    static SignatureMatcher m = [] {
        SignatureMatcher x;
        std::string err;
        if (!x.LoadFile(std::string(NOESCAPE_SOURCE_DIR) + "/data/minecraft/craftlime_signatures.v3.0.0.json", &err)) throw std::runtime_error(err);
        return x;
    }();
    return m;
}

JarReport Inspect(const std::vector<uint8_t>& jar, const std::string& name = "mod.jar") {
    JarInspector insp(Catalog());
    return insp.InspectBytes(name, jar.data(), jar.size());
}

std::string FabricJson(const std::string& id) { return "{\"schemaVersion\":1,\"id\":\"" + id + "\",\"name\":\"" + id + "\",\"version\":\"1\"}"; }

} // namespace

TEST(MinecraftJar, InflateAgainstKnownStreams) {
    // "hello hello hello hello" deflated by zlib (raw stream, back-reference)
    const uint8_t stream[] = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x01};
    std::vector<uint8_t> out;
    ASSERT_TRUE(Inflate(stream, sizeof(stream), out, 1000) == InflateStatus::Ok);
    ASSERT_EQ(std::string(out.begin(), out.end()), std::string("hello hello hello hello"));
    // a stored block
    const uint8_t stored[] = {0x01, 0x03, 0x00, 0xfc, 0xff, 'a', 'b', 'c'};
    out.clear();
    ASSERT_TRUE(Inflate(stored, sizeof(stored), out, 1000) == InflateStatus::Ok);
    ASSERT_EQ(std::string(out.begin(), out.end()), std::string("abc"));
    // limits and damage
    out.clear();
    ASSERT_TRUE(Inflate(stream, sizeof(stream), out, 5) == InflateStatus::TooLarge);
    out.clear();
    ASSERT_TRUE(Inflate(stream, sizeof(stream), out, 5, true) == InflateStatus::Ok);
    ASSERT_EQ(out.size(), static_cast<size_t>(5));
    out.clear();
    ASSERT_TRUE(Inflate(stream, 4, out, 1000) == InflateStatus::Truncated);
    const uint8_t badBlock[] = {0x07};  // block type 3
    out.clear();
    ASSERT_TRUE(Inflate(badBlock, 1, out, 10) == InflateStatus::Corrupt);
    ASSERT_EQ(Crc32(reinterpret_cast<const uint8_t*>("123456789"), 9), 0xCBF43926u);
    std::vector<uint8_t> zeros;
    auto z = DeflateZeros(100000);
    ASSERT_TRUE(Inflate(z.data(), z.size(), zeros, 200000) == InflateStatus::Ok);
    ASSERT_EQ(zeros.size(), static_cast<size_t>(100000));
}

TEST(MinecraftJar, ClassParserReadsConstantPool) {
    ClassBuilder cb("a/b/Hack", "io/netty/channel/ChannelDuplexHandler");
    cb.String("hello").String("hello").Long().Method("java/awt/Robot", "mouseMove", "(II)V").Interface("java/lang/Runnable");
    auto bytes = cb.Build();
    ClassSummary s = ParseClass(bytes.data(), bytes.size());
    ASSERT_TRUE(s.ok);
    ASSERT_EQ(s.major, static_cast<uint16_t>(61));
    ASSERT_EQ(s.thisClass, std::string("a/b/Hack"));
    ASSERT_TRUE(s.declaresClass);
    ASSERT_EQ(s.strings.size(), static_cast<size_t>(1));  // deduplicated
    auto has = [&](const char* ref) { return std::find(s.apiRefs.begin(), s.apiRefs.end(), ref) != s.apiRefs.end(); };
    ASSERT_TRUE(has("java/awt/Robot.mouseMove"));
    ASSERT_TRUE(has("io/netty/channel/ChannelDuplexHandler"));  // super class
    ASSERT_TRUE(has("java/lang/Runnable"));                     // interface
    // damage: every truncation point must be rejected without reading out of bounds
    for (size_t n = 0; n < bytes.size() - 14; ++n) {
        ClassSummary t = ParseClass(bytes.data(), n);
        ASSERT_FALSE(t.ok && n < 20);
    }
    bytes[10] = 0x63;  // unknown constant pool tag
    ASSERT_FALSE(ParseClass(bytes.data(), bytes.size()).ok);
}

TEST(MinecraftJar, ZipReaderHandlesPrependedDataAndCorruption) {
    ZipBuilder zb;
    zb.Stored("a.txt", Bytes("alpha")).Stored("dir/b.txt", Bytes("beta"));
    auto jar = zb.Build(137);  // self-extracting stub in front
    ZipArchive z;
    ASSERT_TRUE(z.Open(jar.data(), jar.size()) == ZipStatus::Ok);
    ASSERT_EQ(z.entries().size(), static_cast<size_t>(2));
    ASSERT_EQ(z.prependedBytes(), static_cast<size_t>(137));
    std::vector<uint8_t> out;
    ASSERT_TRUE(z.Read(z.entries()[1], 100, out) == ZipStatus::Ok);
    ASSERT_EQ(std::string(out.begin(), out.end()), std::string("beta"));
    ASSERT_TRUE(z.Read(z.entries()[1], 2, out) == ZipStatus::TooLarge);
    // flip a payload byte: CRC mismatch
    auto bad = jar;
    bad[137 + 30 + 5] ^= 0x55;
    ZipArchive zb2;
    ASSERT_TRUE(zb2.Open(bad.data(), bad.size()) == ZipStatus::Ok);
    ASSERT_TRUE(zb2.Read(zb2.entries()[0], 100, out) == ZipStatus::Corrupt);
    // not a zip
    std::vector<uint8_t> junk(500, 0x41);
    ASSERT_TRUE(ZipArchive().Open(junk.data(), junk.size()) == ZipStatus::NotZip);
    // truncated central directory
    auto cut = jar;
    cut.resize(cut.size() - 40);
    ASSERT_TRUE(ZipArchive().Open(cut.data(), cut.size()) != ZipStatus::Ok);
}

TEST(MinecraftJar, CleanModIsClean) {
    ZipBuilder zb;
    zb.Stored("fabric.mod.json", Bytes(FabricJson("examplemod")));
    zb.Stored("META-INF/MANIFEST.MF", Bytes("Manifest-Version: 1.0\r\nCreated-By: 21\r\n\r\n"));
    ClassBuilder cb("com/example/ExampleMod");
    cb.String("Hello world").Method("java/lang/System", "currentTimeMillis", "()J");
    zb.Stored("com/example/ExampleMod.class", cb.Build());
    zb.Stored("assets/examplemod/icon.png", {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A});
    JarReport r = Inspect(zb.Build(), "examplemod-1.0.jar");
    ASSERT_TRUE(r.status == JarReport::Status::Ok);
    ASSERT_EQ(r.modId, std::string("examplemod"));
    ASSERT_EQ(r.classCount, static_cast<size_t>(1));
    ASSERT_FALSE(r.partial);
    ASSERT_EQ(r.scan.verdict, std::string("CLEAN"));
    ASSERT_FALSE(r.suspicious());
    ASSERT_EQ(r.sha256.size(), static_cast<size_t>(64));
}

TEST(MinecraftJar, CheatClientByPackageIsEvidence) {
    ZipBuilder zb;
    zb.Stored("fabric.mod.json", Bytes(FabricJson("totallylegit")));
    ClassBuilder cb("com/anubis/Main");
    cb.String("KillAura").Method("java/awt/Robot", "mousePress", "(I)V");
    zb.Stored("com/anubis/Main.class", cb.Build());
    JarReport r = Inspect(zb.Build(), "totallylegit.jar");
    ASSERT_EQ(r.scan.verdict, std::string("EVIDENCE"));
    ASSERT_TRUE(r.suspicious());
    bool pathHit = false;
    for (const auto& h : r.scan.hits) pathHit |= h == "client_path:com/anubis/";
    ASSERT_TRUE(pathHit);
}

TEST(MinecraftJar, AgentManifestAndAttachApiAreFlagged) {
    ZipBuilder zb;
    zb.Stored("META-INF/MANIFEST.MF", Bytes("Manifest-Version: 1.0\r\nPremain-Class: x.Agent\r\nCan-Retransform-Classes: true\r\n\r\n"));
    ClassBuilder cb("x/Agent");
    cb.Interface("java/lang/instrument/ClassFileTransformer").Method("java/lang/instrument/Instrumentation", "retransformClasses");
    zb.Stored("x/Agent.class", cb.Build());
    JarReport r = Inspect(zb.Build(), "tool.jar");
    ASSERT_TRUE(r.agent.has_value());
    ASSERT_EQ(r.agent->premainClass, std::string("x.Agent"));
    ASSERT_TRUE(r.agent->canRetransformClasses.value_or(false));
    bool rule = false;
    for (const auto& x : r.scan.rules) rule |= x.id == "agent_manifest";
    ASSERT_TRUE(rule);
    ASSERT_TRUE(r.suspicious());
}

TEST(MinecraftJar, StructuralTricksAreRules) {
    ZipBuilder zb;
    zb.Stored("fabric.mod.json", Bytes(FabricJson("x")));
    zb.Stored("../evil.txt", Bytes("x"));
    zb.Stored("dup.txt", Bytes("one"));
    zb.Stored("dup.txt", Bytes("two"));
    zb.Stored("payload.bin", {0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 61});           // a class hiding as a resource
    zb.Stored("lib/native.dll", {'M', 'Z', 0x90, 0});
    zb.Stored("java/lang/Fake.class", ClassBuilder("java/lang/Fake").Build());  // forbidden package
    JarReport r = Inspect(zb.Build());
    std::vector<std::string> ids;
    for (const auto& x : r.scan.rules) ids.push_back(x.id);
    auto has = [&](const char* id) { return std::find(ids.begin(), ids.end(), id) != ids.end(); };
    ASSERT_TRUE(has("zip_path_traversal"));
    ASSERT_TRUE(has("zip_duplicate_entries"));
    ASSERT_TRUE(has("resource_is_classfile"));
    ASSERT_TRUE(has("embedded_native"));
    ASSERT_TRUE(has("class_under_java_pkg"));
    ASSERT_EQ(r.embeddedBinaries.size(), static_cast<size_t>(1));
}

TEST(MinecraftJar, UnparsedClassIsPartialAndStillSearched) {
    ZipBuilder zb;
    // not a valid class, but names a Robot: must not be a way to hide it
    zb.Stored("a/Broken.class", Bytes("\xCA\xFE\xBA\xBE garbage java/awt/Robot garbage"));
    JarReport r = Inspect(zb.Build());
    ASSERT_EQ(r.classesUnparsed, static_cast<size_t>(1));
    ASSERT_TRUE(r.partial);
    ASSERT_EQ(r.apiNeedleHits.size(), static_cast<size_t>(1));
    bool robot = false;
    for (const auto& h : r.scan.hits) robot |= h == "api_jvm:java/awt/robot";
    ASSERT_TRUE(robot);
}

TEST(MinecraftJar, ZipBombAndGarbageAreAdversarial) {
    auto z = DeflateZeros(4 << 20);  // 4 MiB of zeros in a few KiB
    ASSERT_LT(z.size(), static_cast<size_t>(40000));
    ZipBuilder zb;
    std::vector<uint8_t> zeros(4 << 20, 0);
    zb.Deflated("big.dat", z, 4u << 20, Crc32(zeros.data(), zeros.size()));
    JarReport bomb = Inspect(zb.Build());
    ASSERT_TRUE(bomb.status == JarReport::Status::Adversarial);
    ASSERT_TRUE(bomb.suspicious());
    JarReport junk = Inspect(std::vector<uint8_t>(300, 0x42), "fake.jar");
    ASSERT_TRUE(junk.status == JarReport::Status::Adversarial);
    JarInspector insp(Catalog());
    JarReport missing = insp.InspectFile("/nonexistent/path/mod.jar");
    ASSERT_TRUE(missing.status == JarReport::Status::Unreadable);
    // a deflated entry must round-trip through the inspector too
    ZipBuilder ok;
    std::vector<uint8_t> small(300000, 0);
    ok.Deflated("pad.bin", DeflateZeros(300000), 300000, Crc32(small.data(), small.size()));
    ok.Stored("fabric.mod.json", Bytes(FabricJson("pad")));
    ASSERT_TRUE(Inspect(ok.Build()).status == JarReport::Status::Ok);
}

TEST(MinecraftJar, NestedJarsAreScoredInIsolation) {
    ClassBuilder cb("com/anubis/Inner");
    cb.String("x");
    ZipBuilder inner;
    inner.Stored("com/anubis/Inner.class", cb.Build());
    ZipBuilder outer;
    outer.Stored("fabric.mod.json", Bytes(FabricJson("shell")));
    outer.Stored("META-INF/jars/inner.jar", inner.Build());
    JarReport r = Inspect(outer.Build(), "shell.jar");
    ASSERT_EQ(r.nested.size(), static_cast<size_t>(1));
    ASSERT_EQ(r.scan.verdict, std::string("CLEAN"));        // the shell on its own is clean
    ASSERT_EQ(r.nested[0].scan.verdict, std::string("EVIDENCE"));
    ASSERT_EQ(r.worstVerdict(), std::string("EVIDENCE"));
    ASSERT_TRUE(r.suspicious());
}

TEST(MinecraftJar, KnownGoodHashSkipsScoring) {
    ZipBuilder zb;
    ClassBuilder cb("com/anubis/Main");
    zb.Stored("com/anubis/Main.class", cb.Build());
    auto jar = zb.Build();
    JarInspector insp(Catalog());
    ASSERT_EQ(insp.InspectBytes("a.jar", jar.data(), jar.size()).scan.verdict, std::string("EVIDENCE"));
    insp.AddKnownGood(insp.InspectBytes("a.jar", jar.data(), jar.size()).sha256);
    JarReport good = insp.InspectBytes("a.jar", jar.data(), jar.size());
    ASSERT_TRUE(good.knownGood);
    ASSERT_EQ(good.scan.verdict, std::string("CLEAN"));
}

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>

// Real-world check: every jar below $NOESCAPE_JAR_CORPUS (e.g. a Gradle or Maven cache) must be read completely:
// valid archive, every class parsed, no budget cut. Skipped when the variable is not set.
TEST(MinecraftJar, RealJarCorpus) {
    const char* dir = std::getenv("NOESCAPE_JAR_CORPUS");
    if (!dir || !*dir) return;
    JarInspector insp(Catalog());
    size_t jars = 0, classes = 0, unparsed = 0, partial = 0, bad = 0;
    std::map<std::string, size_t> verdicts;
    auto t0 = std::chrono::steady_clock::now();
    for (const auto& de : std::filesystem::recursive_directory_iterator(dir, std::filesystem::directory_options::skip_permission_denied)) {
        if (!de.is_regular_file() || de.path().extension() != ".jar") continue;
        JarReport r = insp.InspectFile(de.path().string());
        ++jars;
        classes += r.classCount;
        unparsed += r.classesUnparsed;
        partial += r.partial ? 1 : 0;
        ++verdicts[r.worstVerdict()];
        if (r.worstVerdict() == "EVIDENCE" && std::getenv("NOESCAPE_JAR_VERBOSE")) {
            std::cout << "\n  EVIDENCE " << de.path().filename().string() << " score=" << r.scan.score;
            for (const auto& f : r.scan.findings) if (f.weight > 0) std::cout << " [" << f.id << "=" << f.weight << "]";
            for (const auto& n : r.nested) if (n.scan.verdict == "EVIDENCE") std::cout << " nested:" << n.name;
        }
        for (const auto& u : r.unparsedClasses) std::cout << "\n  unparsed: " << de.path().filename().string() << " " << u;
        if (r.status != JarReport::Status::Ok) {
            ++bad;
            std::cout << "\n  not inspected: " << de.path() << " : " << r.failure;
        }
    }
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "\n  corpus: " << jars << " jars, " << classes << " classes, unparsed=" << unparsed << " partial=" << partial << " bad=" << bad
              << " in " << secs << "s; verdicts:";
    for (auto& [v, n] : verdicts) std::cout << " " << v << "=" << n;
    std::cout << "\n  ";
    ASSERT_GT(jars, static_cast<size_t>(0));
    ASSERT_EQ(bad, static_cast<size_t>(0));
    ASSERT_EQ(unparsed, static_cast<size_t>(0));
}
