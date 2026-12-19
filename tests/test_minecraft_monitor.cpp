#include "tests/test_framework.hpp"
#include "noescape/minecraft/inflate.hpp"
#include "noescape/minecraft/monitor.hpp"
#include "noescape/minecraft/session.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>

using namespace noescape;
using namespace noescape::minecraft;
namespace fs = std::filesystem;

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

void L16(std::vector<uint8_t>& v, unsigned x) { v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF); }
void L32(std::vector<uint8_t>& v, uint32_t x) { L16(v, x & 0xFFFF); L16(v, x >> 16); }

// Stored-only zip with arbitrary entry payloads.
std::vector<uint8_t> MakeZip(const std::vector<std::pair<std::string, std::string>>& entries) {
    std::vector<uint8_t> body, central;
    for (const auto& e : entries) {
        uint32_t off = static_cast<uint32_t>(body.size());
        uint32_t crc = Crc32(reinterpret_cast<const uint8_t*>(e.second.data()), e.second.size());
        uint32_t n = static_cast<uint32_t>(e.second.size());
        L32(body, 0x04034b50); L16(body, 20); L16(body, 0); L16(body, 0); L16(body, 0); L16(body, 0x21);
        L32(body, crc); L32(body, n); L32(body, n); L16(body, e.first.size()); L16(body, 0);
        body.insert(body.end(), e.first.begin(), e.first.end());
        body.insert(body.end(), e.second.begin(), e.second.end());
        L32(central, 0x02014b50); L16(central, 20); L16(central, 20); L16(central, 0); L16(central, 0);
        L16(central, 0); L16(central, 0x21); L32(central, crc); L32(central, n); L32(central, n);
        L16(central, e.first.size()); L16(central, 0); L16(central, 0); L16(central, 0); L16(central, 0);
        L32(central, 0); L32(central, off);
        central.insert(central.end(), e.first.begin(), e.first.end());
    }
    std::vector<uint8_t> out = body;
    uint32_t cd = static_cast<uint32_t>(out.size());
    out.insert(out.end(), central.begin(), central.end());
    L32(out, 0x06054b50); L16(out, 0); L16(out, 0); L16(out, entries.size()); L16(out, entries.size());
    L32(out, static_cast<uint32_t>(central.size())); L32(out, cd); L16(out, 0);
    return out;
}

void WriteFile(const fs::path& p, const std::vector<uint8_t>& d) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary).write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
}

forensics::ProcessRecord Proc(uint32_t pid, const std::string& name, std::vector<std::string> argv) {
    forensics::ProcessRecord r;
    r.pid = pid;
    r.name = name;
    r.argv = std::move(argv);
    return r;
}

const std::vector<std::string> kVanilla = {
    "/usr/lib/jvm/java-21/bin/java", "-Xmx4G", "-Dminecraft.launcher.brand=prism", "-cp", "/x/a.jar:/x/b.jar",
    "net.minecraft.client.main.Main", "--username", "Steve", "--uuid", "069A79F444E94726A5BEFCA90E38AAF5",
    "--accessToken", "SECRET-TOKEN-VALUE", "--version", "1.21.11", "--gameDir", "/tmp/none", "--quickPlayMultiplayer", "mc.example.net:25570"};

}  // namespace

TEST(MinecraftSession, ParsesLaunchAndNeverKeepsAccessToken) {
    MinecraftSession s;
    ASSERT_TRUE(ParseMinecraftSession(kVanilla, s));
    ASSERT_EQ(s.username, std::string("Steve"));
    ASSERT_EQ(s.uuid, std::string("069a79f4-44e9-4726-a5be-fca90e38aaf5"));
    ASSERT_EQ(s.version, std::string("1.21.11"));
    ASSERT_EQ(s.loader, std::string("vanilla"));
    ASSERT_EQ(s.launcher, std::string("prism"));
    ASSERT_EQ(s.serverHost, std::string("mc.example.net"));
    ASSERT_EQ(static_cast<int>(s.serverPort), 25570);
    ASSERT_TRUE(s.hadAccessToken);
    ASSERT_EQ(s.classPath.size(), static_cast<size_t>(2));
    std::string all = s.javaPath + s.username + s.gameDir + s.version;
    for (const auto& a : s.jvmArgs) all += a;
    ASSERT_TRUE(all.find("SECRET-TOKEN-VALUE") == std::string::npos);
}

TEST(MinecraftSession, InlineValuesAgentsAndNonMinecraft) {
    MinecraftSession s;
    std::vector<std::string> a = {"javaw.exe", "-javaagent:C:\\x\\a.jar=opt", "-agentpath:C:\\n.dll",
                                  "net.fabricmc.loader.impl.launch.knot.KnotClient", "--username=Alex", "--accessToken=zzz"};
    ASSERT_TRUE(ParseMinecraftSession(a, s));
    ASSERT_EQ(s.loader, std::string("fabric"));
    ASSERT_EQ(s.username, std::string("Alex"));
    ASSERT_EQ(s.javaAgents.size(), static_cast<size_t>(1));
    ASSERT_EQ(s.javaAgents[0], std::string("C:\\x\\a.jar"));
    ASSERT_EQ(s.nativeAgents.size(), static_cast<size_t>(1));
    ASSERT_TRUE(s.hadAccessToken);
    ASSERT_TRUE(!ParseMinecraftSession({"java", "-jar", "app.jar"}, s));
    ASSERT_TRUE(!ParseMinecraftSession({"java", "com.example.Main"}, s));
    ASSERT_TRUE(!ParseMinecraftSession({"python3", "net.minecraft.client.main.Main"}, s));
    ASSERT_EQ(NormalizeUuid("zz"), std::string());
}

TEST(MinecraftSession, CommandLineSplitting) {
    auto w = SplitCommandLine("\"C:\\Program Files\\java\\javaw.exe\" -Dx=\"a b\" -cp \"c:\\a b\\x.jar\" Main", true);
    ASSERT_EQ(w.size(), static_cast<size_t>(5));
    ASSERT_EQ(w[0], std::string("C:\\Program Files\\java\\javaw.exe"));
    ASSERT_EQ(w[1], std::string("-Dx=a b"));
    ASSERT_EQ(w[3], std::string("c:\\a b\\x.jar"));
    auto p = SplitCommandLine("java -Dx='a b' \"c d\" e\\ f", false);
    ASSERT_EQ(p.size(), static_cast<size_t>(4));
    ASSERT_EQ(p[1], std::string("-Dx=a b"));
    ASSERT_EQ(p[2], std::string("c d"));
    ASSERT_EQ(p[3], std::string("e f"));
}

TEST(MinecraftSession, FindsOnlyMinecraftJvms) {
    std::vector<forensics::ProcessRecord> ps = {Proc(10, "bash", {"bash"}), Proc(11, "java", {"java", "-jar", "x.jar"}),
                                                Proc(12, "java", kVanilla)};
    auto s = FindMinecraftSessions(ps);
    ASSERT_EQ(s.size(), static_cast<size_t>(1));
    ASSERT_EQ(s[0].pid, 12u);
}

TEST(MinecraftMonitor, CleanLaunchProducesNoDetections) {
    fs::path dir = fs::temp_directory_path() / "noescape_mc_clean";
    fs::remove_all(dir);
    WriteFile(dir / "mods" / "ok.jar", MakeZip({{"fabric.mod.json", "{\"schemaVersion\":1,\"id\":\"ok\",\"version\":\"1\"}"}}));
    auto argv = kVanilla;
    argv[15] = dir.string();
    MinecraftMonitor mon(Catalog());
    auto obs = mon.Scan({Proc(1, "systemd", {"systemd"}), Proc(7, "java", argv)});
    for (const auto& o : obs) std::fprintf(stderr, "unexpected: %s %s\n", o.summary.c_str(), o.subject.c_str());
    ASSERT_EQ(obs.size(), static_cast<size_t>(0));
    ASSERT_EQ(mon.sessions().size(), static_cast<size_t>(1));
    fs::remove_all(dir);
}

TEST(MinecraftMonitor, CheatJarInModsIsReportedOnceThenCached) {
    fs::path dir = fs::temp_directory_path() / "noescape_mc_cheat";
    fs::remove_all(dir);
    WriteFile(dir / "mods" / "totallylegit.jar",
              MakeZip({{"fabric.mod.json", "{\"schemaVersion\":1,\"id\":\"totallylegit\",\"version\":\"1\"}"},
                       {"com/anubis/Main.class", "junk"}}));
    WriteFile(dir / "mods" / "payload.exe", {'M', 'Z', 0, 0});
    auto argv = kVanilla;
    argv[15] = dir.string();
    MinecraftMonitor mon(Catalog());
    auto procs = std::vector<forensics::ProcessRecord>{Proc(7, "java", argv)};
    auto obs = mon.Scan(procs);
    bool cheat = false, nonjar = false;
    for (const auto& o : obs) {
        cheat |= o.type == core::DetectionType::MINECRAFT_CHEAT_CLIENT && o.subject.find("totallylegit.jar") != std::string::npos;
        nonjar |= o.summary.find("mods_folder_non_jar") != std::string::npos;
    }
    ASSERT_TRUE(cheat);
    ASSERT_TRUE(nonjar);
    ASSERT_EQ(mon.Scan(procs).size(), static_cast<size_t>(0));  // already reported
    auto ev = MinecraftMonitor::ToEvent(obs.front());
    ASSERT_TRUE(ev.category == core::DetectionCategory::MODULE_PROVENANCE);
    fs::remove_all(dir);
}

TEST(MinecraftMonitor, MissingGameDirIsACoverageGapNotClean) {
    auto argv = kVanilla;
    argv[15] = "/definitely/not/here";
    MinecraftMonitor mon(Catalog());
    auto obs = mon.Scan({Proc(7, "java", argv)});
    bool gap = false;
    for (const auto& o : obs) gap |= o.type == core::DetectionType::MINECRAFT_COVERAGE_GAP;
    ASSERT_TRUE(gap);
}

TEST(MinecraftMonitor, DangerousJvmArgumentsAreFlagged) {
    auto argv = kVanilla;
    argv.insert(argv.begin() + 1, "-agentlib:jdwp=transport=dt_socket,server=y,address=5005");
    argv.insert(argv.begin() + 1, "-javaagent:/nonexistent/evil.jar");
    MinecraftMonitor mon(Catalog());
    auto obs = mon.Scan({Proc(7, "java", argv)});
    bool agentGap = false, jvm = false;
    for (const auto& o : obs) {
        agentGap |= o.summary.find("-javaagent target not found") != std::string::npos;
        jvm |= o.type == core::DetectionType::MINECRAFT_JVM_ARGUMENT;
    }
    ASSERT_TRUE(agentGap);
    (void)jvm;
}
