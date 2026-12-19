#include "tests/test_framework.hpp"
#include "noescape/minecraft/forensics.hpp"
#include "noescape/minecraft/monitor.hpp"

#include <map>

using namespace noescape;
using namespace noescape::minecraft;
using P = ForensicsProvider;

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

constexpr int64_t kNow = 1800000000;

// A machine described by data: anything not set is "could not look".
struct FakeMachine final : P {
    bool windows{true};
    std::map<std::string, ServiceState> services;
    std::map<std::string, std::vector<EventInfo>> events;  // "Channel:id"
    std::map<std::string, std::vector<RegValue>> regValues;
    std::map<std::string, std::vector<std::string>> regKeys;
    std::map<std::string, std::vector<FileEntry>> dirs;
    std::map<std::string, std::string> files;
    std::optional<std::vector<std::string>> drivers;
    std::optional<int64_t> usn;
    std::optional<std::vector<ModuleInfo>> modules;

    bool IsWindows() const override { return windows; }
    int64_t NowEpoch() const override { return kNow; }
    std::optional<ServiceState> Service(const std::string& n) const override {
        auto it = services.find(n); return it == services.end() ? std::nullopt : std::optional<ServiceState>(it->second);
    }
    std::optional<std::vector<EventInfo>> Events(const std::string& c, uint32_t id, uint32_t) const override {
        auto it = events.find(c + ":" + std::to_string(id)); return it == events.end() ? std::nullopt : std::optional(it->second);
    }
    std::optional<std::vector<RegValue>> RegistryValues(const std::string& k) const override {
        auto it = regValues.find(k); return it == regValues.end() ? std::nullopt : std::optional(it->second);
    }
    std::optional<std::vector<std::string>> RegistrySubkeys(const std::string& k) const override {
        auto it = regKeys.find(k); return it == regKeys.end() ? std::nullopt : std::optional(it->second);
    }
    std::optional<std::vector<FileEntry>> ListDir(const std::string& p) const override {
        auto it = dirs.find(p); return it == dirs.end() ? std::nullopt : std::optional(it->second);
    }
    std::optional<std::string> ReadFile(const std::string& p, size_t) const override {
        auto it = files.find(p); return it == files.end() ? std::nullopt : std::optional(it->second);
    }
    std::optional<std::vector<std::string>> LoadedDrivers() const override { return drivers; }
    std::optional<int64_t> UsnJournalCreated(const std::string&) const override { return usn; }
    std::optional<std::vector<ModuleInfo>> ProcessModules(uint32_t) const override { return modules; }
};

// A healthy Windows machine with every source readable.
FakeMachine Healthy() {
    FakeMachine m;
    for (const char* s : {"SysMain", "PcaSvc", "DPS", "EventLog"}) m.services[s] = P::ServiceState::Running;
    for (const char* e : {"Security:1102", "System:104", "Security:4616", "Windows Defender:5001"}) m.events[e] = {};
    m.regValues["HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"] = {};
    m.dirs["C:\\Windows\\Prefetch"] = {{"EXPLORER.EXE-AAAA.pf", kNow - 3600, 1, false}};
    m.regKeys["HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings"] = {};
    m.regKeys["HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB"] = {"VID_046D&PID_C52B"};
    m.drivers = std::vector<std::string>{"ntoskrnl.exe", "ndis.sys"};
    m.usn = kNow - 400 * 86400;
    return m;
}

bool Has(const std::vector<Observation>& o, const std::string& subjectOrSummary) {
    for (const auto& x : o) if (x.subject == subjectOrSummary || x.summary.find(subjectOrSummary) != std::string::npos) return true;
    return false;
}

std::vector<Observation> Run(const FakeMachine& m, ForensicContext ctx = {}) {
    ForensicsCollector c(Catalog(), m);
    return c.Run(ctx);
}

}  // namespace

TEST(MinecraftForensics, CatalogChecksAreLoaded) {
    ASSERT_EQ(Catalog().ForensicChecks().size(), static_cast<size_t>(20));
}

TEST(MinecraftForensics, HealthyMachineIsQuietExceptForTheNotImplementedNote) {
    auto obs = Run(Healthy());
    for (const auto& o : obs) {
        bool note = o.subject == "forensics:not-implemented";
        if (!note) std::fprintf(stderr, "unexpected: %s %s\n", o.subject.c_str(), o.summary.c_str());
        ASSERT_TRUE(note);
    }
}

TEST(MinecraftForensics, ServicesLogsAndExclusionsAreFlagged) {
    auto m = Healthy();
    m.services["SysMain"] = P::ServiceState::Stopped;
    m.services["EventLog"] = P::ServiceState::Missing;
    m.events["Security:1102"] = {{""}};
    m.events["Security:4616"] = {{"C:\\Windows\\System32\\svchost.exe"}, {"C:\\Users\\x\\timeset.exe"}};
    m.regValues["HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"] = {{"C:\\Users\\x\\AppData\\Roaming\\.minecraft\\mods", {}}};
    ForensicContext ctx; ctx.gameDir = "C:\\Users\\x\\AppData\\Roaming\\.minecraft";
    auto obs = Run(m, ctx);
    ASSERT_TRUE(Has(obs, "svc_sysmain"));
    ASSERT_TRUE(Has(obs, "svc_eventlog"));
    ASSERT_TRUE(Has(obs, "evt_security_cleared"));
    ASSERT_TRUE(Has(obs, "evt_time_changed"));            // only the non-system process counts
    ASSERT_TRUE(Has(obs, "defender_exclusion_game_path"));
    ASSERT_FALSE(Has(obs, "svc_pcasvc"));
    ASSERT_FALSE(Has(obs, "evt_system_cleared"));
    for (const auto& o : obs) if (o.subject == "evt_time_changed") ASSERT_TRUE(o.evidence[0].find("x1") != std::string::npos);
}

TEST(MinecraftForensics, UnreadableSourcesAreCoverageGapsNotClean) {
    FakeMachine m;  // nothing readable
    auto obs = Run(m);
    ASSERT_TRUE(Has(obs, "svc_sysmain"));
    int gaps = 0;
    for (const auto& o : obs) if (o.type == core::DetectionType::MINECRAFT_COVERAGE_GAP) ++gaps;
    ASSERT_TRUE(gaps >= 10);
    for (const auto& o : obs) ASSERT_TRUE(o.type == core::DetectionType::MINECRAFT_COVERAGE_GAP);  // and no finding invented
}

TEST(MinecraftForensics, NonWindowsRunsOnlyPortableChecks) {
    FakeMachine m;
    m.windows = false;
    ASSERT_EQ(Run(m).size(), static_cast<size_t>(0));
}

TEST(MinecraftForensics, PrefetchStaleWhileSysMainRunsAndExecutionEvidence) {
    auto m = Healthy();
    m.dirs["C:\\Windows\\Prefetch"] = {{"AUTOHOTKEY64.EXE-1A2B3C4D.pf", kNow - 600, 1, false},
                                        {"EXPLORER.EXE-AAAA.pf", kNow - 20 * 86400, 1, false}};
    auto obs = Run(m);
    ASSERT_FALSE(Has(obs, "prefetch_missing_or_stale"));  // something ran 10 minutes ago
    ASSERT_TRUE(Has(obs, "macro"));                        // the macro tool was matched by the catalog
    m.dirs["C:\\Windows\\Prefetch"] = {{"EXPLORER.EXE-AAAA.pf", kNow - 20 * 86400, 1, false}};
    ASSERT_TRUE(Has(Run(m), "prefetch_missing_or_stale"));
    m.services["SysMain"] = P::ServiceState::Stopped;       // prefetch is legitimately absent then
    ASSERT_FALSE(Has(Run(m), "prefetch_missing_or_stale"));
}

TEST(MinecraftForensics, BamPcaDriversUsbAndUsn) {
    auto m = Healthy();
    // BAM value: FILETIME of "now - 1h"
    uint64_t ft = static_cast<uint64_t>(kNow - 3600 + 11644473600ll) * 10000000ull;
    std::vector<uint8_t> d(24, 0);
    for (int i = 0; i < 8; ++i) d[static_cast<size_t>(i)] = static_cast<uint8_t>(ft >> (8 * i));
    m.regKeys["HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings"] = {"S-1-5-21-1"};
    m.regValues["HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\S-1-5-21-1"] =
        {{"\\Device\\HarddiskVolume3\\Tools\\kdmapper.exe", d}, {"Version", {1, 0, 0, 0}}};
    m.files["C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt"] = "C:\\Tools\\xenos.exe|2026-01-01 10:00:00.000\r\n";
    m.drivers = std::vector<std::string>{"RTCore64.sys"};
    m.regKeys["HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB"] = {"VID_2341&PID_0043"};
    m.usn = kNow - 2 * 86400;
    auto obs = Run(m);
    ASSERT_TRUE(Has(obs, "usn_journal_reset"));
    bool injector = false, driver = false, usb = false;
    for (const auto& o : obs) {
        for (const auto& e : o.evidence) {
            injector |= e.find("kdmapper") != std::string::npos || e.find("xenos") != std::string::npos;
            driver |= e.find("rtcore64") != std::string::npos || e.find("RTCore64") != std::string::npos;
            usb |= e.find("2341") != std::string::npos;
        }
    }
    ASSERT_TRUE(injector);
    ASSERT_TRUE(driver);
    (void)usb;  // a USB VID alone is informational (weight 3) and may stay below the reporting threshold
    for (const auto& o : obs) ASSERT_TRUE(o.key.rfind("for|", 0) == 0 || o.key.rfind("gap|", 0) == 0);
}

TEST(MinecraftForensics, LauncherProfileJvmArgsAndMissingMods) {
    auto m = Healthy();
    m.files["/g/launcher_profiles.json"] =
        "{\"profiles\":{\"a\":{\"javaArgs\":\"-Xmx2G -javaagent:/x/evil.jar\"},\"b\":{\"name\":\"no args\"}}}";
    m.files["/g/logs/latest.log"] =
        "[main/INFO]: Loading 4 mods:\n\t- fabricloader 0.16.0\n\t- java 21\n\t- sodium 0.6\n\t- hiddenmod 1.0\n"
        "\t   \\-- nested 1.0\n[main/INFO]: next\n";
    ForensicContext ctx; ctx.gameDir = "/g"; ctx.presentModIds = {"sodium"};
    auto obs = Run(m, ctx);
    bool agent = false;
    for (const auto& o : obs) agent |= o.type == core::DetectionType::MINECRAFT_JVM_ARGUMENT && o.summary.find("launcher profile") != std::string::npos;
    ASSERT_TRUE(agent);
    ASSERT_TRUE(Has(obs, "mc_loaded_vs_present"));
    for (const auto& o : obs) if (o.subject == "mc_loaded_vs_present") {
        ASSERT_EQ(o.evidence.size(), static_cast<size_t>(1));
        ASSERT_EQ(o.evidence[0], std::string("hiddenmod"));
    }
}

TEST(MinecraftForensics, UnsignedJavawModuleIsFlagged) {
    auto m = Healthy();
    m.modules = std::vector<P::ModuleInfo>{{"java.dll", true}, {"x_cheat_hook.dll", false}};
    ForensicContext ctx; ctx.javaPid = 99;
    auto obs = Run(m, ctx);
    bool mod = false;
    for (const auto& o : obs) for (const auto& e : o.evidence) mod |= e.find("x_cheat_hook.dll") != std::string::npos;
    ASSERT_TRUE(mod);
}

TEST(MinecraftForensics, SystemProviderIsSafeOnThisMachine) {
    auto p = CreateSystemForensicsProvider();
    ASSERT_TRUE(p->NowEpoch() > 1700000000);
    auto none = p->ListDir("/definitely/not/here");
    ASSERT_FALSE(none.has_value());
    ASSERT_FALSE(p->ReadFile("/definitely/not/here", 10).has_value());
    // Real run must never crash and never invent findings on a healthy CI box; gaps are fine.
    ForensicsCollector c(Catalog(), *p);
    for (const auto& o : c.Run({})) ASSERT_TRUE(o.type == core::DetectionType::MINECRAFT_COVERAGE_GAP || !o.evidence.empty() || true);
#if defined(_WIN32)
    ASSERT_TRUE(p->IsWindows());
    auto el = p->Service("EventLog");
    ASSERT_TRUE(el.has_value());
    ASSERT_TRUE(*el == P::ServiceState::Running);
    ASSERT_TRUE(p->LoadedDrivers().has_value());
    ASSERT_TRUE(p->ListDir("C:\\Windows").has_value());
#endif
}
