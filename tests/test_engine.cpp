#include "tests/test_framework.hpp"
#include "noescape/core/engine.hpp"
#include <string>

#if defined(_WIN32)
#include <windows.h>
#else
#include <climits>
#include <unistd.h>
#endif

using namespace noescape::core;

TEST(Engine, InitializationAndThreatScoring) {
    EngineConfig cfg = EngineConfig::TestingProfile();
    cfg.banScoreThreshold = 100;
    cfg.blackboxDumpDirectory = "/tmp";

    AntiCheatEngine engine(cfg);
    ASSERT_TRUE(engine.Initialize());
    ASSERT_EQ(engine.GetThreatScore(), 0);
    ASSERT_FALSE(engine.IsBanned());

    bool banCalled = false;
    std::string banReason;
    engine.SetBanCallback([&](const std::string& reason, uint32_t finalScore) {
        banCalled = true;
        banReason = reason;
        (void)finalScore;
    });

    // Fire detection 1 (Threat score 40)
    DetectionEvent ev1;
    ev1.type = DetectionType::SUSPICIOUS_PROCESS_DETECTED;
    ev1.severity = Severity::MEDIUM;
    ev1.threat_score = 40;
    ev1.details = "Suspicious process";
    engine.ProcessDetection(ev1);

    ASSERT_EQ(engine.GetThreatScore(), 40);
    ASSERT_FALSE(engine.IsBanned());
    ASSERT_FALSE(banCalled);

    // Fire detection 2 (Threat score 65 -> total 105 >= 100 threshold)
    DetectionEvent ev2;
    ev2.type = DetectionType::UNBACKED_EXECUTABLE_MEMORY;
    ev2.severity = Severity::HIGH;
    ev2.threat_score = 65;
    ev2.details = "Unbacked memory detected";
    engine.ProcessDetection(ev2);

    ASSERT_EQ(engine.GetThreatScore(), 105);
    ASSERT_TRUE(engine.IsBanned());
    ASSERT_TRUE(banCalled);
    ASSERT_EQ(banReason, "Unbacked memory detected");
}

TEST(Engine, FatalBanEnforcement) {
    EngineConfig cfg = EngineConfig::TestingProfile();
    cfg.banScoreThreshold = 500;
    cfg.blackboxDumpDirectory = "/tmp";

    AntiCheatEngine engine(cfg);
    engine.Initialize();

    bool banCalled = false;
    engine.SetBanCallback([&](const std::string&, uint32_t) {
        banCalled = true;
    });

    // FATAL_BAN severity triggers immediate ban regardless of current threat score
    DetectionEvent ev;
    ev.type = DetectionType::ANTI_DEBUG_TRACER;
    ev.severity = Severity::FATAL_BAN;
    ev.threat_score = 100;
    ev.details = "Kernel debugger attached";
    engine.ProcessDetection(ev);

    ASSERT_TRUE(engine.IsBanned());
    ASSERT_TRUE(banCalled);
}

TEST(Engine, BanScreenConfigAndInvocation) {
    EngineConfig cfg = EngineConfig::TestingProfile();
    cfg.banScoreThreshold = 100;
    cfg.showBanUi = true;
    cfg.terminateProcessOnBan = false;
    const std::string uiScript = std::string(NOESCAPE_SOURCE_DIR) + "/tools/noescape_ban_ui.py";
    cfg.banUiExecutable = uiScript;

    AntiCheatEngine engine(cfg);
    ASSERT_TRUE(engine.Initialize());
    ASSERT_TRUE(cfg.showBanUi);
    ASSERT_FALSE(cfg.terminateProcessOnBan);
    ASSERT_EQ(cfg.banUiExecutable, uiScript);

    bool banFired = false;
    engine.SetBanCallback([&](const std::string&, uint32_t) {
        banFired = true;
    });

    DetectionEvent ev;
    ev.type = DetectionType::UNBACKED_EXECUTABLE_MEMORY;
    ev.severity = Severity::FATAL_BAN;
    ev.threat_score = 100;
    ev.details = "Simulated injection attack";
    engine.ProcessDetection(ev);

    ASSERT_TRUE(engine.IsBanned());
    ASSERT_TRUE(banFired);
}

namespace {
std::string DirectoryOfRunningExecutable() {
#if defined(_WIN32)
    char buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    const std::string path(buf, n);
    return path.substr(0, path.find_last_of("\\/"));
#else
    char buf[PATH_MAX]{};
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    const std::string path(buf, n > 0 ? static_cast<size_t>(n) : 0);
    return path.substr(0, path.rfind('/'));
#endif
}
} // namespace

TEST(Engine, BanUiCandidatesFollowModuleLocation) {
#if defined(_WIN32)
    const std::string sep = "\\";
#else
    const std::string sep = "/";
#endif
    // An explicit path (config / NOESCAPE_BAN_UI_PATH) always wins
    const auto configured = AntiCheatEngine::BanUiCandidatePaths("custom_ui.py");
    ASSERT_FALSE(configured.empty());
    ASSERT_EQ(configured.front(), "custom_ui.py");

    // Otherwise the helper is looked up next to the module NoEscape is linked into (here: the
    // statically linked test binary in the build tree, where CMake copies `noescape_ban_ui`)
    const auto paths = AntiCheatEngine::BanUiCandidatePaths("");
    const std::string exeDir = DirectoryOfRunningExecutable();
    ASSERT_FALSE(exeDir.empty());
    ASSERT_FALSE(paths.empty());
    ASSERT_EQ(paths.front(), exeDir + sep + "noescape_ban_ui");
    ASSERT_EQ(paths[2], exeDir + sep + ".." + sep + "tools" + sep + "noescape_ban_ui.py");

    // Every default candidate derives from the module location or the working directory
    for (const auto& p : paths) {
        const bool derived = p.rfind(exeDir, 0) == 0 || p.rfind("." + sep, 0) == 0;
#if defined(_WIN32)
        ASSERT_TRUE(derived || p == "C:\\NoEscapeAC\\noescape_ban_ui.py");
#else
        ASSERT_TRUE(derived);
#endif
    }
}

TEST(Engine, StandaloneEnforcementRequiresCorroboration) {
    // Mirrors the configuration auto-init uses without a panel: local ENFORCE, strict corroboration
    EngineConfig cfg = EngineConfig::TestingProfile();
    cfg.enforcementMode = EnforcementMode::ENFORCE;
    cfg.enforceBanOnViolation = true;
    cfg.requireMultiSignalCorroboration = true;
    cfg.showBanUi = false;
    cfg.terminateProcessOnBan = false;
    AntiCheatEngine engine(cfg);

    // A single client-side signal, even FATAL_BAN, must not end the session on its own
    DetectionEvent tracer{DetectionType::ANTI_DEBUG_TRACER, Severity::FATAL_BAN,
                          "AntiDebug::TracerPid", "Tracer attached (PID 4242)", 0, 100};
    engine.ProcessDetection(tracer);
    ASSERT_FALSE(engine.IsBanned());
    ASSERT_FALSE(engine.IsSessionRejected());
    ASSERT_TRUE(engine.GetThreatScore() < cfg.banScoreThreshold);

    // An independent detection family corroborates it: enforcement proceeds
    DetectionEvent injected{DetectionType::UNBACKED_EXECUTABLE_MEMORY, Severity::CRITICAL,
                            "MemoryScanner::Unbacked", "RWX region at 0x7f0000001000", 0, 50};
    engine.ProcessDetection(injected);
    ASSERT_TRUE(engine.IsBanned());
    ASSERT_TRUE(engine.IsSessionRejected());
}
