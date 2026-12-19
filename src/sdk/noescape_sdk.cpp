#include "noescape_sdk.h"
#include "noescape/core/engine.hpp"
#include "noescape/minecraft/forensics.hpp"
#include "noescape/minecraft/reporter.hpp"
#include "noescape/overlay/overlay_detector.hpp"
#include "noescape/core/logger.hpp"
#include "noescape/core/version.hpp"

#include <memory>
#include <mutex>
#include <atomic>
#include <string>
#include <cstring>
#include <cmath>

namespace {

std::mutex g_lifecycle_mutex;
std::shared_ptr<noescape::core::AntiCheatEngine> g_engine;
// Shared ownership: callers hold a reference for the duration of a call, so a concurrent
// Shutdown()/Init() can never free the engine under them.
std::mutex g_ptr_mutex;
std::shared_ptr<noescape::core::AntiCheatEngine> g_active_engine;
std::atomic<NoEscapeViolationCallback> g_callback{nullptr};

std::shared_ptr<noescape::core::AntiCheatEngine> ActiveEngine() {
    std::lock_guard<std::mutex> l(g_ptr_mutex);
    return g_active_engine;
}
void SetActiveEngine(std::shared_ptr<noescape::core::AntiCheatEngine> e) {
    std::lock_guard<std::mutex> l(g_ptr_mutex);
    g_active_engine = std::move(e);
}

// Dedicated high-frequency input mutex to guarantee zero-stutter mouse processing
std::mutex g_input_mutex;
std::mutex g_preinit_mutex;
std::string g_panel_pin;
std::string g_panel_url, g_panel_secret;
bool g_host_uses_jit = false;
float g_accum_pitch = 0.0f;
float g_accum_yaw = 0.0f;

} // namespace

extern "C" {

NoEscapeConfig NoEscape_GetProfileConfig(NoEscapeProfile profile) {
    NoEscapeConfig cfg{};
    cfg.struct_size = sizeof(NoEscapeConfig);
    cfg.config_version = 2;

    noescape::core::ConfigurationProfile coreProfile;
    switch (profile) {
        case NOESCAPE_PROFILE_DEVELOPMENT: coreProfile = noescape::core::ConfigurationProfile::DEVELOPMENT; break;
        case NOESCAPE_PROFILE_TESTING: coreProfile = noescape::core::ConfigurationProfile::TESTING; break;
        case NOESCAPE_PROFILE_SHADOW_PRODUCTION: coreProfile = noescape::core::ConfigurationProfile::SHADOW_PRODUCTION; break;
        case NOESCAPE_PROFILE_PRODUCTION: coreProfile = noescape::core::ConfigurationProfile::PRODUCTION; break;
        case NOESCAPE_PROFILE_OFFLINE_DIAGNOSTICS: coreProfile = noescape::core::ConfigurationProfile::OFFLINE_DIAGNOSTICS; break;
        default: coreProfile = noescape::core::ConfigurationProfile::DEVELOPMENT; break;
    }

    auto coreCfg = noescape::core::EngineConfig::FromProfile(coreProfile);
    static const std::string s_client_version = NOESCAPE_VERSION_STRING;

    cfg.panel_url = nullptr;
    cfg.secret_key = nullptr;
    cfg.key_id = nullptr;
    cfg.server_public_key = nullptr;
    cfg.client_build_version = s_client_version.c_str();

    if (profile == NOESCAPE_PROFILE_TESTING) {
        static const std::string s_test_key = "NoEscape_Test_Key";
        static const std::string s_test_key_id = "test-key-1";
        static const std::string s_test_pubkey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        static const std::string s_test_panel = "http://127.0.0.1:8080/api/ac";
        cfg.secret_key = s_test_key.c_str();
        cfg.key_id = s_test_key_id.c_str();
        cfg.server_public_key = s_test_pubkey.c_str();
        cfg.panel_url = s_test_panel.c_str();
    }

    cfg.blackbox_dump_dir = coreCfg.blackboxDumpDirectory.empty() ? nullptr : "/tmp";
    cfg.ban_threshold = coreCfg.banScoreThreshold;
    cfg.enforce_ban = coreCfg.enforceBanOnViolation;
    cfg.enforcement_mode = static_cast<int>(coreCfg.enforcementMode);
    cfg.require_multi_signal_corroboration = coreCfg.requireMultiSignalCorroboration;
    cfg.memory_scan_budget_ms = coreCfg.memoryScanBudgetMs;
    cfg.enable_anti_debug = coreCfg.enableAntiDebug;
    cfg.enable_integrity_scan = coreCfg.enableIntegrityScan;
    cfg.enable_speedhack_detection = coreCfg.enableSpeedhackDetection;
    cfg.enable_memory_scan = coreCfg.enableMemoryScan;
    cfg.enable_unhooker = coreCfg.enableUnhooker;
    cfg.enable_forensics = coreCfg.enableForensics;
    cfg.enable_dma_detection = coreCfg.enableDmaDetection;
    cfg.enable_kinematics = coreCfg.enableKinematics;
    cfg.enable_overlay_detection = coreCfg.enableOverlayDetection;
    cfg.enable_blackbox_dump = coreCfg.enableBlackboxDump;
    cfg.enable_heartbeat = coreCfg.enableHeartbeat;
    cfg.terminate_on_ban = coreCfg.terminateProcessOnBan;
    cfg.show_ban_ui = coreCfg.showBanUi;
    cfg.ban_ui_path = nullptr;

    return cfg;
}

NoEscapeConfig NoEscape_GetDefaultConfig(void) {
    return NoEscape_GetProfileConfig(NOESCAPE_PROFILE_PRODUCTION);
}

int NoEscape_ValidateConfig(const NoEscapeConfig* config, char* error_buf, size_t error_buf_size) {
    auto set_error = [&](const std::string& err) {
        if (error_buf && error_buf_size > 0) {
            std::strncpy(error_buf, err.c_str(), error_buf_size - 1);
            error_buf[error_buf_size - 1] = '\0';
        }
    };

    if (!config) {
        set_error("Configuration pointer is NULL");
        return -1;
    }

    if (config->struct_size < sizeof(NoEscapeConfig)) {
        set_error("Configuration struct_size mismatch: outdated SDK header");
        return -2;
    }

    // Check if configuration represents a production or enforcement environment
    bool is_enforcing = (config->enforcement_mode == static_cast<int>(noescape::core::EnforcementMode::ENFORCE) ||
                         config->enforcement_mode == static_cast<int>(noescape::core::EnforcementMode::SERVER_SESSION_REJECT) ||
                         config->enforcement_mode == static_cast<int>(noescape::core::EnforcementMode::SHADOW) ||
                         config->enable_heartbeat);

    if (is_enforcing) {
        if (!config->panel_url || config->panel_url[0] == '\0') {
            set_error("Production configuration missing required backend panel_url");
            return -3;
        }
        if (!config->secret_key || config->secret_key[0] == '\0') {
            set_error("Production configuration missing required deployment secret_key");
            return -4;
        }
        if (!config->server_public_key || std::strlen(config->server_public_key) != 64) {
            set_error("Production configuration missing valid 64-hex-char Ed25519 server_public_key");
            return -5;
        }
    }

    return 0;
}

int NoEscape_Init(const NoEscapeConfig* config) {
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);

    const char* testEnv = std::getenv("NOESCAPE_TEST_MODE");
    bool is_test_mode = (testEnv && std::strcmp(testEnv, "1") == 0);

    if (!is_test_mode) {
        char errBuf[256]{};
        if (NoEscape_ValidateConfig(config, errBuf, sizeof(errBuf)) != 0) {
            noescape::core::Logger::Instance().Error(
                std::string("NoEscape_Init rejected: ") + errBuf);
            return -1;
        }
    }

    if (g_engine) {
        SetActiveEngine(nullptr);
        g_engine->Stop();
        g_engine.reset();
    }

    {
        std::lock_guard<std::mutex> inLock(g_input_mutex);
        g_accum_pitch = 0.0f;
        g_accum_yaw = 0.0f;
    }

    noescape::core::EngineConfig engineCfg;
    if (config) {
        if (config->panel_url) engineCfg.panelUrl = config->panel_url;
        if (config->secret_key) engineCfg.secretKey = config->secret_key;
        if (config->blackbox_dump_dir) engineCfg.blackboxDumpDirectory = config->blackbox_dump_dir;
        // A zero threshold (zero-initialised struct) would ban on the very first event
        if (config->ban_threshold > 0) engineCfg.banScoreThreshold = config->ban_threshold;
        engineCfg.enforceBanOnViolation = config->enforce_ban;
        engineCfg.enableAntiDebug = config->enable_anti_debug;
        engineCfg.enableIntegrityScan = config->enable_integrity_scan;
        engineCfg.enableSpeedhackDetection = config->enable_speedhack_detection;
        engineCfg.enableMemoryScan = config->enable_memory_scan;
        engineCfg.enableUnhooker = config->enable_unhooker;
        engineCfg.enableForensics = config->enable_forensics;
        engineCfg.enableDmaDetection = config->enable_dma_detection;
        engineCfg.enableKinematics = config->enable_kinematics;
        engineCfg.enableOverlayDetection = config->enable_overlay_detection;
        engineCfg.enableBlackboxDump = config->enable_blackbox_dump;
        engineCfg.enableHeartbeat = config->enable_heartbeat;
        engineCfg.terminateProcessOnBan = config->terminate_on_ban;
        engineCfg.showBanUi = config->show_ban_ui;
        if (config->ban_ui_path) engineCfg.banUiExecutable = config->ban_ui_path;

        if (config->struct_size >= sizeof(NoEscapeConfig)) {
            if (config->server_public_key) engineCfg.serverPublicKey = config->server_public_key;
            if (config->key_id) engineCfg.keyId = config->key_id;
            if (config->client_build_version) engineCfg.clientBuildVersion = config->client_build_version;
            engineCfg.enforcementMode = static_cast<noescape::core::EnforcementMode>(config->enforcement_mode);
            engineCfg.requireMultiSignalCorroboration = config->require_multi_signal_corroboration;
            if (config->memory_scan_budget_ms > 0) engineCfg.memoryScanBudgetMs = config->memory_scan_budget_ms;
        }
    } else {
        engineCfg = noescape::core::EngineConfig::ProductionProfile();
    }

    {
        std::lock_guard<std::mutex> l(g_preinit_mutex);
        engineCfg.panelPinSha256 = g_panel_pin;
        engineCfg.hostUsesJit = g_host_uses_jit;
    }
    g_engine = std::make_shared<noescape::core::AntiCheatEngine>(engineCfg);
    g_panel_url = engineCfg.panelUrl;
    g_panel_secret = engineCfg.secretKey;

    // Wire violation callback to notify the registered C callback for every detection event
    g_engine->SetViolationCallback([](const noescape::core::DetectionEvent& ev) {
        if (auto cb = g_callback.load()) {
            cb(static_cast<int>(ev.type), 
                       static_cast<int>(ev.threat_score), 
                       ev.details.c_str());
        }
    });

    if (!g_engine->Initialize()) {
        g_engine.reset();
        SetActiveEngine(nullptr);
        return -1;
    }

    SetActiveEngine(g_engine);
    return 0;
}

void NoEscape_Shutdown(void) {
    NoEscape_DisableMinecraft();
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
    SetActiveEngine(nullptr);

    if (g_engine) {
        g_engine->Stop();
        g_engine.reset();
    }

    std::lock_guard<std::mutex> inLock(g_input_mutex);
    g_accum_pitch = 0.0f;
    g_accum_yaw = 0.0f;
}

void NoEscape_Start(void) {
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
    if (g_engine) {
        g_engine->Start();
    }
}

void NoEscape_Stop(void) {
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
    if (g_engine) {
        g_engine->Stop();
    }
}

void NoEscape_Tick(void) {
    auto engine = ActiveEngine();
    if (!engine) return;

    // AuditCycle() runs synchronous module checks and dispatches any detected events
    // through ProcessDetection(), which automatically notifies the registered ViolationCallback.
    engine->AuditCycle();
}

void NoEscape_PushMouseEvent(float delta_yaw, float delta_pitch, uint64_t timestamp_ms) {
    auto engine = ActiveEngine();
    if (!engine) return;

    // Reject non-finite / absurd deltas at the ABI boundary (NaN poisons the accumulators,
    // +/-inf or 1e30 would spin the wrap-around loops below forever)
    if (!std::isfinite(delta_yaw) || !std::isfinite(delta_pitch) ||
        std::fabs(delta_yaw) > 3600.0f || std::fabs(delta_pitch) > 3600.0f) {
        return;
    }

    float p = 0.0f, y = 0.0f;
    {
        std::lock_guard<std::mutex> lock(g_input_mutex);
        g_accum_pitch += delta_pitch;
        if (g_accum_pitch > 89.0f) g_accum_pitch = 89.0f;
        if (g_accum_pitch < -89.0f) g_accum_pitch = -89.0f;

        g_accum_yaw += delta_yaw;
        while (g_accum_yaw > 180.0f) g_accum_yaw -= 360.0f;
        while (g_accum_yaw < -180.0f) g_accum_yaw += 360.0f;
        p = g_accum_pitch;
        y = g_accum_yaw;
    }

    // Pass sample into the engine's internal synchronized input queue without holding SDK mutex
    engine->PushInputSample(p, y, timestamp_ms);
}

void NoEscape_PushRawInput(uint64_t interval_us, int32_t dx, int32_t dy) {
    auto engine = ActiveEngine();
    if (engine) engine->PushRawInput(interval_us, dx, dy);
}

void NoEscape_RecordTargetAcquire(uint64_t timestamp_ms) {
    auto engine = ActiveEngine();
    if (engine) engine->RecordTargetAcquire(timestamp_ms);
}

void NoEscape_PushWeaponFire(uint64_t timestamp_ms) {
    auto engine = ActiveEngine();
    if (engine) engine->PushWeaponFire(timestamp_ms);
}

void NoEscape_PushRecoilEvent(float weapon_pitch, float weapon_yaw, float player_pitch, float player_yaw) {
    auto engine = ActiveEngine();
    if (engine) engine->PushRecoilEvent(weapon_pitch, weapon_yaw, player_pitch, player_yaw);
}

void NoEscape_ResetInput(void) {
    auto engine = ActiveEngine();
    {
        std::lock_guard<std::mutex> lock(g_input_mutex);
        g_accum_pitch = 0.0f;
        g_accum_yaw = 0.0f;
    }
    if (engine) {
        engine->ResetInput();
    }
}

uint32_t NoEscape_GetThreatScore(void) {
    auto engine = ActiveEngine();
    if (!engine) return 0;
    return engine->GetThreatScore();
}

bool NoEscape_IsBanned(void) {
    auto engine = ActiveEngine();
    if (!engine) return false;
    return engine->IsBanned();
}

bool NoEscape_IsShadowFlagged(void) {
    auto engine = ActiveEngine();
    if (!engine) return false;
    return engine->IsShadowFlagged();
}

bool NoEscape_IsMatchRestricted(void) {
    auto engine = ActiveEngine();
    if (!engine) return false;
    return engine->IsMatchRestricted();
}

bool NoEscape_IsSessionRejected(void) {
    auto engine = ActiveEngine();
    if (!engine) return false;
    return engine->IsSessionRejected();
}

void NoEscape_SetPanelPin(const char* spki_sha256_hex) {
    std::lock_guard<std::mutex> l(g_preinit_mutex);
    g_panel_pin = spki_sha256_hex ? spki_sha256_hex : "";
}

void NoEscape_SetHostUsesJit(bool uses_jit) {
    std::lock_guard<std::mutex> l(g_preinit_mutex);
    g_host_uses_jit = uses_jit;
}

namespace {
struct McService {
    noescape::minecraft::SignatureMatcher matcher;
    std::unique_ptr<noescape::minecraft::ForensicsProvider> forensics;
    std::unique_ptr<noescape::network::PanelClient> panel;
    std::unique_ptr<noescape::minecraft::MinecraftMonitor> monitor;
    std::unique_ptr<noescape::minecraft::MinecraftReporter> reporter;
};
std::mutex g_mc_mutex;
std::unique_ptr<McService> g_mc;
}  // namespace

int NoEscape_EnableMinecraft(const char* catalog_path, const char* agent_log_path, const char* policy_profile,
                             uint32_t interval_ms) {
    if (!catalog_path) return 1;
    std::string url, secret, pin;
    {
        std::lock_guard<std::mutex> l(g_lifecycle_mutex);
        if (!g_engine) return 2;  // Init first: the report channel needs the panel settings
        url = g_panel_url; secret = g_panel_secret;
    }
    {
        std::lock_guard<std::mutex> l(g_preinit_mutex);
        pin = g_panel_pin;
    }
    auto svc = std::make_unique<McService>();
    std::string err;
    if (!svc->matcher.LoadFile(catalog_path, &err)) return 3;  // fail closed: no catalog, no verdicts
    svc->panel = std::make_unique<noescape::network::PanelClient>(url, secret, pin);
    noescape::minecraft::MonitorOptions mo;
    svc->forensics = noescape::minecraft::CreateSystemForensicsProvider();
    mo.forensics = svc->forensics.get();
    if (policy_profile) mo.policyProfile = policy_profile;
    svc->monitor = std::make_unique<noescape::minecraft::MinecraftMonitor>(svc->matcher, mo);
    noescape::minecraft::ReporterOptions ro;
    if (agent_log_path) ro.agentLogPath = agent_log_path;
    if (interval_ms >= 500) ro.interval = std::chrono::milliseconds(interval_ms);
    svc->reporter = std::make_unique<noescape::minecraft::MinecraftReporter>(*svc->monitor, *svc->panel, ro);
    // Only corroborated evidence reaches the engine's own ban path; a single verdict is reported, not enforced.
    svc->reporter->SetOnBanRecommended([](const noescape::minecraft::Observation& o) {
        if (auto e = ActiveEngine()) {
            auto ev = noescape::minecraft::MinecraftMonitor::ToEvent(o);
            ev.severity = noescape::core::Severity::CRITICAL;
            ev.confidence = noescape::core::ConfidenceLevel::CORROBORATED_ANOMALY;
            ev.corroborating_sources = 2;
            e->ProcessDetection(ev);
        }
    });
    svc->reporter->Start();
    std::lock_guard<std::mutex> l(g_mc_mutex);
    if (g_mc) g_mc->reporter->Stop();
    g_mc = std::move(svc);
    return 0;
}

void NoEscape_DisableMinecraft(void) {
    std::unique_ptr<McService> old;
    {
        std::lock_guard<std::mutex> l(g_mc_mutex);
        old = std::move(g_mc);
    }
    if (old) old->reporter->Stop();
}

int NoEscape_ReportExternalDetection(const char* type_name, uint32_t severity, const char* component,
                                     const char* details, const char* evidence_hash) {
    auto e = ActiveEngine();
    if (!e || !type_name) return 1;
    using noescape::core::DetectionType;
    DetectionType t = DetectionType::UNKNOWN;
    for (uint32_t i = 0; i <= static_cast<uint32_t>(DetectionType::MINECRAFT_FORENSIC_ARTIFACT); ++i) {
        auto cand = static_cast<DetectionType>(i);
        if (std::string(noescape::core::DetectionEvent::TypeToString(cand)) == type_name) { t = cand; break; }
    }
    if (t == DetectionType::UNKNOWN) return 2;
    noescape::core::DetectionEvent ev;
    ev.type = t;
    ev.severity = severity > 5 ? noescape::core::Severity::FATAL_BAN : static_cast<noescape::core::Severity>(severity);
    ev.component = component ? component : "External";
    ev.details = details ? details : "";
    ev.evidence_hash = evidence_hash ? evidence_hash : "";
    ev.category = noescape::core::DetectionEvent::CategoryFromType(t);
    e->ProcessDetection(ev);
    return 0;
}

void NoEscape_SetViolationCallback(NoEscapeViolationCallback callback) {
    g_callback.store(callback);
}

void NoEscape_AddPhantom(uint32_t id, float x, float y, float z) {
    auto engine = ActiveEngine();
    if (engine) engine->GetPhantomMonitor().AddPhantom(id, x, y, z);
}

void NoEscape_UpdatePhantom(uint32_t id, float x, float y, float z) {
    auto engine = ActiveEngine();
    if (engine) engine->GetPhantomMonitor().UpdatePhantom(id, x, y, z);
}

void NoEscape_PushView(float x, float y, float z, float pitch, float yaw, uint64_t timestamp_ms) {
    auto engine = ActiveEngine();
    if (engine) engine->PushViewSample(x, y, z, pitch, yaw, timestamp_ms);
}

void NoEscape_SetViewport(int x, int y, int width, int height) {
    noescape::overlay::OverlayDetector::Instance().SetGameViewport(x, y, width, height);
}

void NoEscape_BeginSession(const char* session_id) {
    if (auto engine = ActiveEngine()) {
        engine->BeginSession(session_id ? session_id : "");
    }
}

void NoEscape_EndSession(void) {
    if (auto engine = ActiveEngine()) {
        engine->EndSession();
    }
}

void NoEscape_BeginMatch(const char* match_id) {
    if (auto engine = ActiveEngine()) {
        engine->BeginMatch(match_id ? match_id : "");
    }
}

void NoEscape_EndMatch(void) {
    if (auto engine = ActiveEngine()) {
        engine->EndMatch();
    }
}

} // extern "C"
