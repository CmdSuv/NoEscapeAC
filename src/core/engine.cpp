#include "noescape/core/engine.hpp"
#include "noescape/security/anti_debug.hpp"
#include "noescape/security/integrity.hpp"
#include "noescape/security/timing.hpp"
#include "noescape/memory/memory_scanner.hpp"
#include "noescape/memory/unhooker.hpp"
#include "noescape/memory/canary_monitor.hpp"
#include "noescape/forensics/process_analyzer.hpp"
#include "noescape/forensics/artifact_analyzer.hpp"
#include "noescape/dma/dma_detector.hpp"
#include "noescape/overlay/overlay_detector.hpp"
#include "noescape/core/blackbox.hpp"
#include "noescape/core/envutil.hpp"
#include "noescape/network/crypto_util.hpp"

#include <chrono>
#include <thread>
#include <random>
#include <cstring>
#include <cstdlib>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <climits>
#endif

#if !defined(_WIN32)
extern "C" char** environ;
#endif

namespace noescape::core {

namespace {

uint64_t GetSteadyNowMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()
        ).count()
    );
}

// Directory of the module this code is linked into (libnoescape.so / noescape.dll, or the host
// executable for static builds), so helper files shipped next to NoEscape are found wherever the
// deployment lives instead of at a fixed path.
std::string OwnModuleDirectory() {
#if defined(_WIN32)
    HMODULE self = nullptr;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCSTR>(&OwnModuleDirectory), &self)) {
        return {};
    }
    char buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameA(self, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    const std::string path(buf, n);
    const size_t sep = path.find_last_of("\\/");
    return sep == std::string::npos ? std::string{} : path.substr(0, sep);
#else
    Dl_info info{};
    if (dladdr(reinterpret_cast<void*>(&OwnModuleDirectory), &info) == 0 || !info.dli_fname || !*info.dli_fname) {
        return {};
    }
    char resolved[PATH_MAX];
    std::string path;
    if (std::strchr(info.dli_fname, '/') && realpath(info.dli_fname, resolved)) {
        path = resolved;
    } else {
        // Statically linked into a program started through PATH: dladdr reports a bare argv[0]
        const ssize_t n = readlink("/proc/self/exe", resolved, sizeof(resolved) - 1);
        if (n <= 0) return {};
        resolved[n] = '\0';
        path = resolved;
    }
    const size_t sep = path.rfind('/');
    return sep == std::string::npos ? std::string{} : path.substr(0, sep);
#endif
}

#if defined(_WIN32)
// Under Wine the ban screen runs on the host's native python3, which needs the script's Unix path.
std::string WineUnixPath(const std::string& winPath) {
    using WineGetUnixFileName = char* (CDECL*)(LPCWSTR);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    FARPROC proc = k32 ? GetProcAddress(k32, "wine_get_unix_file_name") : nullptr;
    if (proc) {
        const int wlen = MultiByteToWideChar(CP_ACP, 0, winPath.c_str(), -1, nullptr, 0);
        if (wlen > 0) {
            std::wstring wide(static_cast<size_t>(wlen), L'\0');
            MultiByteToWideChar(CP_ACP, 0, winPath.c_str(), -1, wide.data(), wlen);
            auto toUnix = reinterpret_cast<WineGetUnixFileName>(reinterpret_cast<void*>(proc));
            if (char* unixPath = toUnix(wide.c_str())) {
                std::string out(unixPath);
                HeapFree(GetProcessHeap(), 0, unixPath);
                return out;
            }
        }
    }
    // Wine's default drive mapping: Z:\ is the Unix root
    std::string out = winPath;
    if (out.size() >= 2 && (out[0] == 'Z' || out[0] == 'z') && out[1] == ':') out.erase(0, 2);
    for (char& c : out) {
        if (c == '\\') c = '/';
    }
    return out;
}
#endif

} // namespace

std::vector<std::string> AntiCheatEngine::BanUiCandidatePaths(const std::string& configured) {
#if defined(_WIN32)
    const std::string sep = "\\";
#else
    const std::string sep = "/";
#endif
    std::vector<std::string> paths;
    if (!configured.empty()) paths.push_back(configured);

    const std::string moduleDir = OwnModuleDirectory();
    if (!moduleDir.empty()) {
        // Build tree / install dir: CMake copies the helper next to the libraries as `noescape_ban_ui`
        paths.push_back(moduleDir + sep + "noescape_ban_ui");
        paths.push_back(moduleDir + sep + "noescape_ban_ui.py");
        // Build directory inside the source tree (<repo>/build): the helper lives in <repo>/tools
        paths.push_back(moduleDir + sep + ".." + sep + "tools" + sep + "noescape_ban_ui.py");
    }

    paths.push_back("." + sep + "noescape_ban_ui");
    paths.push_back("." + sep + "tools" + sep + "noescape_ban_ui.py");
#if defined(_WIN32)
    paths.push_back("C:\\NoEscapeAC\\noescape_ban_ui.py");
#endif
    return paths;
}

AntiCheatEngine::AntiCheatEngine(EngineConfig config)
    : config_(std::move(config)),
      panel_client_(config_.panelUrl, config_.secretKey, config_.panelPinSha256),
      aim_analyzer_(64) {
    if (!config_.serverPublicKey.empty()) {
        panel_client_.SetServerPublicKey(config_.serverPublicKey);
    }
    if (!config_.keyId.empty()) {
        panel_client_.SetKeyId(config_.keyId);
    }
    if (!config_.clientBuildVersion.empty()) {
        panel_client_.SetClientBuildVersion(config_.clientBuildVersion);
    }
}

AntiCheatEngine::~AntiCheatEngine() {
    Stop();
#if !defined(_WIN32)
    if (dumpable_modified_) {
        std::lock_guard<std::mutex> lock(ProcSelfDumpableMutex());
        prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
        dumpable_modified_ = false;
    }
#endif
}

bool AntiCheatEngine::Initialize() {
    Logger::Instance().Info("Initializing NoEscape Anti-Cheat Engine v7.0 (C++20 Unified Ring-3 Architecture)...");

    // Must run before HideCurrentThread(): it opens /proc/self handles that become
    // inaccessible once the process is marked non-dumpable.
    memory::MemoryScanner::Instance().SetHostUsesJit(config_.hostUsesJit);
    if (config_.panelUrl.rfind("https://", 0) == 0 && !network::PanelClient::TlsSupported()) {
        Logger::Instance().Warn("Panel URL is https:// but this build has no TLS support: panel I/O is disabled.");
    } else if (config_.panelUrl.rfind("http://", 0) == 0 &&
               config_.panelUrl.find("://127.0.0.1") == std::string::npos &&
               config_.panelUrl.find("://localhost") == std::string::npos) {
        Logger::Instance().Warn("Panel URL uses cleartext http:// over the network; use https:// with a pin.");
    }
    if (config_.enableMemoryScan) {
        memory::CanaryMonitor::Instance().Initialize();
        default_signatures_ = memory::MemoryScanner::GetDefaultCheatSignatures();
    }

    if (config_.enableAntiDebug) {
#if !defined(_WIN32)
        {
            std::lock_guard<std::mutex> lock(ProcSelfDumpableMutex());
            if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 1) {
                dumpable_modified_ = true;
            }
            security::AntiDebug::HideCurrentThread();
        }
#else
        security::AntiDebug::HideCurrentThread();
#endif
    }

    if (config_.enableIntegrityScan) {
        if (security::IntegrityChecker::Instance().Initialize()) {
            Logger::Instance().Info("Self-integrity baseline initialized (Text hash: " + 
                                   security::IntegrityChecker::Instance().GetBaselineHash().substr(0, 16) + "...)");
        } else {
            Logger::Instance().Warn("Failed to initialize self-integrity baseline");
        }
    }

    if (config_.enableSpeedhackDetection) {
        if (security::TimingIntegrity::Instance().Calibrate(30)) {
            Logger::Instance().Info("Timing TSC baseline calibrated (" + 
                                   std::to_string(static_cast<uint64_t>(security::TimingIntegrity::Instance().GetCyclesPerMs())) + " cycles/ms)");
        }
    }

    if (config_.enableDmaDetection) {
        dma::DmaDetector::Instance().Calibrate(512, 10);
    }

    if (config_.enableBlackboxDump && !config_.blackboxDumpDirectory.empty()) {
        BlackboxDumper::Instance().SetDumpDirectory(config_.blackboxDumpDirectory);
    }

    if (config_.enableOverlayDetection) {
        overlay::OverlayDetector::Instance().InitializeSwapchainFingerprint();
    }

    if (config_.secretKey == EngineConfig().secretKey) {
        Logger::Instance().Warn("Using the built-in default secret key: panel/blackbox signatures are forgeable. "
                                "Configure a unique per-deployment key.");
    }
    Logger::Instance().Info("Hardware ID Fingerprint: " + panel_client_.GetHwid());
    return true;
}

std::vector<DetectionEvent> AntiCheatEngine::VerifyPanelStatus() {
    std::vector<DetectionEvent> events;
    auto res = panel_client_.QueryBanStatus();
    using network::BanCheckStatus;

    if (res.status == BanCheckStatus::BANNED) {
        DetectionEvent ev;
        ev.type = DetectionType::HEARTBEAT_TAMPERING;
        ev.severity = Severity::FATAL_BAN;
        ev.component = "PanelClient::GlobalBanList";
        ev.details = res.reason;
        ev.timestamp = DetectionEvent::NowMonotonicMs();
        ev.timestamp_utc_ms = DetectionEvent::NowUtcMs();
        ev.threat_score = 100;
        events.push_back(ev);
        panel_failures_.store(0, std::memory_order_relaxed);
    } else if (res.status == BanCheckStatus::CLEAN) {
        panel_failures_.store(0, std::memory_order_relaxed);
    } else {
        // Unreachable backend or bad signature: a forged reply is far more suspicious than silence
        const uint32_t failures = panel_failures_.fetch_add(1, std::memory_order_relaxed) + 1;
        bool forged = (res.status == BanCheckStatus::SIGNATURE_INVALID);
        if (forged || failures >= 5) {
            DetectionEvent ev;
            ev.type = DetectionType::HEARTBEAT_TAMPERING;
            ev.severity = forged ? Severity::HIGH : Severity::MEDIUM;
            ev.component = "PanelClient::Verification";
            ev.details = res.reason + " (consecutive failures: " + std::to_string(failures) + ")";
            ev.timestamp = DetectionEvent::NowMonotonicMs();
            ev.timestamp_utc_ms = DetectionEvent::NowUtcMs();
            ev.threat_score = forged ? 60 : 20;
            events.push_back(ev);
            if (!forged) panel_failures_.store(0, std::memory_order_relaxed); // re-arm: at most one scored event per 5 failed checks
        }
    }

    for (const auto& ev : events) ProcessDetection(ev);
    return events;
}

std::vector<DetectionEvent> AntiCheatEngine::AuditCycle() {
    std::vector<DetectionEvent> cycleEvents;
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;

    // One audit at a time: the background loop and a host calling Tick() share module state.
    // A Tick() that finds an audit already running returns immediately instead of stalling the
    // game thread for the remainder of that audit.
    std::unique_lock<std::mutex> auditLock(audit_mutex_, std::defer_lock);
    if (std::this_thread::get_id() == background_thread_id_.load()) {
        auditLock.lock();
    } else if (!auditLock.try_lock()) {
        return cycleEvents;
    }
    const auto cycleStartTime = std::chrono::steady_clock::now();
    const uint64_t cycleStartMs = GetSteadyNowMs();
    // Process-table / window-tree scans read every /proc entry: run them every 5 s, not per cycle
    const uint64_t lastHeavy = last_heavy_scan_ms_.load(std::memory_order_acquire);
    const bool heavyScansDue = (lastHeavy == 0 || cycleStartMs - lastHeavy >= 5000);
    if (heavyScansDue) last_heavy_scan_ms_.store(cycleStartMs, std::memory_order_release);

    // Cache memory maps snapshot for the entire audit cycle to eliminate 25+ redundant file reads
    memory::MemoryScanner::Instance().RefreshCache();
    struct AuditCycleCacheGuard {
        ~AuditCycleCacheGuard() {
            memory::MemoryScanner::Instance().ClearCache();
        }
    } cycleCacheGuard;

    UpdateAuditHeartbeat();

    // 1. Anti-Debug Audit
    if (config_.enableAntiDebug) {
        auto adEvents = security::AntiDebug::PerformAudit(config_.blacklistedProcesses);
        cycleEvents.insert(cycleEvents.end(), adEvents.begin(), adEvents.end());
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 2. Self-Integrity Check
    if (config_.enableIntegrityScan) {
        auto integEvent = security::IntegrityChecker::Instance().VerifyIntegrity();
        if (integEvent) {
            cycleEvents.push_back(*integEvent);
        }
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 3. Timing / Speedhack Check
    if (config_.enableSpeedhackDetection) {
        auto speedEvent = security::TimingIntegrity::Instance().CheckSpeedhack();
        if (speedEvent) {
            cycleEvents.push_back(*speedEvent);
        }
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 4. Memory Scanner (Unbacked executable memory + signature scan + thread/module provenance)
    if (config_.enableMemoryScan) {
        auto memEvents = memory::MemoryScanner::Instance().PerformAudit(default_signatures_);
        cycleEvents.insert(cycleEvents.end(), memEvents.begin(), memEvents.end());
        if (heavyScansDue) {
            auto threadEvents = memory::MemoryScanner::Instance().AuditThreadProvenance();
            cycleEvents.insert(cycleEvents.end(), threadEvents.begin(), threadEvents.end());
            auto modEvents = memory::MemoryScanner::Instance().AuditModuleProvenance();
            cycleEvents.insert(cycleEvents.end(), modEvents.begin(), modEvents.end());
        }
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 4b. Tripwire (canary) memory: detects external memory writes
    // Soft-dirty reset walks every PTE of the process, so run it at a low cadence (every 5th cycle)
    if (config_.enableMemoryScan && (audit_cycle_counter_.fetch_add(1) % 5 == 0)) {
        auto canaryEvents = memory::CanaryMonitor::Instance().Check();
        cycleEvents.insert(cycleEvents.end(), canaryEvents.begin(), canaryEvents.end());
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 5. Inline Unhooker & IAT/GOT/EAT Table Audit
    if (config_.enableUnhooker) {
        auto hookEvents = memory::Unhooker::Instance().AuditSystemHooks();
        cycleEvents.insert(cycleEvents.end(), hookEvents.begin(), hookEvents.end());
        if (heavyScansDue) {
            auto tableEvents = memory::Unhooker::Instance().AuditImportExportTables();
            cycleEvents.insert(cycleEvents.end(), tableEvents.begin(), tableEvents.end());
        }
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 6. Forensics Process & Environment Audit
    if (config_.enableForensics && heavyScansDue) {
        std::vector<std::string> cmdlineBlacklist = {"--inject", "gdb -p", "frida", "inject.so", "ld_preload="};
        auto procEvents = forensics::ProcessAnalyzer::Instance().AuditProcesses(
            config_.blacklistedProcesses,
            cmdlineBlacklist
        );
        cycleEvents.insert(cycleEvents.end(), procEvents.begin(), procEvents.end());
        if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;

        std::vector<std::string> driverBlacklist = {
            "dbk64", "dbk32", "winring0", "ksdumper", "leechcore",
            "iqvw64e", "capcom", "gdrv", "rtc64", "dbutil_2_3",
            "atillk64", "msio64", "ene.sys", "glckio2", "asio64",
            "naldrv", "physmem", "mhyprot2", "inpoutx64", "speedfan",
            "kdmapper", "efi_mapper", "vmread", "kmrw", "diamorphine",
            "reptile", "suterusu"
        };
        auto artEvents = forensics::ArtifactAnalyzer::Instance().PerformAudit(
            config_.blacklistedArtifacts,
            driverBlacklist
        );
        cycleEvents.insert(cycleEvents.end(), artEvents.begin(), artEvents.end());
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 7. DMA Hardware & Bus Latency Check
    // The bus-latency probe flushes caches and is comparatively heavy: at most once per 10 s
    const uint64_t nowDmaMs = GetSteadyNowMs();
    const uint64_t lastDma = last_dma_audit_ms_.load(std::memory_order_acquire);
    if (config_.enableDmaDetection && (lastDma == 0 || nowDmaMs - lastDma >= 10000)) {
        last_dma_audit_ms_.store(nowDmaMs, std::memory_order_release);
        auto dmaEvents = dma::DmaDetector::Instance().PerformAudit();
        cycleEvents.insert(cycleEvents.end(), dmaEvents.begin(), dmaEvents.end());
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // 8. Overlay & ESP/Wallhack Detector (Rendering hooks & fake window scanner)
    if (config_.enableOverlayDetection && heavyScansDue) {
        auto overlayEvents = overlay::OverlayDetector::Instance().PerformAudit();
        cycleEvents.insert(cycleEvents.end(), overlayEvents.begin(), overlayEvents.end());
    }
    if (stop_requested_.load(std::memory_order_acquire)) return cycleEvents;
    UpdateAuditHeartbeat();

    // Process all generated events through threat scoring
    for (const auto& ev : cycleEvents) {
        ProcessDetection(ev);
    }

    const auto cycleEndTime = std::chrono::steady_clock::now();
    const uint64_t elapsedUs = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(cycleEndTime - cycleStartTime).count());
    last_audit_duration_us_.store(elapsedUs, std::memory_order_relaxed);

    return cycleEvents;
}

void AntiCheatEngine::PushInputSample(float pitch, float yaw, uint64_t timestamp_ms) {
    if (config_.enableBlackboxDump) {
        BlackboxDumper::Instance().RecordInputSample(pitch, yaw, timestamp_ms);
    }

    if (!config_.enableKinematics) return;

    std::optional<DetectionEvent> ev;
    {
        std::lock_guard<std::mutex> lock(input_mutex_);
        ev = aim_analyzer_.PushSample(pitch, yaw, timestamp_ms);
    }
    if (ev) {
        ProcessDetection(*ev);
    }
}

void AntiCheatEngine::PushRawInput(uint64_t interval_us, int32_t dx, int32_t dy) {
    if (!config_.enableKinematics) return;
    std::optional<DetectionEvent> ev;
    {
        std::lock_guard<std::mutex> lock(input_mutex_);
        ev = aim_analyzer_.RecordRawInputSample(interval_us, dx, dy);
    }
    if (ev) ProcessDetection(*ev);
}

void AntiCheatEngine::RecordTargetAcquire(uint64_t timestamp_ms) {
    if (!config_.enableKinematics) return;
    std::lock_guard<std::mutex> lock(input_mutex_);
    aim_analyzer_.RecordCrosshairTargetAcquire(timestamp_ms);
}

void AntiCheatEngine::PushWeaponFire(uint64_t timestamp_ms) {
    if (!config_.enableKinematics) return;
    std::optional<DetectionEvent> ev;
    {
        std::lock_guard<std::mutex> lock(input_mutex_);
        ev = aim_analyzer_.RecordWeaponFire(timestamp_ms);
    }
    if (ev) ProcessDetection(*ev);
}

void AntiCheatEngine::PushRecoilEvent(float weapon_pitch, float weapon_yaw, float player_pitch, float player_yaw) {
    if (!config_.enableKinematics) return;
    std::optional<DetectionEvent> ev;
    {
        std::lock_guard<std::mutex> lock(input_mutex_);
        ev = aim_analyzer_.RecordRecoilCompensation(weapon_pitch, weapon_yaw, player_pitch, player_yaw);
    }
    if (ev) ProcessDetection(*ev);
}

void AntiCheatEngine::ResetInput() {
    std::lock_guard<std::mutex> lock(input_mutex_);
    aim_analyzer_.Reset();
}

void AntiCheatEngine::PushViewSample(float x, float y, float z, float pitch, float yaw, uint64_t timestamp_ms) {
    if (!config_.enableKinematics) return;
    auto ev = phantom_monitor_.PushView(x, y, z, pitch, yaw, timestamp_ms);
    if (ev) ProcessDetection(*ev);
}

namespace {
// Normalises an event into a stable identity: addresses / counters after the first "0x" are dropped
// so the same persistent condition is not re-scored on every audit cycle.
std::string DetectionKey(const DetectionEvent& e) {
    std::string d = e.details;
    size_t p = d.find("0x");
    if (p != std::string::npos) d.resize(p);
    return std::to_string(static_cast<uint32_t>(e.type)) + "|" + e.component + "|" + d;
}
} // namespace

void AntiCheatEngine::ProcessDetection(const DetectionEvent& event) {
    bool firstSighting = true;
    uint32_t currentScore = threat_score_.load();
    auto decision = correlator_.Evaluate(
        event,
        currentScore,
        config_.banScoreThreshold,
        config_.requireMultiSignalCorroboration
    );
    const DetectionEvent& enriched = decision.enriched_event;

    {
        std::lock_guard<std::mutex> lock(history_mutex_);
        std::string key = DetectionKey(enriched);
        firstSighting = scored_keys_.insert(key).second;
        if (firstSighting) {
            history_.push_back(enriched);
            scored_keys_order_.push_back(key);

            while (history_.size() > max_history_capacity_) {
                history_.pop_front();
            }
            while (scored_keys_order_.size() > max_history_capacity_ * 2) {
                scored_keys_.erase(scored_keys_order_.front());
                scored_keys_order_.pop_front();
            }
        }
    }

    // A persistent condition is scored once; repeats must not snowball into a ban.
    if (firstSighting) {
        threat_score_.fetch_add(decision.effective_score_delta);
        Logger::Instance().SecurityAlert(enriched);
        std::function<void(const DetectionEvent&)> cb;
        { std::lock_guard<std::mutex> lock(history_mutex_); cb = violation_callback_; }
        if (cb) cb(enriched);
    }

    // Centralized enforcement policy: strictly honor configured EnforcementMode
    switch (config_.enforcementMode) {
        case EnforcementMode::REPORT_ONLY:
            // Report only: do not set shadow, match restriction, session reject, or ban
            break;

        case EnforcementMode::SHADOW:
            if (decision.eligible_for_shadow) {
                is_shadow_flagged_.store(true, std::memory_order_release);
            }
            break;

        case EnforcementMode::MATCH_RESTRICTION:
            if (decision.eligible_for_match_restriction) {
                is_match_restricted_.store(true, std::memory_order_release);
            }
            break;

        case EnforcementMode::SERVER_SESSION_REJECT:
            if (decision.eligible_for_session_reject) {
                is_session_rejected_.store(true, std::memory_order_release);
            }
            break;

        case EnforcementMode::ENFORCE:
            if (decision.eligible_for_match_restriction) {
                is_match_restricted_.store(true, std::memory_order_release);
            }
            if (decision.eligible_for_session_reject) {
                is_session_rejected_.store(true, std::memory_order_release);
            }
            if (config_.enforceBanOnViolation && decision.eligible_for_permanent_ban) {
                TriggerBan(enriched.details, enriched.type, enriched.component);
            }
            break;
    }
}

void AntiCheatEngine::TriggerBan(const std::string& reason, DetectionType type, const std::string& component) {
    if (is_banned_.exchange(true)) {
        return; // Already banned
    }

    uint32_t finalScore = threat_score_.load();
    Logger::Instance().Error("CRITICAL SECURITY ENFORCEMENT: Device HWID banned. Reason: " + reason +
                             " (Threat Score: " + std::to_string(finalScore) + ")");

    if (config_.enableBlackboxDump) {
        auto snapshot = BlackboxDumper::Instance().CaptureSnapshot(
            component.empty() ? "AntiCheatEngine::Enforcement" : component,
            reason,
            finalScore,
            static_cast<uint32_t>(type)
        );
        last_blackbox_payload_ = BlackboxDumper::Instance().SerializeAndEncrypt(snapshot, config_.secretKey);
        std::string dumpPath = BlackboxDumper::Instance().GenerateDumpFilename();
        BlackboxDumper::Instance().SaveDumpToFile(dumpPath, last_blackbox_payload_);
        Logger::Instance().Info("Blackbox crash/violation diagnostic dump written to: " + dumpPath);
    }

    // Report ban event to backend panel
    panel_client_.SendBanReport(
        DetectionEvent{
            type,
            Severity::FATAL_BAN,
            component.empty() ? "AntiCheatEngine::Enforcement" : component,
            reason,
            DetectionEvent::NowMonotonicMs(),
            finalScore,
            DetectionCategory::UNKNOWN,
            ConfidenceLevel::HIGH,
            DetectionEvent::NowUtcMs()
        },
        finalScore
    );

    BanCallback banCb;
    {
        std::lock_guard<std::mutex> lock(history_mutex_);
        banCb = ban_callback_;
    }
    if (banCb) {
        banCb(reason, finalScore);
    }

    // In test harness, bypass UI and process termination
    const char* testEnv = std::getenv("NOESCAPE_TEST_MODE");
    bool inTestMode = (testEnv && EnvFlagTrue(testEnv));

    if (!inTestMode && config_.showBanUi) {
        SpawnBanScreen(reason, finalScore, component, type);
    }

    if (!inTestMode && config_.terminateProcessOnBan) {
        Logger::Instance().Error("CRITICAL: Terminating target process due to security ban enforcement.");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
#if defined(_WIN32)
        ExitProcess(1);
#else
        _exit(1);
#endif
    }
}

void AntiCheatEngine::SpawnBanScreen(const std::string& reason, 
                                     uint32_t finalScore, 
                                     const std::string& component, 
                                     DetectionType type) {
    std::string uiPath = config_.banUiExecutable;
    if (uiPath.empty()) {
        const char* envPath = std::getenv("NOESCAPE_BAN_UI_PATH");
        if (envPath && std::strlen(envPath) > 0) {
            uiPath = envPath;
        }
    }

    std::string resolvedPath;
    for (const auto& cp : BanUiCandidatePaths(uiPath)) {
#if defined(_WIN32)
        DWORD attr = GetFileAttributesA(cp.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            resolvedPath = cp;
            break;
        }
#else
        if (access(cp.c_str(), X_OK) == 0 || access(cp.c_str(), R_OK) == 0) {
            resolvedPath = cp;
            break;
        }
#endif
    }

    if (resolvedPath.empty()) {
        Logger::Instance().Warn("Security ban screen executable not found in candidate paths.");
        return;
    }

    std::string hwid = panel_client_.GetHwid();
    std::string scoreStr = std::to_string(finalScore);
    std::string typeStr = DetectionEvent::TypeToString(type);
    std::string compStr = component.empty() ? "AntiCheatEngine::Enforcement" : component;

#if defined(_WIN32)
    // Strip characters that could break out of a quoted argument (argument injection)
    auto sanitize = [](std::string v) {
        for (char& c : v) if (c == '"' || c == '\\' || c == '%' || c < 0x20) c = '\'';
        return v;
    };
    // Paths keep their separators: Windows accepts '/', so '\' is normalised instead of replaced
    auto sanitizePath = [&sanitize](std::string v) {
        for (char& c : v) if (c == '\\') c = '/';
        return sanitize(std::move(v));
    };

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    bool isWine = (ntdll && GetProcAddress(ntdll, "wine_get_version") != nullptr);

    std::string cmd;
    if (isWine) {
        cmd = "start.exe /unix /usr/bin/python3 \"" + sanitizePath(WineUnixPath(resolvedPath)) +
              "\" --hwid \"" + sanitize(hwid) +
              "\" --score " + scoreStr +
              " --reason \"" + sanitize(reason) +
              "\" --component \"" + sanitize(compStr) +
              "\" --type \"" + sanitize(typeStr) + "\"";
    } else {
        cmd = "python.exe \"" + sanitizePath(resolvedPath) + "\" --hwid \"" + sanitize(hwid) +
              "\" --score " + scoreStr +
              " --reason \"" + sanitize(reason) +
              "\" --component \"" + sanitize(compStr) +
              "\" --type \"" + sanitize(typeStr) + "\"";
    }
    STARTUPINFOA si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, nullptr, &si, &pi);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    if (pi.hThread) CloseHandle(pi.hThread);
#else
    // Everything that allocates (strings, environment, argv) is prepared BEFORE fork():
    // in a multithreaded process the child may only call async-signal-safe functions.
    std::vector<std::string> envStore;
    for (char** e = environ; e && *e; ++e) {
        if (std::strncmp(*e, "LD_PRELOAD=", 11) == 0) continue; // never load libnoescape into the UI
        if (std::strncmp(*e, "NOESCAPE_DISABLE_AUTO_INIT=", 27) == 0) continue;
        envStore.emplace_back(*e);
    }
    envStore.emplace_back("NOESCAPE_DISABLE_AUTO_INIT=1");
    envStore.emplace_back("NOESCAPE_TEST_MODE=1"); // lets the UI process honour the opt-out
    std::string runUserDir = "/run/user/" + std::to_string(getuid());
    if (!std::getenv("WAYLAND_DISPLAY") && access((runUserDir + "/wayland-0").c_str(), F_OK) == 0)
        envStore.emplace_back("WAYLAND_DISPLAY=wayland-0");
    if (!std::getenv("XDG_RUNTIME_DIR") && access(runUserDir.c_str(), F_OK) == 0)
        envStore.emplace_back("XDG_RUNTIME_DIR=" + runUserDir);
    if (!std::getenv("DISPLAY")) envStore.emplace_back("DISPLAY=:0");
    if (!std::getenv("QT_QPA_PLATFORM")) envStore.emplace_back("QT_QPA_PLATFORM=wayland;xcb");

    std::vector<char*> envp;
    for (auto& e : envStore) envp.push_back(e.data());
    envp.push_back(nullptr);

    std::vector<std::string> argStore = {"python3", resolvedPath, "--hwid", hwid, "--score", scoreStr,
                                         "--reason", reason, "--component", compStr, "--type", typeStr};
    std::vector<char*> argv;
    for (auto& a : argStore) argv.push_back(a.data());
    argv.push_back(nullptr);
    const char* logPath = "/tmp/noescape_ban_ui.log";

    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        pid_t gpid = fork();
        if (gpid > 0) {
            _exit(0); // intermediate child exits so the grandchild is adopted by init
        }
        if (gpid == 0) {
            int logFd = open(logPath, O_CREAT | O_WRONLY | O_APPEND | O_NOFOLLOW, 0600);
            if (logFd >= 0) {
                dup2(logFd, STDOUT_FILENO);
                dup2(logFd, STDERR_FILENO);
                close(logFd);
            }
            int devNull = open("/dev/null", O_RDONLY);
            if (devNull >= 0) {
                dup2(devNull, STDIN_FILENO);
                close(devNull);
            }
            execvpe("python3", argv.data(), envp.data());
            _exit(1);
        }
        _exit(1);
    } else if (pid > 0) {
        waitpid(pid, nullptr, 0);
    }
#endif
    Logger::Instance().Info("Security ban screen spawned successfully.");
}

std::vector<DetectionEvent> AntiCheatEngine::GetDetectionHistory() const {
    std::lock_guard<std::mutex> lock(history_mutex_);
    return std::vector<DetectionEvent>(history_.begin(), history_.end());
}

void AntiCheatEngine::BeginSession(const std::string& session_id) {
    std::string sid = session_id.empty() ? ("session_" + network::CryptoUtil::GenerateRandomHex(8)) : session_id;
    correlator_.SetSessionId(sid);
    std::lock_guard<std::mutex> lock(history_mutex_);
    history_.clear();
    scored_keys_.clear();
    scored_keys_order_.clear();
    threat_score_.store(0, std::memory_order_release);
    is_shadow_flagged_.store(false, std::memory_order_release);
    is_match_restricted_.store(false, std::memory_order_release);
    is_session_rejected_.store(false, std::memory_order_release);
    ResetInput();
    phantom_monitor_.Reset();
}

void AntiCheatEngine::EndSession() {
    correlator_.SetSessionId("session_ended");
    std::lock_guard<std::mutex> lock(history_mutex_);
    history_.clear();
    scored_keys_.clear();
    scored_keys_order_.clear();
    threat_score_.store(0, std::memory_order_release);
}

void AntiCheatEngine::BeginMatch(const std::string& match_id) {
    std::string mid = match_id.empty() ? ("match_" + network::CryptoUtil::GenerateRandomHex(8)) : match_id;
    correlator_.SetMatchId(mid);
    std::lock_guard<std::mutex> lock(history_mutex_);
    history_.clear();
    scored_keys_.clear();
    scored_keys_order_.clear();
    threat_score_.store(0, std::memory_order_release);
    is_match_restricted_.store(false, std::memory_order_release);
    ResetInput();
    phantom_monitor_.Reset();
}

void AntiCheatEngine::EndMatch() {
    correlator_.SetMatchId("match_ended");
    std::lock_guard<std::mutex> lock(history_mutex_);
    history_.clear();
    scored_keys_.clear();
    scored_keys_order_.clear();
    threat_score_.store(0, std::memory_order_release);
}

void AntiCheatEngine::SetMaxHistoryCapacity(size_t max_capacity) {
    std::lock_guard<std::mutex> lock(history_mutex_);
    max_history_capacity_ = (max_capacity >= 16) ? max_capacity : 16;
    while (history_.size() > max_history_capacity_) {
        history_.pop_front();
    }
    while (scored_keys_order_.size() > max_history_capacity_ * 2) {
        scored_keys_.erase(scored_keys_order_.front());
        scored_keys_order_.pop_front();
    }
}

size_t AntiCheatEngine::GetMaxHistoryCapacity() const {
    std::lock_guard<std::mutex> lock(history_mutex_);
    return max_history_capacity_;
}

void AntiCheatEngine::PruneHistory(uint64_t max_age_ms) {
    uint64_t now = GetSteadyNowMs();
    correlator_.PruneExpired(now);
    std::lock_guard<std::mutex> lock(history_mutex_);
    uint64_t cutoff = (now > max_age_ms) ? (now - max_age_ms) : 0;
    while (!history_.empty() && history_.front().timestamp < cutoff) {
        history_.pop_front();
    }
}

void AntiCheatEngine::Start() {
    if (running_.exchange(true)) return;
    stop_requested_.store(false, std::memory_order_release);

    last_audit_heartbeat_ms_.store(GetSteadyNowMs(), std::memory_order_release);
    watchdog_heartbeat_ms_.store(GetSteadyNowMs(), std::memory_order_release);
    watchdog_exited_.store(false, std::memory_order_release);
    watchdog_reported_.store(false, std::memory_order_release);

    // Long memory scans report progress so a legitimately slow scan is not mistaken for a freeze
    memory::MemoryScanner::Instance().SetProgressCallback([this]() { UpdateAuditHeartbeat(); });
    // Background audits scan incrementally (256 MiB per cycle) so frame-time cost stays bounded
    memory::MemoryScanner::Instance().SetScanBudget(256u << 20);

    // Dedicated thread (not a pool): the engine can be Stop()ped and Start()ed again
    background_thread_ = std::thread([this]() { BackgroundLoop(); });

    // Network I/O (DNS, connect, recv) must never stall the audit loop or the watchdog
    if (config_.enableHeartbeat || config_.verifyPanelBan) {
        network_thread_ = std::thread([this]() { NetworkLoop(); });
    }

    watchdog_thread_ = std::thread([this]() {
        WatchdogLoop();
    });
}

void AntiCheatEngine::Stop() {
    if (!running_.exchange(false)) return;
    stop_requested_.store(true, std::memory_order_release);
    freeze_background_loop_for_testing_.store(false, std::memory_order_release);
    freeze_watchdog_for_testing_.store(false, std::memory_order_release);
    watchdog_delay_warned_.store(false, std::memory_order_release);
    watchdog_freeze_enforced_.store(false, std::memory_order_release);
    if (watchdog_thread_.joinable()) {
        watchdog_thread_.join();
    }
    if (network_thread_.joinable()) {
        network_thread_.join();
    }
    if (background_thread_.joinable()) {
        background_thread_.join();
    }
    background_thread_id_.store(std::thread::id{});
    stop_requested_.store(false, std::memory_order_release);
    memory::MemoryScanner::Instance().SetProgressCallback(nullptr);
    memory::MemoryScanner::Instance().SetScanBudget(0);
}

void AntiCheatEngine::NetworkLoop() {
    auto lastHeartbeat = std::chrono::steady_clock::now();
    auto lastPanelCheck = std::chrono::steady_clock::now() - std::chrono::seconds(60);
    while (running_.load(std::memory_order_acquire)) {
        auto now = std::chrono::steady_clock::now();
        try {
            if (config_.enableHeartbeat &&
                std::chrono::duration_cast<std::chrono::seconds>(now - lastHeartbeat).count() >= 10) {
                auto hb = panel_client_.Heartbeat(threat_score_.load(), is_banned_.load() ? "BANNED" : "HEALTHY");
                lastHeartbeat = std::chrono::steady_clock::now();
                HandleAttestation(hb);
            }
            if (config_.verifyPanelBan &&
                std::chrono::duration_cast<std::chrono::seconds>(now - lastPanelCheck).count() >= 60) {
                VerifyPanelStatus();
                lastPanelCheck = std::chrono::steady_clock::now();
            }
        } catch (...) {
            // Network failures must never take the host process down
        }
        for (int i = 0; i < 50 && running_.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
}

void AntiCheatEngine::HandleAttestation(const network::HeartbeatResult& hb) {
    if (!hb.ok || !hb.challenge.present) return;
    if (hb.challenge.forged) {
        // Only someone who does not know the shared secret can produce this
        DetectionEvent ev;
        ev.type = DetectionType::HEARTBEAT_TAMPERING;
        ev.severity = Severity::HIGH;
        ev.component = "PanelClient::Attestation";
        ev.timestamp = DetectionEvent::NowMonotonicMs();
        ev.timestamp_utc_ms = DetectionEvent::NowUtcMs();
        ev.threat_score = 60;
        ProcessDetection(ev);
        return;
    }
    std::string answer;
    if (security::IntegrityChecker::Instance().Attest(panel_client_.SecretKey(), hb.challenge.id,
                                                       hb.challenge.nonce, hb.challenge.offset,
                                                       hb.challenge.length, answer)) {
        panel_client_.SendAttestation(hb.challenge, answer);
    }
    // An unanswerable challenge (bad range) is simply not answered: the server's /session verdict
    // for this player expires, which is the enforcement point - not a local guess.
}

void AntiCheatEngine::BackgroundLoop() {
    background_thread_id_.store(std::this_thread::get_id());
    while (running_.load(std::memory_order_acquire)) {
        while (freeze_background_loop_for_testing_.load(std::memory_order_acquire) &&
               running_.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (!running_.load(std::memory_order_acquire)) break;

        UpdateAuditHeartbeat();
        CheckWatchdogHealth();
        try {
            AuditCycle();
        } catch (const std::exception& ex) {
            Logger::Instance().Error(std::string("Audit cycle aborted by exception: ") + ex.what());
        } catch (...) {
            Logger::Instance().Error("Audit cycle aborted by unknown exception");
        }
        UpdateAuditHeartbeat();

        // Randomized interval (300-1200 ms) so audit windows cannot be predicted
        thread_local std::mt19937 rng{std::random_device{}()};
        std::uniform_int_distribution<int> jitter(300, 1200);
        int waitMs = jitter(rng);
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs);
        while (running_.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline) {
            if (freeze_background_loop_for_testing_.load(std::memory_order_acquire)) {
                break;
            }
            UpdateAuditHeartbeat();
            CheckWatchdogHealth();
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
}

void AntiCheatEngine::UpdateAuditHeartbeat() {
    std::lock_guard<std::mutex> lock(heartbeat_mutex_);
    if (!freeze_background_loop_for_testing_.load(std::memory_order_acquire)) {
        last_audit_heartbeat_ms_.store(GetSteadyNowMs(), std::memory_order_release);
        watchdog_delay_warned_.store(false, std::memory_order_release);
        watchdog_freeze_enforced_.store(false, std::memory_order_release);
    }
}

void AntiCheatEngine::SimulateSystemWakeRecoveryForTesting() {
    std::lock_guard<std::mutex> lock(heartbeat_mutex_);
    uint64_t now = GetSteadyNowMs();
    if (!freeze_background_loop_for_testing_.load(std::memory_order_acquire)) {
        last_audit_heartbeat_ms_.store(now, std::memory_order_release);
        watchdog_delay_warned_.store(false, std::memory_order_release);
        watchdog_freeze_enforced_.store(false, std::memory_order_release);
    }
    if (!freeze_watchdog_for_testing_.load(std::memory_order_acquire)) {
        watchdog_heartbeat_ms_.store(now, std::memory_order_release);
    }
}

void AntiCheatEngine::WatchdogLoop() {
    while (running_.load(std::memory_order_acquire)) {
        uint64_t sleepStart = GetSteadyNowMs();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        uint64_t sleepEnd = GetSteadyNowMs();
        if (!running_.load(std::memory_order_acquire)) break;

        // If a 100ms sleep took > 1500ms of steady clock time, the entire process or OS
        // underwent system suspend/hibernate or a host-wide VM/scheduler pause rather than
        // targeted suspension of the audit thread alone. Resynchronize heartbeats on wake.
        if (sleepEnd > sleepStart && (sleepEnd - sleepStart) > 1500 &&
            !freeze_background_loop_for_testing_.load(std::memory_order_acquire)) {
            SimulateSystemWakeRecoveryForTesting();
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(heartbeat_mutex_);
            if (!freeze_watchdog_for_testing_.load(std::memory_order_acquire)) {
                watchdog_heartbeat_ms_.store(GetSteadyNowMs(), std::memory_order_release);
            }
        }
        if (is_banned_.load(std::memory_order_acquire)) break;

        uint64_t now = GetSteadyNowMs();
        uint64_t last = last_audit_heartbeat_ms_.load(std::memory_order_acquire);
        if (last > 0 && now > last) {
            uint64_t diff = now - last;
            if (diff > 6000) {
                if (!watchdog_freeze_enforced_.exchange(true, std::memory_order_acq_rel)) {
                    Logger::Instance().Error("Watchdog detected PROLONGED audit thread freeze (> 6000ms). Enforcing fail-closed policy.");
                    DetectionEvent ev;
                    ev.type = DetectionType::HEARTBEAT_TAMPERING;
                    ev.severity = Severity::FATAL_BAN;
                    ev.component = "AntiCheatEngine::Watchdog";
                    ev.details = "Prolonged background audit loop freeze detected (> 6000ms): audit subsystem permanently disabled";
                    ev.timestamp = DetectionEvent::NowMonotonicMs();
                    ev.timestamp_utc_ms = DetectionEvent::NowUtcMs();
                    ev.threat_score = 100;
                    ProcessDetection(ev);

                    // Fail-closed enforcement: never allow permanently frozen audit loop to run disarmed
                    if (config_.enforcementMode == EnforcementMode::ENFORCE) {
                        is_session_rejected_.store(true, std::memory_order_release);
                        is_match_restricted_.store(true, std::memory_order_release);
                        if (config_.enforceBanOnViolation) {
                            TriggerBan(ev.details, ev.type, ev.component);
                        }
                    } else if (config_.enforcementMode == EnforcementMode::SERVER_SESSION_REJECT) {
                        is_session_rejected_.store(true, std::memory_order_release);
                    } else if (config_.enforcementMode == EnforcementMode::MATCH_RESTRICTION) {
                        is_match_restricted_.store(true, std::memory_order_release);
                    } else if (config_.enforcementMode == EnforcementMode::SHADOW) {
                        is_shadow_flagged_.store(true, std::memory_order_release);
                    }
                }
                if (is_banned_.load(std::memory_order_acquire)) break;
            } else if (diff > 3000 && !watchdog_delay_warned_.exchange(true, std::memory_order_acq_rel)) {
                Logger::Instance().Warn("Watchdog detected thread delay (> 3000ms heartbeat deadline missed). Flagging anomaly.");
                DetectionEvent ev;
                ev.type = DetectionType::HEARTBEAT_TAMPERING;
                ev.severity = Severity::CRITICAL;
                ev.component = "AntiCheatEngine::Watchdog";
                ev.details = "Watchdog heartbeat timeout: background audit loop delayed or suspended (> 3000ms)";
                ev.timestamp = DetectionEvent::NowMonotonicMs();
                ev.timestamp_utc_ms = DetectionEvent::NowUtcMs();
                ev.threat_score = 100;
                ProcessDetection(ev);
            }
        }
    }
    // Reaching here with the engine still running and nobody banned means the loop ended on its
    // own terms (ban handled / stop requested); a killed thread never executes this line.
    watchdog_exited_.store(true, std::memory_order_release);
}

void AntiCheatEngine::CheckWatchdogHealth() {
    if (!running_.load(std::memory_order_acquire) || watchdog_exited_.load(std::memory_order_acquire)) return;
    if (watchdog_reported_.load(std::memory_order_acquire)) return;
    uint64_t now = GetSteadyNowMs();
    uint64_t last = watchdog_heartbeat_ms_.load(std::memory_order_acquire);
    if (last > 0 && now > last && (now - last) > 3000) {
        watchdog_reported_.store(true, std::memory_order_release);
        DetectionEvent ev;
        ev.type = DetectionType::HEARTBEAT_TAMPERING;
        ev.severity = Severity::CRITICAL;
        ev.component = "AntiCheatEngine::WatchdogSupervisor";
        ev.details = "Watchdog thread stopped responding (killed, suspended or hooked): audit loop supervision lost";
        ev.timestamp = DetectionEvent::NowMonotonicMs();
        ev.timestamp_utc_ms = DetectionEvent::NowUtcMs();
        ev.threat_score = 100;
        ProcessDetection(ev);
    }
}

} // namespace noescape::core
