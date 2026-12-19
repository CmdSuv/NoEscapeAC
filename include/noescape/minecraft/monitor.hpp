#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "noescape/core/types.hpp"
#include "noescape/forensics/process_analyzer.hpp"
#include "noescape/minecraft/jar_inspector.hpp"
#include "noescape/minecraft/session.hpp"
#include "noescape/minecraft/signature_matcher.hpp"

namespace noescape::minecraft {

class ForensicsProvider;

// One thing the monitor wants the engine/server to know about. The monitor never bans: it reports verdicts and
// evidence, and the policy (corroboration, the server plugin's own rules) decides.
struct Observation {
    core::DetectionType type{core::DetectionType::UNKNOWN};
    core::Severity severity{core::Severity::INFO};
    std::string key;      // stable identity; the same artifact is reported once until it changes
    std::string subject;  // file / process / argument the observation is about
    std::string verdict;  // EVIDENCE | REVIEW | NOTE | COVERAGE
    int64_t score{0};
    std::string summary;
    std::vector<std::string> evidence;  // finding / rule ids and values, human readable
    std::string sha256;                  // of the artifact, when it is a file
    uint32_t pid{0};
};

// Turns a scan result into observations (one per finding and rule). Shared by every collector.
void AppendScanObservations(const ScanResult& r, const std::string& findingKeyPrefix, const std::string& ruleKeyPrefix,
                            uint32_t pid, std::vector<Observation>& out);

// One-line JSON form (JSONL) used by the agent log and the report protocol.
std::string ObservationToJson(const Observation& o);

// Parses the line written by ObservationToJson (agent log lines). False on anything malformed.
bool ObservationFromJson(const std::string& line, Observation& out);

struct MonitorOptions {
    std::string policyProfile;     // "", strict_competitive, survival_smp, anarchy_creative
    size_t maxJarsPerPass{600};    // beyond this the pass is reported as partial
    int maxModsDepth{2};           // mods/ and mods/<version>/
    std::set<std::string> knownGoodSha256;
    // Machine forensics (services, event logs, prefetch, drivers...). Not owned; null disables them.
    const ForensicsProvider* forensics{nullptr};
    int forensicsEverySeconds{600};
};

// Watches running Minecraft clients: JVM arguments, agents, the mods folder and the other processes on the
// machine. Results are cached by (path, size, mtime), so a steady-state pass is cheap.
class MinecraftMonitor {
public:
    MinecraftMonitor(const SignatureMatcher& matcher, MonitorOptions opts = {});

    // One pass over the given process list. Returns observations not yet reported (or changed since).
    std::vector<Observation> Scan(const std::vector<forensics::ProcessRecord>& processes);

    // Convenience: enumerates processes itself.
    std::vector<Observation> Poll();

    const std::vector<MinecraftSession>& sessions() const { return sessions_; }

    static core::DetectionEvent ToEvent(const Observation& o);

private:
    void ScanSession(const MinecraftSession& s, const std::vector<forensics::ProcessRecord>& all, std::vector<Observation>& out);
    void ScanJar(const std::string& path, uint32_t pid, std::vector<Observation>& out, size_t& budget, bool& partial);
    void Emit(Observation o, std::vector<Observation>& out);

    const SignatureMatcher& matcher_;
    MonitorOptions opts_;
    JarInspector inspector_;
    std::vector<MinecraftSession> sessions_;
    std::map<std::string, std::string> modIdByCacheKey_;
    std::set<std::string> presentModIds_;
    std::chrono::steady_clock::time_point lastForensics_{};
    std::map<std::string, std::vector<Observation>> jarCache_;  // path|size|mtime -> observations
    std::set<std::string> reported_;
};

}  // namespace noescape::minecraft
