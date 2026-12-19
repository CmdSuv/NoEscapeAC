#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "noescape/minecraft/monitor.hpp"
#include "noescape/network/panel_client.hpp"

namespace noescape::minecraft {

struct ReportAssessment {
    std::string confidence{"none"};  // none | low | medium | high
    bool corroborated{false};
    bool banRecommended{false};
    uint32_t coverageGaps{0};
};

struct ReporterOptions {
    size_t maxPending{500};       // oldest observations are dropped (and counted) beyond this
    size_t maxPerBatch{40};
    std::string agentLogPath;     // JSONL written by the JVMTI agent; tailed every cycle
    std::chrono::milliseconds interval{5000};
};

// Turns observations into signed reports for the server plugin. It does not ban anybody: it states how sure the
// client is ("confidence"), whether two independent sources agree ("corroborated"), and whether it would ban
// ("ban_recommended" = high confidence). The plugin owns the decision on the server side.
//
// Confidence rules (a single jar verdict alone is never "high"; a real-world agent jar can score EVIDENCE):
//   high   : EVIDENCE seen by >= 2 independent sources (launch/jar on disk/classes in memory)
//   medium : EVIDENCE from one source
//   low    : REVIEW only
//   none   : only notes and coverage gaps
class MinecraftReporter {
public:
    MinecraftReporter(MinecraftMonitor& monitor, network::PanelClient& panel, ReporterOptions opts = {});
    ~MinecraftReporter();

    // One collection + delivery pass. Returns how many observations were delivered.
    size_t Cycle(const std::vector<forensics::ProcessRecord>& processes);
    size_t Cycle();

    void Start();
    void Stop();

    // Called for every observation that makes the assessment "high" (the engine's ban path hooks in here).
    void SetOnBanRecommended(std::function<void(const Observation&)> cb) { onBan_ = std::move(cb); }

    ReportAssessment assessment() const { return assessment_; }
    uint64_t dropped() const { return dropped_; }
    size_t pending() const { return pending_.size(); }

    static std::string SourceKind(const Observation& o);

private:
    void TailAgentLog();
    void Absorb(Observation o);
    void Reassess();

    MinecraftMonitor& monitor_;
    network::PanelClient& panel_;
    ReporterOptions opts_;
    std::vector<Observation> pending_;
    std::set<std::string> evidenceKinds_;
    std::set<std::string> coverageKeys_;
    ReportAssessment assessment_;
    std::string sessionId_;
    uint64_t sequence_{0};
    uint64_t dropped_{0};
    uint64_t logOffset_{0};
    std::string logCarry_;
    uint32_t failures_{0}, skip_{0};
    bool banNotified_{false};
    std::function<void(const Observation&)> onBan_;
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

}  // namespace noescape::minecraft
