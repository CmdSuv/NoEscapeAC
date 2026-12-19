#include "noescape/minecraft/reporter.hpp"

#include <algorithm>
#include <fstream>

namespace noescape::minecraft {

MinecraftReporter::MinecraftReporter(MinecraftMonitor& monitor, network::PanelClient& panel, ReporterOptions opts)
    : monitor_(monitor), panel_(panel), opts_(std::move(opts)), sessionId_(network::PanelClient::RandomNonce()) {}

MinecraftReporter::~MinecraftReporter() { Stop(); }

std::string MinecraftReporter::SourceKind(const Observation& o) {
    const std::string& k = o.key;
    if (k.rfind("mem|", 0) == 0 || k.rfind("redef|", 0) == 0) return "memory";
    if (k.rfind("jar|", 0) == 0 || k.rfind("adv|", 0) == 0 || k.rfind("partial|", 0) == 0) return "disk";
    if (k.rfind("for|", 0) == 0) return "forensic";
    if (k.rfind("ses|", 0) == 0 || k.rfind("rule|", 0) == 0) return "launch";
    return "other";
}

void MinecraftReporter::Absorb(Observation o) {
    if (pending_.size() >= opts_.maxPending) {
        // Never drop evidence in favour of noise: shed the lowest-value item first.
        auto it = std::min_element(pending_.begin(), pending_.end(), [](const Observation& a, const Observation& b) {
            return static_cast<int>(a.severity) < static_cast<int>(b.severity);
        });
        if (it != pending_.end() && static_cast<int>(it->severity) <= static_cast<int>(o.severity)) {
            pending_.erase(it);
            ++dropped_;
        } else {
            ++dropped_;
            return;
        }
    }
    if (o.type == core::DetectionType::MINECRAFT_COVERAGE_GAP) coverageKeys_.insert(o.key);
    if (o.verdict == "EVIDENCE") evidenceKinds_.insert(SourceKind(o));
    pending_.push_back(std::move(o));
}

void MinecraftReporter::Reassess() {
    ReportAssessment a;
    a.coverageGaps = static_cast<uint32_t>(coverageKeys_.size());
    bool review = false, evidence = false;
    for (const auto& o : pending_) {
        evidence |= o.verdict == "EVIDENCE";
        review |= o.verdict == "REVIEW";
    }
    evidence |= !evidenceKinds_.empty();
    a.corroborated = evidenceKinds_.size() >= 2;
    a.confidence = a.corroborated ? "high" : evidence ? "medium" : review ? "low" : "none";
    a.banRecommended = a.confidence == "high";
    assessment_ = a;
}

void MinecraftReporter::TailAgentLog() {
    if (opts_.agentLogPath.empty()) return;
    std::ifstream f(opts_.agentLogPath, std::ios::binary | std::ios::ate);
    if (!f) return;
    uint64_t size = static_cast<uint64_t>(f.tellg());
    if (size < logOffset_) { logOffset_ = 0; logCarry_.clear(); }  // truncated or replaced
    uint64_t take = std::min<uint64_t>(size - logOffset_, 1u << 20);
    if (take == 0) return;
    f.seekg(static_cast<std::streamoff>(logOffset_));
    std::string chunk(static_cast<size_t>(take), '\0');
    f.read(chunk.data(), static_cast<std::streamsize>(take));
    logOffset_ += static_cast<uint64_t>(f.gcount());
    logCarry_ += chunk.substr(0, static_cast<size_t>(f.gcount()));
    size_t start = 0, nl;
    while ((nl = logCarry_.find('\n', start)) != std::string::npos) {
        Observation o;
        if (ObservationFromJson(logCarry_.substr(start, nl - start), o)) Absorb(std::move(o));
        start = nl + 1;
    }
    logCarry_.erase(0, start);
    if (logCarry_.size() > (1u << 20)) logCarry_.clear();  // a "line" that never ends is garbage
}

size_t MinecraftReporter::Cycle() { return Cycle(forensics::ProcessAnalyzer::Instance().EnumerateProcesses()); }

size_t MinecraftReporter::Cycle(const std::vector<forensics::ProcessRecord>& processes) {
    for (auto& o : monitor_.Scan(processes)) Absorb(std::move(o));
    TailAgentLog();

    // Identity: from the one client we can see. With several clients on one machine the identity would be a
    // guess, so it is left empty and the plugin must not attribute the report.
    const auto& sessions = monitor_.sessions();
    network::MinecraftIdentity id;
    if (sessions.size() == 1) {
        const auto& s = sessions[0];
        id.uuid = s.uuid; id.username = s.username; id.server_host = s.serverHost;
        id.version = s.version; id.loader = s.loader; id.launcher = s.launcher;
    }
    panel_.SetMinecraftIdentity(id);

    Reassess();
    if (assessment_.banRecommended && !banNotified_ && onBan_) {
        banNotified_ = true;
        for (const auto& o : pending_) if (o.verdict == "EVIDENCE") { onBan_(o); break; }
    }
    if (pending_.empty()) return 0;
    if (skip_ > 0) { --skip_; return 0; }  // backoff after failures

    size_t sent = 0;
    while (!pending_.empty()) {
        size_t n = std::min(pending_.size(), opts_.maxPerBatch);
        network::MinecraftReportPayload p;
        p.session_id = sessionId_;
        p.sequence = ++sequence_;
        p.catalog_version = "craftlime-3.0.0";
        p.confidence = assessment_.confidence;
        p.ban_recommended = assessment_.banRecommended;
        p.corroborated = assessment_.corroborated;
        p.coverage_gaps = assessment_.coverageGaps;
        for (size_t i = 0; i < n; ++i) p.observations_json.push_back(ObservationToJson(pending_[i]));
        if (!panel_.SendMinecraftReport(p).ok) {
            // sequence_ is not rolled back: if the server did get it, a retry must not look like a replay
            failures_ = std::min<uint32_t>(failures_ + 1, 6);
            skip_ = (1u << failures_) - 1;
            break;
        }
        failures_ = 0;
        pending_.erase(pending_.begin(), pending_.begin() + static_cast<std::ptrdiff_t>(n));
        sent += n;
    }
    return sent;
}

void MinecraftReporter::Start() {
    if (worker_.joinable()) return;
    stop_ = false;
    worker_ = std::thread([this] {
        while (!stop_) {
            Cycle();
            for (auto waited = std::chrono::milliseconds(0); waited < opts_.interval && !stop_; waited += std::chrono::milliseconds(100))
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });
}

void MinecraftReporter::Stop() {
    stop_ = true;
    if (worker_.joinable()) worker_.join();
}

}  // namespace noescape::minecraft
