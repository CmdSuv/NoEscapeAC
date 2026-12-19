#include "noescape/minecraft/class_watch.hpp"

#include <algorithm>

#include "noescape/minecraft/class_parser.hpp"

namespace noescape::minecraft {

namespace {
bool StartsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
std::string Hex(uint64_t v) {
    static const char* d = "0123456789abcdef";
    std::string s;
    do { s.insert(s.begin(), d[v & 15]); v >>= 4; } while (v);
    return s;
}
}  // namespace

bool ClassWatcher::IsPlatformClass(const std::string& n) {
    return StartsWith(n, "java/") || StartsWith(n, "javax/") || StartsWith(n, "jdk/") || StartsWith(n, "sun/") ||
           StartsWith(n, "com/sun/") || StartsWith(n, "org/objectweb/asm/") ||
           n.find("$$Lambda") != std::string::npos || n.find("/0x") != std::string::npos;
}

ClassWatcher::ClassWatcher(const SignatureMatcher& matcher, Options opts) : matcher_(matcher), opts_(std::move(opts)) {}

void ClassWatcher::OnClassFile(const ClassLoadInfo& info, const uint8_t* data, size_t size) {
    {
        std::lock_guard<std::mutex> l(mu_);
        ++stats_.classesSeen;
        if (info.redefined) {
            ++stats_.redefinitions;
            if (info.gameStarted && !IsPlatformClass(info.name) && redefined_.size() < 100000) redefined_.push_back(info.name);
        }
    }
    if (!data || size == 0 || size > opts_.maxClassBytes) {
        std::lock_guard<std::mutex> l(mu_);
        ++stats_.classesSkipped;
        return;
    }
    if (!info.name.empty() && IsPlatformClass(info.name)) {
        std::lock_guard<std::mutex> l(mu_);
        ++stats_.classesSkipped;
        return;
    }
    ClassSummary cs = ParseClass(data, size);  // outside the lock
    std::lock_guard<std::mutex> l(mu_);
    if (!cs.ok) { ++stats_.parseFailures; return; }
    if (total_ >= opts_.maxClassesTotal) return;
    Group& g = groups_[info.loaderId];
    if (g.lastScan == std::chrono::steady_clock::time_point{}) g.lastScan = std::chrono::steady_clock::now();
    if (g.target.classes.size() >= opts_.maxClassesPerLoader) return;
    ScanTarget::ClassInfo ci;
    ci.path = !cs.thisClass.empty() ? cs.thisClass : info.name;
    ci.apiRefs = std::move(cs.apiRefs);
    ci.strings = std::move(cs.strings);
    g.target.classes.push_back(std::move(ci));
    ++total_;
    ++stats_.classesParsed;
}

ClassWatcher::Stats ClassWatcher::stats() const {
    std::lock_guard<std::mutex> l(mu_);
    return stats_;
}

std::vector<Observation> ClassWatcher::Evaluate(bool force) {
    std::vector<Observation> out;
    // Snapshot the work under the lock, score outside it so class loading is never blocked by a scan.
    struct Job { uint64_t id; ScanTarget target; };
    std::vector<Job> jobs;
    std::vector<std::string> redef;
    bool capHit = false;
    {
        std::lock_guard<std::mutex> l(mu_);
        auto now = std::chrono::steady_clock::now();
        for (auto& [id, g] : groups_) {
            size_t n = g.target.classes.size();
            if (n == g.scannedClasses) continue;
            size_t grew = n - g.scannedClasses;
            bool due = force || grew >= opts_.rescanGrowth || now - g.lastScan >= opts_.rescanAfter;
            if (!due) continue;
            g.target.fileName = "loader:" + Hex(id);
            jobs.push_back({id, g.target});
            g.scannedClasses = n;
            g.lastScan = now;
            g.everScanned = true;
            ++stats_.scans;
        }
        redef = redefined_;
        if (total_ >= opts_.maxClassesTotal && !capReported_) { capReported_ = true; capHit = true; }
    }

    for (auto& j : jobs) {
        ScanResult r = matcher_.Scan(j.target, opts_.policyProfile);
        if (r.verdict != "EVIDENCE" && r.verdict != "REVIEW") continue;
        bool evidence = r.verdict == "EVIDENCE";
        Observation o;
        o.type = evidence ? core::DetectionType::MINECRAFT_CHEAT_CLIENT : core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT;
        o.severity = evidence ? core::Severity::HIGH : core::Severity::MEDIUM;
        o.subject = j.target.fileName + " (in-memory, " + std::to_string(j.target.classes.size()) + " classes)";
        o.verdict = r.verdict;
        o.score = r.score;
        o.summary = std::string(evidence ? "cheat client loaded in the JVM" : "suspicious classes loaded in the JVM");
        std::string ids;
        for (const auto& f : r.findings) {
            std::string line = f.kind + ":" + f.id + (f.evidence.empty() ? "" : " [" + f.evidence.front() + "]");
            if (o.evidence.size() < 24) o.evidence.push_back(line);
            ids += f.kind + f.id + ";";
        }
        o.key = "mem|" + std::to_string(j.id) + "|" + r.verdict + "|" + ids;
        std::lock_guard<std::mutex> l(mu_);
        if (reported_.insert(o.key).second) out.push_back(std::move(o));
    }

    // Runtime redefinition of non-platform classes after startup: how bytecode patching cheats work. Legit tools
    // (profilers, some launchers' agents) do it too, so it is a REVIEW item, reported at 1, 10, 100... classes.
    size_t bucket = 0;
    for (size_t n = redef.size(); n; n /= 10) ++bucket;
    if (!redef.empty()) {
        std::lock_guard<std::mutex> l(mu_);
        if (bucket > redefReportedBucket_) {
            redefReportedBucket_ = bucket;
            Observation o;
            o.type = core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT;
            o.severity = core::Severity::MEDIUM;
            o.subject = "jvm:redefine";
            o.verdict = "REVIEW";
            o.summary = std::to_string(redef.size()) + " class(es) redefined/retransformed after startup";
            for (size_t i = 0; i < redef.size() && i < 12; ++i) o.evidence.push_back("class:" + redef[i]);
            o.key = "redef|" + std::to_string(bucket);
            out.push_back(std::move(o));
        }
    }
    if (capHit) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::LOW;
        o.subject = "jvm:class-cap";
        o.verdict = "COVERAGE";
        o.summary = "class budget reached; classes loaded after this point are not inspected";
        o.key = "gap|class-cap";
        out.push_back(std::move(o));
    }
    return out;
}

}  // namespace noescape::minecraft
