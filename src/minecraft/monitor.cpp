#include "noescape/minecraft/monitor.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <system_error>

#include "noescape/minecraft/forensics.hpp"
#include "noescape/minecraft/json.hpp"

namespace noescape::minecraft {

namespace fs = std::filesystem;

namespace {

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool StartsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

core::Severity SevFrom(const std::string& s, core::Severity def) {
    if (s == "CRITICAL") return core::Severity::CRITICAL;
    if (s == "HIGH") return core::Severity::HIGH;
    if (s == "MEDIUM") return core::Severity::MEDIUM;
    if (s == "LOW") return core::Severity::LOW;
    return def;
}

std::vector<std::string> EvidenceOf(const ScanResult& r) {
    std::vector<std::string> ev;
    for (const auto& f : r.findings) {
        std::string line = f.kind + ":" + f.id;
        if (!f.evidence.empty()) line += " [" + f.evidence.front() + "]";
        ev.push_back(std::move(line));
        if (ev.size() >= 24) break;
    }
    for (const auto& n : r.notes) { if (ev.size() < 32) ev.push_back("note:" + n); }
    return ev;
}

// Flattens a report tree: each archive that is EVIDENCE/REVIEW (or adversarial/partial) becomes its own item.
void Flatten(const JarReport& r, const std::string& prefix, uint32_t pid, const std::string& rootSha,
             std::vector<Observation>& out) {
    std::string subject = prefix.empty() ? r.path : prefix + " > " + r.name;
    const std::string& v = r.scan.verdict;
    if (r.status == JarReport::Status::Adversarial) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT;
        o.severity = core::Severity::MEDIUM;
        o.subject = subject;
        o.verdict = "REVIEW";
        o.summary = "archive is structurally hostile: " + r.failure;
        o.evidence = {"structure:" + r.failure};
        o.sha256 = r.sha256.empty() ? rootSha : r.sha256;
        o.key = "adv|" + subject + "|" + o.sha256;
        o.pid = pid;
        out.push_back(std::move(o));
    } else if (r.status == JarReport::Status::Unreadable) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::LOW;
        o.subject = subject;
        o.verdict = "COVERAGE";
        o.summary = "could not read: " + r.failure;
        o.key = "gap|" + subject + "|" + r.failure;
        o.pid = pid;
        out.push_back(std::move(o));
    } else if (v == "EVIDENCE" || v == "REVIEW") {
        Observation o;
        bool evidence = v == "EVIDENCE";
        o.type = evidence ? core::DetectionType::MINECRAFT_CHEAT_CLIENT : core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT;
        o.severity = evidence ? core::Severity::HIGH : core::Severity::MEDIUM;
        o.subject = subject;
        o.verdict = v;
        o.score = r.scan.score;
        o.summary = (evidence ? "cheat client evidence in " : "suspicious content in ") + r.name +
                    (r.modId.empty() ? "" : " (mod id " + r.modId + ")");
        o.evidence = EvidenceOf(r.scan);
        o.sha256 = r.sha256;
        o.key = "jar|" + subject + "|" + r.sha256 + "|" + v;
        o.pid = pid;
        out.push_back(std::move(o));
    }
    if (r.partial && r.status == JarReport::Status::Ok) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::LOW;
        o.subject = subject;
        o.verdict = "COVERAGE";
        o.summary = "inspection incomplete (" + std::to_string(r.classesUnparsed) + " class(es) unparsed, " +
                    std::to_string(r.entryCount) + " entries)";
        o.sha256 = r.sha256;
        o.key = "partial|" + subject + "|" + r.sha256;
        o.pid = pid;
        out.push_back(std::move(o));
    }
    for (const auto& n : r.nested) Flatten(n, subject, pid, rootSha, out);
}

}  // namespace

void AppendScanObservations(const ScanResult& r, const std::string& findingKeyPrefix, const std::string& ruleKeyPrefix,
                            uint32_t pid, std::vector<Observation>& out) {
    if (r.verdict == "CLEAN") return;
    // Split by what the finding is about so the server sees specific, actionable items.
    for (const auto& f : r.findings) {
        Observation o;
        std::string id = f.id;
        std::string ev0 = f.evidence.empty() ? std::string() : f.evidence.front();
        bool jvm = StartsWith(id, "jvm_arg") || StartsWith(ev0, "-");
        bool proc = f.kind == "record" && !jvm &&
                    (id.find("macro") != std::string::npos || id.find("injector") != std::string::npos ||
                     id.find("memory_tool") != std::string::npos || id.find("re_tool") != std::string::npos ||
                     id.find("remote_access") != std::string::npos || id.find("anti_forensic") != std::string::npos);
        o.type = jvm ? core::DetectionType::MINECRAFT_JVM_ARGUMENT
                     : proc ? core::DetectionType::MINECRAFT_TOOL_PROCESS
                            : core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT;
        o.severity = r.verdict == "NOTE" ? core::Severity::LOW : SevFrom(f.sev, core::Severity::MEDIUM);
        o.subject = ev0.empty() ? id : ev0;
        o.verdict = r.verdict;
        o.score = f.weight;
        o.summary = f.kind + " " + id;
        o.evidence = f.evidence;
        o.key = findingKeyPrefix + "|" + f.kind + "|" + id + "|" + o.subject;
        o.pid = pid;
        out.push_back(std::move(o));
    }
    for (const auto& rule : r.rules) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT;
        o.severity = r.verdict == "NOTE" ? core::Severity::LOW : SevFrom(rule.sev, core::Severity::MEDIUM);
        o.subject = rule.id;
        o.verdict = r.verdict;
        o.score = rule.weight;
        o.summary = "rule " + rule.id;
        o.evidence = rule.evidence;
        o.key = ruleKeyPrefix + "|" + rule.id;
        o.pid = pid;
        out.push_back(std::move(o));
    }
}

std::string ObservationToJson(const Observation& o) {
    auto esc = [](const std::string& in) {
        std::string r;
        for (unsigned char c : in) {
            switch (c) {
                case '"': r += "\\\""; break;
                case '\\': r += "\\\\"; break;
                case '\n': r += "\\n"; break;
                case '\r': r += "\\r"; break;
                case '\t': r += "\\t"; break;
                default:
                    if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); r += b; }
                    else r += static_cast<char>(c);
            }
        }
        return r;
    };
    std::string j = "{\"type\":\"" + std::string(core::DetectionEvent::TypeToString(o.type)) + "\",\"severity\":" +
                    std::to_string(static_cast<unsigned>(o.severity)) + ",\"verdict\":\"" + esc(o.verdict) +
                    "\",\"score\":" + std::to_string(o.score) + ",\"subject\":\"" + esc(o.subject) +
                    "\",\"summary\":\"" + esc(o.summary) + "\",\"sha256\":\"" + esc(o.sha256) +
                    "\",\"pid\":" + std::to_string(o.pid) + ",\"key\":\"" + esc(o.key) + "\",\"evidence\":[";
    for (size_t i = 0; i < o.evidence.size(); ++i) j += (i ? ",\"" : "\"") + esc(o.evidence[i]) + "\"";
    return j + "]}";
}

bool ObservationFromJson(const std::string& line, Observation& o) {
    Json j;
    std::string err;
    if (!Json::Parse(line, j, &err) || !j.isObject()) return false;
    std::string type = j["type"].toJsString();
    bool known = false;
    for (uint32_t i = 0; i <= static_cast<uint32_t>(core::DetectionType::MINECRAFT_FORENSIC_ARTIFACT); ++i) {
        auto t = static_cast<core::DetectionType>(i);
        if (type == core::DetectionEvent::TypeToString(t)) { o.type = t; known = true; break; }
    }
    if (!known || type.rfind("MINECRAFT_", 0) != 0) return false;  // an agent log may only carry Minecraft findings
    double sev = j["severity"].isNumber() ? j["severity"].asNumber() : 0;
    o.severity = static_cast<core::Severity>(std::min(5u, static_cast<unsigned>(std::max(0.0, sev))));
    o.verdict = j["verdict"].toJsString();
    o.score = j["score"].isNumber() ? static_cast<int64_t>(j["score"].asNumber()) : 0;
    o.subject = j["subject"].toJsString();
    o.summary = j["summary"].toJsString();
    o.sha256 = j["sha256"].toJsString();
    o.key = j["key"].toJsString();
    o.pid = j["pid"].isNumber() ? static_cast<uint32_t>(j["pid"].asNumber()) : 0;
    o.evidence.clear();
    if (j["evidence"].isArray())
        for (const auto& e : j["evidence"].items()) o.evidence.push_back(e.toJsString());
    return true;
}

MinecraftMonitor::MinecraftMonitor(const SignatureMatcher& matcher, MonitorOptions opts)
    : matcher_(matcher), opts_(std::move(opts)), inspector_(matcher) {
    for (const auto& h : opts_.knownGoodSha256) inspector_.AddKnownGood(h);
}

void MinecraftMonitor::Emit(Observation o, std::vector<Observation>& out) {
    if (reported_.insert(o.key).second) out.push_back(std::move(o));
}

void MinecraftMonitor::ScanJar(const std::string& path, uint32_t pid, std::vector<Observation>& out, size_t& budget,
                               bool& partial) {
    std::error_code ec;
    auto size = fs::file_size(path, ec);
    if (ec) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::LOW;
        o.subject = path;
        o.verdict = "COVERAGE";
        o.summary = "cannot stat: " + ec.message();
        o.key = "gap|" + path + "|stat";
        o.pid = pid;
        Emit(std::move(o), out);
        return;
    }
    auto mtime = fs::last_write_time(path, ec).time_since_epoch().count();
    std::string ck = path + "|" + std::to_string(size) + "|" + std::to_string(mtime);
    auto it = jarCache_.find(ck);
    if (it == jarCache_.end()) {
        if (budget == 0) { partial = true; return; }
        --budget;
        JarReport r = inspector_.InspectFile(path);
        std::vector<Observation> obs;
        Flatten(r, "", pid, r.sha256, obs);
        it = jarCache_.emplace(ck, std::move(obs)).first;
        modIdByCacheKey_[ck] = r.modId;
    }
    if (auto m = modIdByCacheKey_.find(ck); m != modIdByCacheKey_.end() && !m->second.empty()) presentModIds_.insert(m->second);
    for (const auto& o : it->second) { Observation c = o; c.pid = pid; Emit(std::move(c), out); }
}

void MinecraftMonitor::ScanSession(const MinecraftSession& s, const std::vector<forensics::ProcessRecord>& all,
                                   std::vector<Observation>& out) {
    // 1. The launch itself: JVM arguments, other processes on the machine and the mods folder names.
    ScanTarget t;
    t.fileName = "javaw";
    t.jvmArgs = s.jvmArgs;
    for (const auto& p : all) {
        if (p.pid == s.pid) continue;
        t.processes.push_back({Lower(p.name), true});
    }
    std::vector<std::string> modJars;
    bool partial = false;
    std::string modsRoot;
    if (!s.gameDir.empty()) {
        modsRoot = (fs::path(s.gameDir) / "mods").string();
        std::error_code ec;
        fs::path root(modsRoot);
        if (fs::is_directory(root, ec)) {
            for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
                 !ec && it != end; it.increment(ec)) {
                if (it.depth() >= opts_.maxModsDepth) { it.disable_recursion_pending(); }
                if (!it->is_regular_file(ec)) continue;
                std::string name = it->path().filename().string();
                t.modsDir.push_back(name);
                std::string l = Lower(name);
                if (l.size() > 4 && (l.compare(l.size() - 4, 4, ".jar") == 0)) modJars.push_back(it->path().string());
            }
            if (ec) partial = true;
        } else {
            partial = true;
        }
    } else {
        partial = true;
    }

    ScanResult r = matcher_.Scan(t, opts_.policyProfile);
    {
        std::vector<Observation> found;
        AppendScanObservations(r, "ses|" + std::to_string(s.pid), "rule|" + std::to_string(s.pid), s.pid, found);
        for (auto& o : found) Emit(std::move(o), out);
    }

    // 2. Java agents and the mods folder.
    presentModIds_.clear();
    size_t budget = opts_.maxJarsPerPass;
    for (const auto& a : s.javaAgents) {
        std::error_code ec;
        fs::path p(a);
        if (p.is_relative() && !s.gameDir.empty()) p = fs::path(s.gameDir) / p;
        if (fs::exists(p, ec)) ScanJar(p.string(), s.pid, out, budget, partial);
        else {
            Observation o;
            o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
            o.severity = core::Severity::MEDIUM;
            o.subject = a;
            o.verdict = "COVERAGE";
            o.summary = "-javaagent target not found on disk (deleted after launch?)";
            o.key = "gap|agent|" + std::to_string(s.pid) + "|" + a;
            o.pid = s.pid;
            Emit(std::move(o), out);
        }
    }
    for (const auto& j : modJars) ScanJar(j, s.pid, out, budget, partial);

    if (opts_.forensics) {
        auto now = std::chrono::steady_clock::now();
        if (lastForensics_ == std::chrono::steady_clock::time_point{} ||
            now - lastForensics_ >= std::chrono::seconds(opts_.forensicsEverySeconds)) {
            lastForensics_ = now;
            ForensicContext fc;
            fc.gameDir = s.gameDir;
            fc.javaPid = s.pid;
            fc.presentModIds = presentModIds_;
            ForensicsCollector fcol(matcher_, *opts_.forensics, opts_.policyProfile);
            for (auto& o : fcol.Run(fc)) { o.pid = s.pid; Emit(std::move(o), out); }
        }
    }

    if (partial) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::LOW;
        o.subject = modsRoot.empty() ? std::string("gameDir") : modsRoot;
        o.verdict = "COVERAGE";
        o.summary = "mods folder not fully inspected (unreadable, missing gameDir, or over budget); result is not a clean bill";
        o.key = "gap|mods|" + std::to_string(s.pid) + "|" + o.subject;
        o.pid = s.pid;
        Emit(std::move(o), out);
    }
}

std::vector<Observation> MinecraftMonitor::Scan(const std::vector<forensics::ProcessRecord>& processes) {
    std::vector<Observation> out;
    sessions_ = FindMinecraftSessions(processes);
    for (const auto& s : sessions_) ScanSession(s, processes, out);
    return out;
}

std::vector<Observation> MinecraftMonitor::Poll() {
    return Scan(forensics::ProcessAnalyzer::Instance().EnumerateProcesses());
}

core::DetectionEvent MinecraftMonitor::ToEvent(const Observation& o) {
    core::DetectionEvent ev;
    ev.type = o.type;
    ev.severity = o.severity;
    ev.component = "MinecraftMonitor";
    ev.details = o.summary + " | " + o.subject;
    for (size_t i = 0; i < o.evidence.size() && i < 6; ++i) ev.details += " | " + o.evidence[i];
    ev.category = core::DetectionEvent::CategoryFromType(o.type);
    ev.evidence_source = o.subject;
    ev.evidence_hash = o.sha256;
    ev.threat_score = static_cast<uint32_t>(std::max<int64_t>(0, std::min<int64_t>(o.score, 100)));
    ev.confidence = o.verdict == "EVIDENCE" ? core::ConfidenceLevel::HIGH_CONFIDENCE_VIOLATION
                  : o.verdict == "REVIEW"   ? core::ConfidenceLevel::SUSPICION
                                            : core::ConfidenceLevel::OBSERVATION;
    return ev;
}

}  // namespace noescape::minecraft
