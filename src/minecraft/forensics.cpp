#include "noescape/minecraft/forensics.hpp"

#include <algorithm>
#include <cctype>
#include <map>

#include "noescape/minecraft/json.hpp"
#include "noescape/minecraft/session.hpp"

namespace noescape::minecraft {

namespace {

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string BaseName(const std::string& p) {
    size_t i = p.find_last_of("/\\");
    return i == std::string::npos ? p : p.substr(i + 1);
}

// "AUTOHOTKEY64.EXE" -> "autohotkey64"
std::string ProcessKey(const std::string& file) {
    std::string n = Lower(BaseName(file));
    if (n.size() > 4 && n.compare(n.size() - 4, 4, ".exe") == 0) n.resize(n.size() - 4);
    return n;
}

core::Severity SevOf(const std::string& s) {
    if (s == "CRITICAL") return core::Severity::CRITICAL;
    if (s == "HIGH") return core::Severity::HIGH;
    if (s == "MEDIUM") return core::Severity::MEDIUM;
    return core::Severity::LOW;
}

constexpr int64_t kDay = 86400;
// Windows FILETIME (100 ns since 1601) -> unix seconds
int64_t FileTimeToEpoch(uint64_t ft) { return static_cast<int64_t>(ft / 10000000ull) - 11644473600ll; }

uint64_t ReadU64(const std::vector<uint8_t>& d) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | d[static_cast<size_t>(i)];
    return v;
}

}  // namespace

const std::vector<std::string>& ForensicsCollector::NotImplemented() {
    static const std::vector<std::string> v = {
        "amcache_shimcache_bam:amcache+shimcache (hive/binary parsing)", "recycle_bin_recent_empty",
        "fabric_processed_orphans"};
    return v;
}

std::vector<Observation> ForensicsCollector::Run(const ForensicContext& ctx) const {
    using P = ForensicsProvider;
    std::vector<Observation> out;
    const int64_t now = provider_.NowEpoch();
    const bool win = provider_.IsWindows();
    ScanTarget target;
    target.fileName = "machine";

    std::map<std::string, ForensicCheck> checks;
    for (auto& c : matcher_.ForensicChecks()) checks[c.id] = c;

    auto finding = [&](const std::string& id, std::vector<std::string> evidence, const std::string& detail = {}) {
        const ForensicCheck* c = checks.count(id) ? &checks[id] : nullptr;
        Observation o;
        o.type = core::DetectionType::MINECRAFT_FORENSIC_ARTIFACT;
        o.severity = c ? SevOf(c->sev) : core::Severity::MEDIUM;
        o.verdict = o.severity <= core::Severity::LOW ? "NOTE" : "REVIEW";
        o.subject = id;
        o.summary = (c ? c->description : id) + (detail.empty() ? "" : " - " + detail);
        o.evidence = std::move(evidence);
        std::string ev;
        for (const auto& e : o.evidence) ev += e + ";";
        o.key = "for|" + id + "|" + std::to_string(std::hash<std::string>{}(ev));
        out.push_back(std::move(o));
    };
    auto gap = [&](const std::string& id, const std::string& why) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::LOW;
        o.verdict = "COVERAGE";
        o.subject = id;
        o.summary = "forensic check could not run: " + why;
        o.key = "gap|for|" + id;
        out.push_back(std::move(o));
    };

    // ---- Windows-only checks -------------------------------------------------------------------------------
    if (win) {
        std::optional<P::ServiceState> sysmain;
        for (const auto& [id, c] : checks) {
            if (c.kind == "service") {
                auto st = provider_.Service(c.target);
                if (id == "svc_sysmain") sysmain = st;
                if (!st) { gap(id, "service state unavailable"); continue; }
                if (*st != P::ServiceState::Running)
                    finding(id, {c.target + (*st == P::ServiceState::Missing ? ": missing" : ": not running")});
            } else if (c.kind == "eventlog") {
                size_t colon = c.target.rfind(':');
                std::string channel = c.target.substr(0, colon);
                uint32_t eid = static_cast<uint32_t>(std::strtoul(c.target.c_str() + colon + 1, nullptr, 10));
                bool nonSystem = c.violation.find("non_system_process") != std::string::npos;
                uint32_t days = c.violation.find("30d") != std::string::npos ? 30 : 7;
                auto ev = provider_.Events(channel, eid, days);
                if (!ev) { gap(id, "event log unreadable (needs administrator?)"); continue; }
                size_t n = 0;
                std::string sample;
                for (const auto& e : *ev) {
                    if (nonSystem) {
                        std::string p = Lower(e.process);
                        if (p.empty() || p.find("\\windows\\system32\\") != std::string::npos || p == "-" ) continue;
                    }
                    if (n++ == 0) sample = e.process;
                }
                if (n) finding(id, {channel + ":" + std::to_string(eid) + " x" + std::to_string(n) + " in " + std::to_string(days) + "d" + (sample.empty() ? "" : " (" + sample + ")")});
            }
        }

        // Defender exclusions that cover the game or its mods
        if (checks.count("defender_exclusion_game_path")) {
            auto vals = provider_.RegistryValues("HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths");
            if (!vals) gap("defender_exclusion_game_path", "registry key unreadable (needs administrator?)");
            else {
                std::string gd = Lower(ctx.gameDir);
                std::vector<std::string> hit;
                for (const auto& v : *vals) {
                    std::string n = Lower(v.name);
                    if (n.find("minecraft") != std::string::npos || n.find("\\mods") != std::string::npos ||
                        (!gd.empty() && gd.rfind(n, 0) == 0 && n.size() > 3))
                        hit.push_back(v.name);
                }
                if (!hit.empty()) finding("defender_exclusion_game_path", hit);
            }
        }

        // Prefetch: stale/empty while SysMain runs, and the names of what ran
        auto pf = provider_.ListDir(ctx.prefetchDir);
        if (!pf) gap("prefetch_missing_or_stale", "Prefetch directory unreadable");
        else {
            int64_t newest = 0;
            size_t files = 0;
            for (const auto& e : *pf) {
                if (e.isDir) continue;
                std::string n = Lower(e.name);
                if (n.size() < 3 || n.compare(n.size() - 3, 3, ".pf") != 0) continue;
                ++files;
                newest = std::max(newest, e.mtime);
                size_t dash = n.rfind('-');
                std::string exe = dash == std::string::npos ? n : n.substr(0, dash);
                ScanTarget::Process pr;
                pr.name = ProcessKey(exe);
                pr.ranWithin24h = now - e.mtime <= kDay;
                target.processes.push_back(std::move(pr));
            }
            if (sysmain && *sysmain == P::ServiceState::Running && (files == 0 || now - newest > 7 * kDay))
                finding("prefetch_missing_or_stale", {files == 0 ? "no .pf files" : "newest .pf is " + std::to_string((now - newest) / kDay) + " days old"});
        }

        // Program Compatibility Assistant launch dictionary (Windows 11 22H2+): "path|timestamp" lines
        if (auto pca = provider_.ReadFile(ctx.pcaFile, 4u << 20)) {
            size_t start = 0;
            while (start < pca->size()) {
                size_t nl = pca->find('\n', start);
                if (nl == std::string::npos) nl = pca->size();
                std::string line = pca->substr(start, nl - start);
                start = nl + 1;
                size_t bar = line.find('|');
                std::string path = bar == std::string::npos ? line : line.substr(0, bar);
                while (!path.empty() && (path.back() == '\r' || path.back() == ' ')) path.pop_back();
                if (path.empty()) continue;
                target.processes.push_back({ProcessKey(path), false});
            }
        }

        // BAM: last execution time per executable, per user
        if (auto sids = provider_.RegistrySubkeys("HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings")) {
            for (const auto& sid : *sids) {
                auto vals = provider_.RegistryValues("HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + sid);
                if (!vals) continue;
                for (const auto& v : *vals) {
                    if (v.data.size() < 8 || v.name.find('\\') == std::string::npos) continue;
                    int64_t t = FileTimeToEpoch(ReadU64(v.data));
                    target.processes.push_back({ProcessKey(v.name), now - t <= kDay});
                }
            }
        }

        if (checks.count("loaded_vulnerable_driver")) {
            if (auto d = provider_.LoadedDrivers()) target.drivers = *d;
            else gap("loaded_vulnerable_driver", "driver list unavailable");
        }
        if (checks.count("usb_microcontroller_history")) {
            if (auto subs = provider_.RegistrySubkeys("HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB")) {
                for (const auto& s : *subs) {
                    std::string l = Lower(s);
                    if (l.rfind("vid_", 0) == 0 && l.size() >= 8) target.usbVids.push_back(l.substr(4, 4));
                }
            } else gap("usb_microcontroller_history", "USB enumeration unavailable");
        }
        if (checks.count("usn_journal_reset")) {
            if (auto created = provider_.UsnJournalCreated("C:")) {
                if (now - *created < 14 * kDay)
                    finding("usn_journal_reset", {"journal created " + std::to_string((now - *created) / kDay) + " days ago"});
            } else gap("usn_journal_reset", "USN journal not readable (needs administrator)");
        }
        if (ctx.javaPid && checks.count("javaw_unknown_module")) {
            if (auto mods = provider_.ProcessModules(ctx.javaPid)) {
                for (const auto& m : *mods) target.javawModules.push_back({m.name, m.signedBinary});
            } else gap("javaw_unknown_module", "cannot enumerate the game's modules");
        }
    }

    // ---- launcher profiles / instance config (any OS) --------------------------------------------------------
    {
        std::string dir = ctx.launcherDir.empty() ? ctx.gameDir : ctx.launcherDir;
        std::vector<std::string> args;
        if (!dir.empty()) {
            if (auto text = provider_.ReadFile(dir + "/launcher_profiles.json", 4u << 20)) {
                Json j;
                if (Json::Parse(*text, j) && j["profiles"].isObject()) {
                    for (const auto& m : j["profiles"].members()) {
                        const Json& ja = m.second["javaArgs"];
                        if (!ja.isString()) continue;
                        for (auto& a : SplitCommandLine(ja.asString(), false)) args.push_back(a);
                    }
                }
            }
        }
        if (!ctx.gameDir.empty()) {
            // Prism/MultiMC keep per-instance JVM arguments next to the game directory
            for (const char* rel : {"/../instance.cfg", "/instance.cfg"}) {
                if (auto cfg = provider_.ReadFile(ctx.gameDir + rel, 1u << 20)) {
                    size_t p = cfg->find("JvmArgs=");
                    if (p != std::string::npos) {
                        size_t e = cfg->find('\n', p);
                        std::string line = cfg->substr(p + 8, e == std::string::npos ? std::string::npos : e - p - 8);
                        while (!line.empty() && (line.back() == '\r')) line.pop_back();
                        for (auto& a : SplitCommandLine(line, false)) args.push_back(a);
                    }
                }
            }
        }
        if (!args.empty()) {
            ScanTarget t;
            t.fileName = "launcher_profile";
            t.jvmArgs = args;
            ScanResult r = matcher_.Scan(t, profile_);
            std::vector<Observation> found;
            AppendScanObservations(r, "for|prof", "for|profrule", 0, found);
            for (auto& o : found) {
                o.summary = "launcher profile: " + o.summary;
                out.push_back(std::move(o));
            }
        }
    }

    // ---- mods the last session loaded but that are gone now ------------------------------------------------------
    if (!ctx.gameDir.empty() && !ctx.presentModIds.empty()) {
        if (auto log = provider_.ReadFile(ctx.gameDir + "/logs/latest.log", 4u << 20)) {
            std::vector<std::string> missing;
            size_t p = log->find("Loading ");
            while (p != std::string::npos && log->compare(p, 8, "Loading ") == 0) {
                size_t eol = log->find('\n', p);
                std::string head = log->substr(p, eol == std::string::npos ? std::string::npos : eol - p);
                if (head.find(" mods:") != std::string::npos) {
                    size_t q = eol;
                    while (q != std::string::npos && q + 1 < log->size()) {
                        size_t ls = q + 1;
                        size_t le = log->find('\n', ls);
                        std::string line = log->substr(ls, le == std::string::npos ? std::string::npos : le - ls);
                        if (line.rfind("\t- ", 0) != 0) {
                            if (line.rfind("\t", 0) == 0) { q = le; continue; }  // nested entries
                            break;
                        }
                        std::string rest = line.substr(3);
                        std::string id = rest.substr(0, rest.find(' '));
                        static const std::set<std::string> builtin = {"java", "minecraft", "fabricloader", "mixinextras", "quilt_loader", "neoforge", "forge", "fml"};
                        if (!builtin.count(id) && !ctx.presentModIds.count(id)) missing.push_back(id);
                        q = le;
                    }
                    break;
                }
                p = log->find("Loading ", p + 1);
            }
            if (!missing.empty()) {
                if (missing.size() > 12) missing.resize(12);
                finding("mc_loaded_vs_present", missing);
            }
        }
    }

    // ---- signature scan over everything collected -----------------------------------------------------------------
    if (!target.processes.empty() || !target.drivers.empty() || !target.usbVids.empty() || !target.javawModules.empty()) {
        ScanResult r = matcher_.Scan(target, profile_);
        std::vector<Observation> found;
        AppendScanObservations(r, "for|rec", "for|rule", 0, found);
        for (auto& o : found) {
            o.summary = "machine forensics: " + o.summary;
            out.push_back(std::move(o));
        }
    }

    if (win) {
        Observation o;
        o.type = core::DetectionType::MINECRAFT_COVERAGE_GAP;
        o.severity = core::Severity::INFO;
        o.verdict = "COVERAGE";
        o.subject = "forensics:not-implemented";
        o.summary = "forensic checks this client does not evaluate yet";
        o.evidence = NotImplemented();
        o.key = "gap|for|not-implemented";
        out.push_back(std::move(o));
    }
    return out;
}

}  // namespace noescape::minecraft
