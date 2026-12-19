#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "noescape/minecraft/monitor.hpp"
#include "noescape/minecraft/signature_matcher.hpp"

namespace noescape::minecraft {

struct ClassLoadInfo {
    std::string name;        // internal name; may be empty (JVMTI passes null for some hidden classes)
    uint64_t loaderId{0};    // 0 = bootstrap loader
    bool redefined{false};   // class_being_redefined != null (RedefineClasses / RetransformClasses)
    bool gameStarted{true};  // false while the VM is still starting up (premain agents load here legitimately)
};

// Collects the constant pools of every class the game's JVM loads and scores them with the signature catalog.
// It sees what is actually in memory, so a jar deleted after launch, an encrypted jar or a class defined from a
// byte array is judged the same as a file on disk. JVM-independent: the JVMTI agent feeds it.
class ClassWatcher {
public:
    struct Options {
        size_t maxClassesPerLoader{60000};
        size_t maxClassesTotal{300000};
        size_t rescanGrowth{64};            // rescan a loader once it grew by this many classes...
        std::chrono::seconds rescanAfter{10};  // ...or this long after its last scan, if it grew at all
        size_t maxClassBytes{4u << 20};
        std::string policyProfile;
    };

    explicit ClassWatcher(const SignatureMatcher& matcher) : ClassWatcher(matcher, Options{}) {}
    ClassWatcher(const SignatureMatcher& matcher, Options opts);

    // Thread-safe; cheap (parses the constant pool, copies nothing else).
    void OnClassFile(const ClassLoadInfo& info, const uint8_t* data, size_t size);

    // Scores loaders that changed. `force` ignores the growth/time thresholds. Returns only new observations.
    std::vector<Observation> Evaluate(bool force = false);

    struct Stats {
        uint64_t classesSeen{0}, classesParsed{0}, classesSkipped{0}, parseFailures{0}, redefinitions{0}, scans{0};
    };
    Stats stats() const;

    static bool IsPlatformClass(const std::string& internalName);

private:
    struct Group {
        ScanTarget target;
        size_t scannedClasses{0};
        std::chrono::steady_clock::time_point lastScan{};
        bool everScanned{false};
    };

    const SignatureMatcher& matcher_;
    Options opts_;
    mutable std::mutex mu_;
    std::map<uint64_t, Group> groups_;
    std::vector<std::string> redefined_;  // names of non-platform classes redefined after startup
    size_t redefReportedBucket_{0};
    std::set<std::string> reported_;
    Stats stats_;
    bool capReported_{false};
    size_t total_{0};
};

}  // namespace noescape::minecraft
