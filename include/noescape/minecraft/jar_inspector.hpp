#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "noescape/minecraft/signature_matcher.hpp"

namespace noescape::minecraft {

struct JarLimits {
    uint64_t maxFileBytes{512ull << 20};          // larger files are not read at all
    size_t maxEntries{25000};                     // entries inspected; a larger archive is reported partial
    size_t hardMaxEntries{500000};                // beyond this the archive is rejected as a zip bomb
    uint64_t maxTotalUncompressed{256ull << 20};  // zip-bomb guard
    uint64_t maxCompressionRatio{120};            // applies to entries over 1 MiB
    size_t maxClassBytes{4u << 20};                // larger classes are left unparsed (and reported as such)
    int maxNestingDepth{3};
    uint64_t maxNestedJarBytes{8ull << 20};
    uint32_t maxNestedJars{64};
    uint64_t nestedByteBudget{64ull << 20};       // shared by the whole archive tree
};

struct AgentManifest {
    std::string premainClass, agentClass, launcherAgentClass, bootClassPath;
    std::optional<bool> canRedefineClasses, canRetransformClasses, canSetNativeMethodPrefix;
    bool any() const { return !premainClass.empty() || !agentClass.empty() || !launcherAgentClass.empty() || !bootClassPath.empty(); }
};

struct JarReport {
    enum class Status : uint8_t {
        Ok,
        Unreadable,   // I/O error on this machine
        Adversarial,  // not a valid archive, or past a zip-bomb limit: a signal in itself
    };
    Status status{Status::Ok};
    std::string failure;

    std::string path, name, sha256, structuralHash;
    uint64_t sizeBytes{0};
    size_t entryCount{0}, classCount{0}, classesUnparsed{0};
    std::string modId, modName;
    std::vector<std::string> embeddedBinaries, mixinConfigs, signatureFiles, apiNeedleHits, unparsedClasses;
    std::optional<AgentManifest> agent;
    bool knownGood{false};
    // Inspection was incomplete (a budget cut it, a class could not be parsed...). A partial report must never be
    // read as "clean": the caller reports coverage, not innocence.
    bool partial{false};

    ScanTarget target;  // what was handed to the matcher
    ScanResult scan;
    std::vector<JarReport> nested;  // inner jars, each scored in isolation (weak hits are never pooled across archives)

    // Worst verdict of this jar and everything nested in it.
    std::string worstVerdict() const;
    bool suspicious() const;  // EVIDENCE or REVIEW anywhere, or an adversarial archive
};

class JarInspector {
public:
    JarInspector(const SignatureMatcher& matcher, JarLimits limits = {}) : matcher_(matcher), limits_(limits) {}

    // SHA-256 values of jars known to be genuine (a verified jar skips name/API scoring).
    void AddKnownGood(const std::string& sha256Hex) { knownGood_.insert(sha256Hex); }

    JarReport InspectFile(const std::string& path) const;
    JarReport InspectBytes(const std::string& name, const uint8_t* data, size_t size) const;

private:
    struct Budget {
        uint64_t bytes;
        uint32_t jars;
    };
    JarReport Inspect(const std::string& path, const uint8_t* data, size_t size, int depth, Budget& budget) const;

    const SignatureMatcher& matcher_;
    JarLimits limits_;
    std::set<std::string> knownGood_;
};

} // namespace noescape::minecraft
