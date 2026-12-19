#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "noescape/minecraft/json.hpp"

namespace noescape::minecraft {

// Everything the matcher can look at for one artifact (a jar, a process, a launcher profile, ...). All fields
// are optional; collectors fill what they can observe.
struct ScanTarget {
    struct ClassInfo {
        std::string path;                  // slash form, with or without ".class"
        std::vector<std::string> apiRefs;  // 'owner/Class.member' or 'owner/Class'
        std::vector<std::string> strings;
    };
    struct Entry {
        std::string name;
        std::string magicHex;  // first bytes, lowercase hex
    };
    struct Url {
        std::string url;
        std::string source;  // scope label; empty = zone_identifier
    };
    struct Process {
        std::string name;
        bool ranWithin24h{false};
    };
    struct Module {
        std::string name;
        bool signedBinary{false};
    };

    std::string fileName;
    bool verified{false};  // known-good hash: name/API scoring is skipped
    std::vector<std::string> modIds, classPaths, resourcePaths, strings, apiRefs, imports, exports, sections,
        peStrings, jvmArgs, cmdlines, drivers, usbVids, modsDir, authors;
    std::vector<ClassInfo> classes;
    std::vector<Entry> entries;
    std::vector<std::pair<std::string, std::string>> manifest;
    std::vector<Url> urls;
    std::vector<std::string> connections;
    std::vector<Process> processes;
    std::vector<Module> javawModules;
    std::map<std::string, bool> facts;
    std::string signedPublisher;
    std::string fileMagicHex;

    // Reads the JSON form used by the reference test vectors.
    static ScanTarget FromJson(const Json& j);
};

struct Finding {
    std::string kind;  // record | rule | cap | policy | forensic
    std::string id;
    int64_t weight{0};
    std::string sev;
    std::vector<std::string> evidence;
};

struct RuleHit {
    std::string id, sev, status;
    int64_t weight{0};
    std::vector<std::string> evidence;
};

struct ShadowEntry {
    std::string kind, id;
    std::vector<std::string> evidence;
};

struct PolicyEntry {
    std::string id, group, action;
    std::vector<std::string> evidence;
};

struct OriginEntry {
    std::string url, cls;
    std::optional<std::string> rec, scope;
};

struct ScanResult {
    std::string verdict{"CLEAN"};  // EVIDENCE | REVIEW | NOTE | CLEAN
    int64_t score{0};
    std::vector<Finding> findings;
    std::vector<ShadowEntry> shadow;
    std::vector<RuleHit> rules;
    std::vector<PolicyEntry> policy;
    std::vector<std::string> notes;
    std::vector<OriginEntry> origin;
    std::vector<std::string> hits;  // "type:value" of every active record that matched
};

// One entry of the catalog's `forensic_checks` list: what a collector should look at on the machine.
struct ForensicCheck {
    std::string id, kind, target, violation, sev, conf, description;
};

// Text primitives (exposed for collectors and tests).
std::string Canon(std::string_view s);
std::vector<std::string> Tokens(std::string_view s);

// Port of the Craftlime v3 reference matcher (contract: data/minecraft/ENGINE_CONTRACT.md).
class SignatureMatcher {
public:
    SignatureMatcher();
    ~SignatureMatcher();
    SignatureMatcher(SignatureMatcher&&) noexcept;
    SignatureMatcher& operator=(SignatureMatcher&&) noexcept;

    bool LoadJson(std::string_view jsonText, std::string* error = nullptr);
    bool LoadFile(const std::string& path, std::string* error = nullptr);
    bool loaded() const;
    const std::string& version() const;
    size_t recordCount() const;

    // True when `ref` ('owner/Class.member', any case) could hit an api_jvm record. Collectors use it to keep only
    // the references worth handing to Scan() (a modded game loads tens of thousands of unrelated ones).
    bool ApiRefRelevant(std::string_view ref) const;

    // The catalog's forensic_checks (document order). Evaluating them is the collector's job.
    std::vector<ForensicCheck> ForensicChecks() const;

    // `profile` selects a policy profile for restricted mods ("" = none).
    ScanResult Scan(const ScanTarget& target, std::string_view profile = {}) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace noescape::minecraft
