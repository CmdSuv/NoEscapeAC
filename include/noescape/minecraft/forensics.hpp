#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "noescape/minecraft/monitor.hpp"
#include "noescape/minecraft/signature_matcher.hpp"

namespace noescape::minecraft {

// Everything the forensic checks need from the operating system. The real implementation is Windows-only; the
// evaluation logic is platform-independent and is tested against a scripted provider. A method returning nullopt
// means "could not look" (no permission, API missing): the collector reports a coverage gap, never "clean".
class ForensicsProvider {
public:
    virtual ~ForensicsProvider() = default;

    virtual bool IsWindows() const = 0;
    virtual int64_t NowEpoch() const = 0;

    enum class ServiceState : uint8_t { Running, Stopped, Missing };
    virtual std::optional<ServiceState> Service(const std::string& name) const = 0;

    struct EventInfo {
        std::string process;  // "ProcessName" data field when the event has one
    };
    // Events with `eventId` in `channel` created within the last `withinDays`.
    virtual std::optional<std::vector<EventInfo>> Events(const std::string& channel, uint32_t eventId, uint32_t withinDays) const = 0;

    struct RegValue {
        std::string name;
        std::vector<uint8_t> data;
    };
    virtual std::optional<std::vector<RegValue>> RegistryValues(const std::string& key) const = 0;   // "HKLM\\..."
    virtual std::optional<std::vector<std::string>> RegistrySubkeys(const std::string& key) const = 0;

    struct FileEntry {
        std::string name;
        int64_t mtime{0};
        uint64_t size{0};
        bool isDir{false};
    };
    virtual std::optional<std::vector<FileEntry>> ListDir(const std::string& path) const = 0;
    virtual std::optional<std::string> ReadFile(const std::string& path, size_t maxBytes) const = 0;

    virtual std::optional<std::vector<std::string>> LoadedDrivers() const = 0;  // base names, e.g. "rtcore64.sys"
    virtual std::optional<int64_t> UsnJournalCreated(const std::string& drive) const = 0;  // epoch seconds

    struct ModuleInfo {
        std::string name;
        bool signedBinary{false};
    };
    virtual std::optional<std::vector<ModuleInfo>> ProcessModules(uint32_t pid) const = 0;
};

// The real provider for this OS (file access works everywhere; services, event logs, the registry, drivers and
// the USN journal need Windows and report "could not look" elsewhere).
std::unique_ptr<ForensicsProvider> CreateSystemForensicsProvider();

struct ForensicContext {
    std::string gameDir;             // .minecraft or the instance's game directory
    std::string launcherDir;         // where launcher_profiles.json lives (default: gameDir)
    std::string prefetchDir{"C:\\Windows\\Prefetch"};
    std::string pcaFile{"C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt"};
    uint32_t javaPid{0};
    std::set<std::string> presentModIds;  // ids of the mods currently in the mods folder (from the jar inspector)
    std::vector<std::string> modsDirFiles;
};

// Evaluates the catalog's forensic_checks. Checks that cannot be evaluated here are reported, not skipped silently.
class ForensicsCollector {
public:
    ForensicsCollector(const SignatureMatcher& matcher, const ForensicsProvider& provider, std::string policyProfile = {})
        : matcher_(matcher), provider_(provider), profile_(std::move(policyProfile)) {}

    std::vector<Observation> Run(const ForensicContext& ctx) const;

    // Check ids this build does not evaluate (reported once as a coverage note).
    static const std::vector<std::string>& NotImplemented();

private:
    const SignatureMatcher& matcher_;
    const ForensicsProvider& provider_;
    std::string profile_;
};

}  // namespace noescape::minecraft
