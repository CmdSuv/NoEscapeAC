#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace noescape::forensics { struct ProcessRecord; }

namespace noescape::minecraft {

// Splits a command line the way the platform's runtime would (Windows CommandLineToArgvW rules or POSIX-ish
// quoting). Used when the OS hands us one flat string instead of an argv array.
std::vector<std::string> SplitCommandLine(const std::string& line, bool windowsRules);

// A running Minecraft client, as far as the launch arguments tell. The access token is NEVER stored or
// forwarded: only whether one was present.
struct MinecraftSession {
    uint32_t pid{0};
    std::string javaPath;
    std::string mainClass;
    std::string loader;       // vanilla | fabric | quilt | forge | neoforge | legacy-forge | unknown
    std::string launcher;     // from -Dminecraft.launcher.brand, or a main-class hint
    std::vector<std::string> jvmArgs;   // everything before the main class (access token redacted if present)
    std::vector<std::string> classPath;
    std::string username;     // --username
    std::string uuid;         // normalised 8-4-4-4-12, or empty when absent/invalid
    std::string gameDir, assetsDir, version;
    std::string serverHost;   // --server / --quickPlayMultiplayer, when launched straight into a server
    uint16_t serverPort{0};
    bool hadAccessToken{false};  // observed and discarded
    std::vector<std::string> javaAgents;  // -javaagent:<path>[=opts] paths (options stripped)
    std::vector<std::string> nativeAgents; // -agentpath:/-agentlib: values
};

// Returns true when `mainClass` is a known Minecraft client entry point.
bool IsMinecraftMainClass(const std::string& mainClass);

// Parses a JVM command line. Returns false when it is not a Minecraft client launch.
bool ParseMinecraftSession(const std::vector<std::string>& argv, MinecraftSession& out);

// Enumerates running processes and returns every Minecraft client.
std::vector<MinecraftSession> FindMinecraftSessions(const std::vector<forensics::ProcessRecord>& processes);

// Normalises a Minecraft UUID ("0123abcd..." or dashed) to the dashed lowercase form; empty when invalid.
std::string NormalizeUuid(const std::string& s);

}  // namespace noescape::minecraft
