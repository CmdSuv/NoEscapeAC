#include "noescape/minecraft/session.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>

#include "noescape/forensics/process_analyzer.hpp"

namespace noescape::minecraft {

namespace {

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool StartsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

std::string BaseName(const std::string& p) {
    size_t i = p.find_last_of("/\\");
    return i == std::string::npos ? p : p.substr(i + 1);
}

std::vector<std::string> SplitPathList(const std::string& v) {
    std::vector<std::string> out;
    // ';' on Windows, ':' on POSIX. A drive letter ("C:\x") must not be split on its colon.
    char sep = v.find(';') != std::string::npos ? ';' : ':';
    std::string cur;
    for (size_t i = 0; i < v.size(); ++i) {
        char c = v[i];
        if (c == sep) {
            bool drive = sep == ':' && cur.size() == 1 && std::isalpha(static_cast<unsigned char>(cur[0])) &&
                         i + 1 < v.size() && (v[i + 1] == '\\' || v[i + 1] == '/');
            if (!drive) {
                if (!cur.empty()) out.push_back(cur);
                cur.clear();
                continue;
            }
        }
        cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// JVM options that consume the following argument.
bool TakesValue(const std::string& a) {
    return a == "-cp" || a == "-classpath" || a == "--class-path" || a == "-p" || a == "--module-path" ||
           a == "--add-modules" || a == "--add-opens" || a == "--add-exports" || a == "--add-reads" ||
           a == "--patch-module" || a == "--upgrade-module-path" || a == "--limit-modules" || a == "-jar";
}

bool IsJavaExecutable(const std::string& path) {
    std::string n = Lower(BaseName(path));
    return n == "java" || n == "javaw" || n == "java.exe" || n == "javaw.exe" || StartsWith(n, "java");
}

bool IsHex(const std::string& s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
}

}  // namespace

std::vector<std::string> SplitCommandLine(const std::string& line, bool windowsRules) {
    std::vector<std::string> out;
    std::string cur;
    bool inQuote = false, have = false;
    char quote = 0;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (windowsRules) {
            if (c == '\\') {
                size_t n = 0;
                while (i < line.size() && line[i] == '\\') { ++n; ++i; }
                if (i < line.size() && line[i] == '"') {
                    cur.append(n / 2, '\\');
                    if (n % 2) { cur += '"'; have = true; }
                    else { inQuote = !inQuote; have = true; }
                } else {
                    cur.append(n, '\\');
                    have = true;
                    --i;
                }
                continue;
            }
            if (c == '"') {
                if (inQuote && i + 1 < line.size() && line[i + 1] == '"') { cur += '"'; ++i; }
                else inQuote = !inQuote;
                have = true;
                continue;
            }
            if ((c == ' ' || c == '\t') && !inQuote) {
                if (have) { out.push_back(cur); cur.clear(); have = false; }
                continue;
            }
            cur += c;
            have = true;
        } else {
            if (quote) {
                if (c == quote) quote = 0;
                else if (c == '\\' && quote == '"' && i + 1 < line.size() &&
                         (line[i + 1] == '"' || line[i + 1] == '\\' || line[i + 1] == '$')) cur += line[++i];
                else cur += c;
                continue;
            }
            if (c == '"' || c == '\'') { quote = c; have = true; continue; }
            if (c == '\\' && i + 1 < line.size()) { cur += line[++i]; have = true; continue; }
            if (c == ' ' || c == '\t' || c == '\n') {
                if (have) { out.push_back(cur); cur.clear(); have = false; }
                continue;
            }
            cur += c;
            have = true;
        }
    }
    if (have || inQuote || quote) out.push_back(cur);
    return out;
}

std::string NormalizeUuid(const std::string& in) {
    std::string h;
    for (char c : in) if (c != '-') h += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (h.size() != 32 || !IsHex(h)) return {};
    return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) + "-" + h.substr(20);
}

bool IsMinecraftMainClass(const std::string& m) {
    static const char* kExact[] = {
        "net.minecraft.client.main.Main",
        "net.minecraft.client.Minecraft",
        "net.minecraft.launchwrapper.Launch",
        "net.fabricmc.loader.impl.launch.knot.KnotClient",
        "net.fabricmc.loader.launch.knot.KnotClient",
        "org.quiltmc.loader.impl.launch.knot.KnotClient",
        "cpw.mods.bootstraplauncher.BootstrapLauncher",
        "cpw.mods.modlauncher.Launcher",
        "net.minecraftforge.bootstrap.ForgeBootstrap",
        "net.neoforged.fml.startup.Client",
        "net.neoforged.neoforge.client.loading.ClientModLoader",
        "io.github.zekerzhayard.forgewrapper.installer.Main",
        "org.prismlauncher.EntryPoint",
        "org.multimc.EntryPoint",
        "net.minecraft.client.MinecraftApplet",
        "com.mojang.rubydung.RubyDung",
    };
    for (const char* k : kExact) if (m == k) return true;
    return false;
}

bool ParseMinecraftSession(const std::vector<std::string>& argv, MinecraftSession& out) {
    out = MinecraftSession{};
    if (argv.empty() || !IsJavaExecutable(argv[0])) return false;
    out.javaPath = argv[0];

    size_t i = 1;
    bool jarMode = false;
    for (; i < argv.size(); ++i) {
        const std::string& a = argv[i];
        if (a.empty() || a[0] != '-') break;
        if (TakesValue(a) && i + 1 < argv.size()) {
            const std::string& v = argv[i + 1];
            if (a == "-cp" || a == "-classpath" || a == "--class-path") out.classPath = SplitPathList(v);
            if (a == "-jar") jarMode = true;
            out.jvmArgs.push_back(a);
            out.jvmArgs.push_back(v);
            ++i;
            if (jarMode) { ++i; break; }
            continue;
        }
        // @argfiles hide arguments; remember them so the monitor can report a coverage gap.
        out.jvmArgs.push_back(a);
        if (StartsWith(a, "-javaagent:")) {
            std::string v = a.substr(11);
            size_t eq = v.find('=');
            out.javaAgents.push_back(eq == std::string::npos ? v : v.substr(0, eq));
        } else if (StartsWith(a, "-agentpath:") || StartsWith(a, "-agentlib:")) {
            out.nativeAgents.push_back(a.substr(a.find(':') + 1));
        } else if (StartsWith(a, "-Dminecraft.launcher.brand=")) {
            out.launcher = a.substr(27);
        }
    }
    if (jarMode) return false;  // a runnable jar is not a stock client launch
    if (i >= argv.size()) return false;
    out.mainClass = argv[i++];
    if (!IsMinecraftMainClass(out.mainClass)) return false;

    // Game arguments.
    for (; i < argv.size(); ++i) {
        std::string key = argv[i], val;
        bool inlineVal = false;
        if (StartsWith(key, "--")) {
            size_t eq = key.find('=');
            if (eq != std::string::npos) { val = key.substr(eq + 1); key = key.substr(0, eq); inlineVal = true; }
        } else {
            continue;
        }
        auto takeValue = [&]() -> const std::string& {
            if (!inlineVal && i + 1 < argv.size()) { val = argv[i + 1]; ++i; }
            return val;
        };
        if (key == "--accessToken") { takeValue(); out.hadAccessToken = true; continue; }  // discarded on purpose
        if (key == "--username") out.username = takeValue();
        else if (key == "--uuid") out.uuid = NormalizeUuid(takeValue());
        else if (key == "--gameDir") out.gameDir = takeValue();
        else if (key == "--assetsDir") out.assetsDir = takeValue();
        else if (key == "--version") out.version = takeValue();
        else if (key == "--server") out.serverHost = takeValue();
        else if (key == "--port") out.serverPort = static_cast<uint16_t>(std::strtoul(takeValue().c_str(), nullptr, 10));
        else if (key == "--quickPlayMultiplayer") {
            std::string v = takeValue();
            size_t c = v.rfind(':');
            if (c != std::string::npos && c + 1 < v.size() && v.find(']') == std::string::npos) {
                out.serverHost = v.substr(0, c);
                out.serverPort = static_cast<uint16_t>(std::strtoul(v.c_str() + c + 1, nullptr, 10));
            } else {
                out.serverHost = v;
            }
        }
    }

    const std::string& m = out.mainClass;
    if (m.find("fabricmc") != std::string::npos) out.loader = "fabric";
    else if (m.find("quiltmc") != std::string::npos) out.loader = "quilt";
    else if (m.find("neoforged") != std::string::npos) out.loader = "neoforge";
    else if (m.find("bootstraplauncher") != std::string::npos || m.find("minecraftforge") != std::string::npos ||
             m.find("zekerzhayard") != std::string::npos || m.find("modlauncher") != std::string::npos) out.loader = "forge";
    else if (m == "net.minecraft.launchwrapper.Launch") out.loader = "legacy-forge";
    else if (m == "net.minecraft.client.main.Main") out.loader = "vanilla";
    else out.loader = "unknown";
    if (out.launcher.empty()) {
        if (m.find("prismlauncher") != std::string::npos) out.launcher = "prism";
        else if (m.find("multimc") != std::string::npos) out.launcher = "multimc";
    }
    return true;
}

std::vector<MinecraftSession> FindMinecraftSessions(const std::vector<forensics::ProcessRecord>& procs) {
    std::vector<MinecraftSession> out;
    for (const auto& p : procs) {
        std::vector<std::string> argv = p.argv;
        if (argv.empty()) {
#if defined(_WIN32)
            argv = SplitCommandLine(p.cmdline, true);
#else
            argv = SplitCommandLine(p.cmdline, false);
#endif
        }
        if (argv.empty()) continue;
        if (!IsJavaExecutable(argv[0]) && !IsJavaExecutable(p.name)) continue;
        MinecraftSession s;
        if (!ParseMinecraftSession(argv, s)) continue;
        s.pid = p.pid;
        if (s.javaPath.empty()) s.javaPath = p.path;
        out.push_back(std::move(s));
    }
    return out;
}

}  // namespace noescape::minecraft
