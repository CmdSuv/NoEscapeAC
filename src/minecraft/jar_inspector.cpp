#include "noescape/minecraft/jar_inspector.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <unordered_map>
#include <unordered_set>

#include "noescape/minecraft/class_parser.hpp"
#include "noescape/minecraft/json.hpp"
#include "noescape/minecraft/zip_reader.hpp"
#include "noescape/network/crypto_util.hpp"

namespace noescape::minecraft {

namespace {

std::string LowerAscii(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}

bool EndsWith(const std::string& s, const char* suffix) {
    size_t n = std::strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

bool StartsWith(const std::string& s, const char* prefix) {
    size_t n = std::strlen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

std::string BaseName(const std::string& path) {
    size_t p = path.find_last_of("/\\");
    return p == std::string::npos ? path : path.substr(p + 1);
}

std::string Hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
    return s;
}

// Names a class that could not be parsed is still searched for: a class damaged for the parser (and still
// loadable by a lenient JVM) must not be a way to carry these. Mapped to the catalog's api_jvm spelling.
struct Needle { const char* label; const char* bytes; const char* apiRef; };
constexpr Needle kNeedles[] = {
    {"JNativeHook", "org/jnativehook", "org/jnativehook/globalscreen"},
    {"JNativeHook-kwhat", "com/github/kwhat/jnativehook", "com/github/kwhat/jnativehook/globalscreen"},
    {"java.awt.Robot", "java/awt/Robot", "java/awt/robot"},
    {"ClassLoader.defineClass", "defineClass", "java/lang/classloader.defineclass"},
    {"sun.misc.Unsafe", "sun/misc/Unsafe", "sun/misc/unsafe"},
    {"JVMTI/Attach", "com/sun/tools/attach/VirtualMachine", "com/sun/tools/attach/virtualmachine"},
};

bool ContainsBytes(const std::vector<uint8_t>& h, const char* needle) {
    size_t n = std::strlen(needle);
    if (n == 0 || n > h.size()) return false;
    return std::search(h.begin(), h.end(), needle, needle + n) != h.end();
}

// Main section of META-INF/MANIFEST.MF: "Key: value", continuation lines start with one space.
std::vector<std::pair<std::string, std::string>> ParseManifest(const std::vector<uint8_t>& bytes, bool* cut) {
    std::vector<std::pair<std::string, std::string>> out;
    std::string text(bytes.begin(), bytes.end());
    std::vector<std::string> lines;
    size_t i = 0;
    while (i <= text.size()) {
        size_t e = text.find_first_of("\r\n", i);
        if (e == std::string::npos) e = text.size();
        lines.push_back(text.substr(i, e - i));
        if (e >= text.size()) break;
        i = e + 1;
        if (text[e] == '\r' && i < text.size() && text[i] == '\n') ++i;
    }
    std::string key, value;
    bool have = false;
    auto flush = [&]() {
        if (have) out.emplace_back(key, value);
        have = false;
    };
    for (const std::string& l : lines) {
        if (l.empty()) break;  // end of the main section
        if (l[0] == ' ') {
            if (have) value += l.substr(1);
            continue;
        }
        flush();
        size_t c = l.find(": ");
        if (c == std::string::npos) continue;
        key = l.substr(0, c);
        value = l.substr(c + 2);
        have = true;
        if (out.size() >= 128) { if (cut) *cut = true; break; }
    }
    flush();
    return out;
}

std::optional<bool> ParseBool(const std::string& v) {
    std::string l = LowerAscii(v);
    if (l == "true") return true;
    if (l == "false") return false;
    return std::nullopt;
}

// modId = "x" lines of META-INF/mods.toml / neoforge.mods.toml
void ParseTomlModIds(const std::string& text, std::vector<std::string>& ids) {
    size_t pos = 0;
    while ((pos = text.find("modId", pos)) != std::string::npos) {
        size_t p = pos + 5;
        pos = p;
        while (p < text.size() && (text[p] == ' ' || text[p] == '\t')) ++p;
        if (p >= text.size() || text[p] != '=') continue;
        ++p;
        while (p < text.size() && (text[p] == ' ' || text[p] == '\t')) ++p;
        if (p >= text.size() || (text[p] != '"' && text[p] != '\'')) continue;
        char q = text[p++];
        size_t e = text.find(q, p);
        if (e == std::string::npos || e - p > 256) continue;
        std::string id = text.substr(p, e - p);
        if (!id.empty() && std::find(ids.begin(), ids.end(), id) == ids.end() && ids.size() < 16) ids.push_back(id);
    }
}

void CollectAuthors(const Json& j, std::vector<std::string>& authors) {
    if (j.isString()) { if (authors.size() < 32) authors.push_back(j.asString()); return; }
    if (j.isObject()) { CollectAuthors(j["name"], authors); return; }
    if (j.isArray()) for (const Json& a : j.items()) CollectAuthors(a, authors);
}

const char* kVerdictOrder[] = {"CLEAN", "NOTE", "REVIEW", "EVIDENCE"};
int VerdictRank(const std::string& v) {
    for (int i = 0; i < 4; ++i) if (v == kVerdictOrder[i]) return i;
    return 0;
}

} // namespace

std::string JarReport::worstVerdict() const {
    std::string worst = scan.verdict;
    for (const JarReport& n : nested) {
        std::string v = n.worstVerdict();
        if (VerdictRank(v) > VerdictRank(worst)) worst = v;
    }
    return worst;
}

bool JarReport::suspicious() const {
    if (status == Status::Adversarial) return true;
    std::string w = worstVerdict();
    return w == "EVIDENCE" || w == "REVIEW";
}

JarReport JarInspector::InspectFile(const std::string& path) const {
    JarReport r;
    r.path = path;
    r.name = BaseName(path);
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        r.status = JarReport::Status::Unreadable;
        r.failure = "cannot open file";
        r.partial = true;
        return r;
    }
    std::streamoff size = f.tellg();
    if (size < 0 || static_cast<uint64_t>(size) > limits_.maxFileBytes) {
        r.status = JarReport::Status::Adversarial;
        r.failure = "file larger than the inspection limit";
        r.sizeBytes = size < 0 ? 0 : static_cast<uint64_t>(size);
        r.partial = true;
        return r;
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    f.seekg(0);
    if (size > 0 && !f.read(reinterpret_cast<char*>(bytes.data()), size)) {
        r.status = JarReport::Status::Unreadable;
        r.failure = "read error";
        r.partial = true;
        return r;
    }
    Budget budget{limits_.nestedByteBudget, limits_.maxNestedJars};
    return Inspect(path, bytes.data(), bytes.size(), 0, budget);
}

JarReport JarInspector::InspectBytes(const std::string& name, const uint8_t* data, size_t size) const {
    Budget budget{limits_.nestedByteBudget, limits_.maxNestedJars};
    return Inspect(name, data, size, 0, budget);
}

JarReport JarInspector::Inspect(const std::string& path, const uint8_t* data, size_t size, int depth, Budget& budget) const {
    JarReport r;
    r.path = path;
    r.name = BaseName(path);
    r.sizeBytes = size;
    r.sha256 = network::CryptoUtil::Sha256(data, size);
    r.knownGood = knownGood_.count(r.sha256) > 0;
    r.target.fileName = r.name;
    r.target.verified = r.knownGood;
    r.target.fileMagicHex = Hex(data, std::min<size_t>(size, 4));

    ZipArchive zip;
    ZipStatus zs = zip.Open(data, size, limits_.hardMaxEntries);
    if (zs != ZipStatus::Ok) {
        r.status = JarReport::Status::Adversarial;
        r.failure = zs == ZipStatus::TooLarge ? "entry count over the limit (zip bomb guard)" : "not a valid ZIP/JAR archive";
        r.partial = true;
        r.scan = matcher_.Scan(r.target);  // a non-archive can still be judged by name and magic
        return r;
    }
    r.entryCount = zip.entries().size();
    size_t inspectable = std::min(zip.entries().size(), limits_.maxEntries);
    if (inspectable < zip.entries().size()) r.partial = true;

    ScanTarget& t = r.target;
    uint64_t totalUncompressed = 0;
    size_t nameBytes = 0, constantBytes = 0, refCount = 0;
    std::unordered_set<std::string> seenStrings;
    std::unordered_map<std::string, size_t> firstSeen;  // duplicate entry names
    std::vector<std::string> structTokens;
    std::vector<std::string> modIds;
    std::vector<std::string> authors;
    std::vector<uint8_t> buf;
    bool needlesNoted = false;

    auto adversarial = [&](const std::string& why) {
        r.status = JarReport::Status::Adversarial;
        r.failure = why;
        r.partial = true;
    };

    for (size_t idx = 0; idx < inspectable; ++idx) {
        const ZipEntry& e = zip.entries()[idx];
        totalUncompressed += e.size;
        if (totalUncompressed > limits_.maxTotalUncompressed) { adversarial("uncompressed size over the limit (zip bomb guard)"); break; }
        if (e.size > (1u << 20) && e.size / std::max<uint64_t>(e.compressedSize, 1) > limits_.maxCompressionRatio) {
            adversarial("compression ratio over the limit in '" + e.name.substr(0, 200) + "'");
            break;
        }
        if (e.isDirectory()) continue;
        std::string lower = LowerAscii(e.name);
        bool isClass = EndsWith(lower, ".class");

        auto dup = firstSeen.emplace(e.name, idx);
        if (!dup.second) {
            // duplicate names: the JVM and other readers can disagree about which copy wins
            const ZipEntry& first = zip.entries()[dup.first->second];
            t.entries.push_back({first.name, ""});
            t.entries.push_back({e.name, ""});
        }

        if (e.name.size() > 512 || nameBytes + e.name.size() > 512 * 1024 || t.classes.size() + t.resourcePaths.size() >= 8192) {
            r.partial = true;
        } else {
            nameBytes += e.name.size();
            if (!isClass) t.resourcePaths.push_back(e.name);
        }

        // magic of resources (embedded executables, classes hiding as resources)
        if (!isClass && !EndsWith(lower, ".jar") && !EndsWith(lower, ".json") && lower != "meta-inf/manifest.mf" && e.size >= 4) {
            if (zip.Read(e, 4, buf, true) == ZipStatus::Ok && buf.size() >= 4) {
                bool mz = buf[0] == 'M' && buf[1] == 'Z';
                bool cafe = buf[0] == 0xCA && buf[1] == 0xFE && buf[2] == 0xBA && buf[3] == 0xBE;
                if ((mz || cafe) && t.entries.size() < 128) t.entries.push_back({e.name, Hex(buf.data(), 4)});
            } else {
                r.partial = true;
            }
        }

        if (isClass) {
            ++r.classCount;
            ClassSummary cs;
            bool parsed = false;
            if (e.size <= limits_.maxClassBytes && zip.Read(e, limits_.maxClassBytes, buf) == ZipStatus::Ok) {
                cs = ParseClass(buf.data(), buf.size());
                parsed = cs.ok;
            } else {
                buf.clear();
            }
            ScanTarget::ClassInfo ci;
            ci.path = e.name.substr(0, e.name.size() - 6);
            if (parsed) {
                if (structTokens.size() < 4096) structTokens.push_back(e.name + ":v" + std::to_string(cs.major) + ":cp" + std::to_string(cs.cpEntries));
                r.partial |= cs.cut;
                for (const std::string& ref : cs.apiRefs) {
                    if (!matcher_.ApiRefRelevant(ref)) continue;
                    if (refCount >= 2048) { r.partial = true; break; }
                    ci.apiRefs.push_back(ref);
                    ++refCount;
                }
                for (const std::string& s : cs.strings) {
                    if (seenStrings.count(s)) continue;
                    if (constantBytes + s.size() > 256 * 1024 || seenStrings.size() >= 8192) { r.partial = true; break; }
                    seenStrings.insert(s);
                    constantBytes += s.size();
                    t.strings.push_back(s);
                }
            } else {
                ++r.classesUnparsed;
                r.partial = true;
                if (r.unparsedClasses.size() < 8) r.unparsedClasses.push_back(e.name + (e.size > limits_.maxClassBytes ? " (over size limit)" : " (unparseable)"));
                for (const Needle& n : kNeedles) {
                    if (!buf.empty() && ContainsBytes(buf, n.bytes)) {
                        r.apiNeedleHits.push_back(std::string(n.label) + " in " + e.name);
                        t.apiRefs.push_back(n.apiRef);
                        needlesNoted = true;
                    }
                }
            }
            t.classes.push_back(std::move(ci));
            continue;
        }

        if (EndsWith(lower, ".jar")) {
            if (depth >= limits_.maxNestingDepth || budget.jars == 0 || e.size > limits_.maxNestedJarBytes || e.size > budget.bytes) {
                r.partial = true;
                continue;
            }
            --budget.jars;
            budget.bytes -= e.size;
            std::vector<uint8_t> inner;
            if (zip.Read(e, static_cast<size_t>(limits_.maxNestedJarBytes), inner) != ZipStatus::Ok) { r.partial = true; continue; }
            r.nested.push_back(Inspect(r.path + "!/" + e.name, inner.data(), inner.size(), depth + 1, budget));
            r.partial |= r.nested.back().status != JarReport::Status::Ok;
            continue;
        }
        if (EndsWith(lower, ".dll") || EndsWith(lower, ".exe") || EndsWith(lower, ".sys") || EndsWith(lower, ".so") || EndsWith(lower, ".dylib")) {
            if (r.embeddedBinaries.size() < 32) r.embeddedBinaries.push_back(e.name);
            continue;
        }
        if (lower == "meta-inf/manifest.mf") {
            if (zip.Read(e, 1u << 20, buf) != ZipStatus::Ok) { r.partial = true; continue; }
            bool cut = false;
            auto attrs = ParseManifest(buf, &cut);
            r.partial |= cut;
            AgentManifest am;
            for (auto& [k, v] : attrs) {
                std::string kl = LowerAscii(k);
                if (v.size() > 512) { r.partial = true; continue; }
                if (kl == "premain-class") am.premainClass = v;
                else if (kl == "agent-class") am.agentClass = v;
                else if (kl == "launcher-agent-class") am.launcherAgentClass = v;
                else if (kl == "boot-class-path") am.bootClassPath = v;
                else if (kl == "can-redefine-classes") am.canRedefineClasses = ParseBool(v);
                else if (kl == "can-retransform-classes") am.canRetransformClasses = ParseBool(v);
                else if (kl == "can-set-native-method-prefix") am.canSetNativeMethodPrefix = ParseBool(v);
                t.manifest.emplace_back(k, v);
            }
            if (am.any() || am.canRedefineClasses || am.canRetransformClasses || am.canSetNativeMethodPrefix) r.agent = am;
            continue;
        }
        if (StartsWith(lower, "meta-inf/") && (EndsWith(lower, ".sf") || EndsWith(lower, ".rsa") || EndsWith(lower, ".dsa") || EndsWith(lower, ".ec"))) {
            if (r.signatureFiles.size() < 8) r.signatureFiles.push_back(e.name);
            continue;
        }
        if (EndsWith(lower, "mixins.json") || (lower.find("mixin") != std::string::npos && EndsWith(lower, ".json"))) {
            if (r.mixinConfigs.size() < 16) r.mixinConfigs.push_back(e.name);
            continue;
        }
        if (lower == "fabric.mod.json" || lower == "quilt.mod.json" || lower == "mcmod.info") {
            if (e.size >= 65536 || zip.Read(e, 65536, buf) != ZipStatus::Ok) { r.partial = true; continue; }
            Json j;
            if (!Json::Parse(std::string_view(reinterpret_cast<const char*>(buf.data()), buf.size()), j)) { r.partial = true; continue; }
            auto add = [&](const Json& v) { if (v.isString() && !v.asString().empty() && v.asString().size() <= 256 && modIds.size() < 16) modIds.push_back(v.asString()); };
            if (lower == "fabric.mod.json") {
                add(j["id"]);
                if (j["name"].isString()) r.modName = j["name"].asString();
                CollectAuthors(j["authors"], authors);
                CollectAuthors(j["contributors"], authors);
            } else if (lower == "quilt.mod.json") {
                add(j["quilt_loader"]["id"]);
                if (j["metadata"]["name"].isString()) r.modName = j["metadata"]["name"].asString();
                if (j["metadata"]["contributors"].isObject()) for (const auto& m : j["metadata"]["contributors"].members()) authors.push_back(m.first);
            } else {
                const Json& first = j.isArray() && !j.items().empty() ? j.items()[0] : j["modList"].isArray() && !j["modList"].items().empty() ? j["modList"].items()[0] : j;
                add(first["modid"]);
                if (first["name"].isString()) r.modName = first["name"].asString();
                CollectAuthors(first["authorList"], authors);
            }
            continue;
        }
        if (lower == "meta-inf/mods.toml" || lower == "meta-inf/neoforge.mods.toml") {
            if (e.size >= 262144 || zip.Read(e, 262144, buf) != ZipStatus::Ok) { r.partial = true; continue; }
            ParseTomlModIds(std::string(buf.begin(), buf.end()), modIds);
            continue;
        }
    }
    (void)needlesNoted;

    t.modIds = modIds;
    t.authors = authors;
    if (!modIds.empty()) r.modId = modIds.front();

    std::sort(structTokens.begin(), structTokens.end());
    std::string joined;
    for (const auto& s : structTokens) joined += s + "|";
    r.structuralHash = network::CryptoUtil::Sha256(joined);

    r.partial |= r.classesUnparsed > 0;
    r.scan = matcher_.Scan(r.target);
    return r;
}

} // namespace noescape::minecraft
