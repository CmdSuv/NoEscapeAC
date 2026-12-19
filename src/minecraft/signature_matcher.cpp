#include "noescape/minecraft/signature_matcher.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <set>
#include <sstream>
#include <unordered_set>

namespace noescape::minecraft {

namespace {

// ------------------------------------------------------------------ UTF-8 / case helpers

std::u32string Decode(std::string_view s) {
    std::u32string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        uint32_t cp = 0xFFFD;
        size_t len = 1;
        if (c < 0x80) {
            cp = c;
        } else if ((c >> 5) == 0x6 && i + 1 < s.size()) {
            cp = ((c & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            len = 2;
        } else if ((c >> 4) == 0xE && i + 2 < s.size()) {
            cp = ((c & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            len = 3;
        } else if ((c >> 3) == 0x1E && i + 3 < s.size()) {
            cp = ((c & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) | (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            len = 4;
        }
        out.push_back(static_cast<char32_t>(cp));
        i += len;
    }
    return out;
}

void Append(std::string& out, char32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::string Encode(const std::u32string& s) {
    std::string out;
    out.reserve(s.size());
    for (char32_t c : s) Append(out, c);
    return out;
}

// JS length (UTF-16 units) of a UTF-8 string.
size_t Utf16Length(std::string_view s) {
    size_t n = 0;
    for (char32_t c : Decode(s)) n += c >= 0x10000 ? 2 : 1;
    return n;
}

bool IsLower(char32_t c) { return c >= 'a' && c <= 'z'; }
bool IsUpper(char32_t c) { return c >= 'A' && c <= 'Z'; }
bool IsDigit(char32_t c) { return c >= '0' && c <= '9'; }
bool IsAlnum(char32_t c) { return IsLower(c) || IsDigit(c); }

// JS toLowerCase() restricted to what can influence ASCII comparisons: A-Z, Kelvin sign -> k, dotted capital I ->
// i + combining dot above.
void LowerInto(std::u32string& out, char32_t c) {
    if (IsUpper(c)) out.push_back(c + 32);
    else if (c == 0x212A) out.push_back('k');
    else if (c == 0x130) { out.push_back('i'); out.push_back(0x307); }
    else out.push_back(c);
}

std::string Lower(std::string_view s) {
    bool ascii = true;
    for (unsigned char c : s) if (c >= 0x80) { ascii = false; break; }
    if (ascii) {
        std::string r(s);
        for (char& c : r) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        return r;
    }
    std::u32string out;
    for (char32_t c : Decode(s)) LowerInto(out, c);
    return Encode(out);
}

bool StartsWith(std::string_view s, std::string_view p) { return s.size() >= p.size() && s.substr(0, p.size()) == p; }
bool EndsWith(std::string_view s, std::string_view p) { return s.size() >= p.size() && s.substr(s.size() - p.size()) == p; }
bool Contains(std::string_view s, std::string_view p) { return s.find(p) != std::string_view::npos; }

std::string ReplaceAll(std::string s, char from, char to) {
    for (char& c : s) if (c == from) c = to;
    return s;
}

std::vector<std::string> Split(std::string_view s, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        size_t p = s.find(sep, start);
        if (p == std::string_view::npos) { out.emplace_back(s.substr(start)); break; }
        out.emplace_back(s.substr(start, p - start));
        start = p + 1;
    }
    return out;
}

bool IsJsSpace(char32_t c) {
    return c == ' ' || (c >= 9 && c <= 13) || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 ||
           c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000 || c == 0xFEFF;
}

// ------------------------------------------------------------------ text primitives (see ENGINE_CONTRACT §2)

std::string CanonImpl(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char32_t c : Decode(s)) {
        std::u32string low;
        LowerInto(low, c);
        for (char32_t l : low) if (IsAlnum(l)) out.push_back(static_cast<char>(l));
    }
    return out;
}

std::vector<std::string> TokensImpl(std::string_view text) {
    std::u32string s = Decode(text);
    // ([a-z])([A-Z]) -> "$1 $2"
    std::u32string a;
    for (size_t i = 0; i < s.size();) {
        if (i + 1 < s.size() && IsLower(s[i]) && IsUpper(s[i + 1])) { a.push_back(s[i]); a.push_back(' '); a.push_back(s[i + 1]); i += 2; }
        else a.push_back(s[i++]);
    }
    // ([A-Z]+)([A-Z][a-z]) -> "$1 $2": an uppercase run of two or more followed by a lowercase letter splits before
    // its last capital.
    std::u32string b;
    for (size_t i = 0; i < a.size();) {
        if (!IsUpper(a[i])) { b.push_back(a[i++]); continue; }
        size_t j = i;
        while (j < a.size() && IsUpper(a[j])) ++j;
        if (j - i >= 2 && j < a.size() && IsLower(a[j])) {
            b.append(a, i, j - i - 1);
            b.push_back(' ');
            b.push_back(a[j - 1]);
        } else {
            b.append(a, i, j - i);
        }
        i = j;
    }
    // ([A-Za-z])(\d) and (\d)([A-Za-z])
    std::u32string c;
    for (size_t i = 0; i < b.size();) {
        if (i + 1 < b.size() && (IsLower(b[i]) || IsUpper(b[i])) && IsDigit(b[i + 1])) { c.push_back(b[i]); c.push_back(' '); c.push_back(b[i + 1]); i += 2; }
        else c.push_back(b[i++]);
    }
    std::u32string d;
    for (size_t i = 0; i < c.size();) {
        if (i + 1 < c.size() && IsDigit(c[i]) && (IsLower(c[i + 1]) || IsUpper(c[i + 1]))) { d.push_back(c[i]); d.push_back(' '); d.push_back(c[i + 1]); i += 2; }
        else d.push_back(c[i++]);
    }
    std::u32string low;
    for (char32_t ch : d) LowerInto(low, ch);
    std::vector<std::string> out;
    std::string cur;
    for (char32_t ch : low) {
        if (IsAlnum(ch)) cur.push_back(static_cast<char>(ch));
        else if (!cur.empty()) { out.push_back(std::move(cur)); cur.clear(); }
    }
    if (!cur.empty()) out.push_back(std::move(cur));
    return out;
}

// All joins of 1..max consecutive tokens, first-seen order, no duplicates.
std::vector<std::string> Ngrams(std::string_view s, size_t max = 4) {
    std::vector<std::string> t = TokensImpl(s);
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (size_t i = 0; i < t.size(); ++i) {
        std::string acc;
        for (size_t j = i; j < std::min(t.size(), i + max); ++j) {
            acc += t[j];
            if (seen.insert(acc).second) out.push_back(acc);
        }
    }
    return out;
}

struct HostPath {
    std::string host, path;
};

HostPath HostOf(std::string_view url) {
    std::u32string u32 = Decode(url);
    size_t b = 0, e = u32.size();
    while (b < e && IsJsSpace(u32[b])) ++b;
    while (e > b && IsJsSpace(u32[e - 1])) --e;
    std::u32string low;
    for (size_t i = b; i < e; ++i) LowerInto(low, u32[i]);
    std::string u = Encode(low);
    // ^[a-z][a-z0-9+.-]*://
    if (!u.empty() && u[0] >= 'a' && u[0] <= 'z') {
        size_t i = 1;
        while (i < u.size() && ((u[i] >= 'a' && u[i] <= 'z') || (u[i] >= '0' && u[i] <= '9') || u[i] == '+' || u[i] == '.' || u[i] == '-')) ++i;
        if (u.compare(i, 3, "://") == 0) u.erase(0, i + 3);
    }
    // ^[^/@]*@
    {
        size_t i = u.find_first_of("/@");
        if (i != std::string::npos && u[i] == '@') u.erase(0, i + 1);
    }
    size_t slash = u.find('/');
    HostPath r;
    r.host = slash == std::string::npos ? u : u.substr(0, slash);
    r.path = slash == std::string::npos ? std::string() : u.substr(slash);
    // :\d+$
    {
        size_t i = r.host.size();
        while (i > 0 && r.host[i - 1] >= '0' && r.host[i - 1] <= '9') --i;
        if (i < r.host.size() && i > 0 && r.host[i - 1] == ':') r.host.erase(i - 1);
    }
    if (!r.host.empty() && r.host.back() == '.') r.host.pop_back();
    return r;
}

bool PathSegmentMatch(const std::string& p, const std::string& v) {
    size_t i = p.find(v);
    while (i != std::string::npos) {
        if (i == 0) return true;
        char prev = p[i - 1];
        if (prev == '/' || prev == '[' || prev == ';' || prev == '(' || prev == ' ') return true;
        if (prev == 'l') {
            if (i == 1) return true;
            char pp = p[i - 2];
            if (pp == '[' || pp == ';' || pp == '(') return true;
        }
        i = p.find(v, i + 1);
    }
    return false;
}

int64_t JInt(const Json& j, int64_t def = 0) { return j.isNumber() ? static_cast<int64_t>(j.asNumber()) : def; }

std::vector<std::string> StringList(const Json& j) {
    std::vector<std::string> out;
    if (j.isArray()) for (const Json& v : j.items()) out.push_back(v.toJsString());
    return out;
}

bool ListHas(const std::vector<std::string>& l, std::string_view v) {
    return std::find(l.begin(), l.end(), v) != l.end();
}

std::string ClipEvidence(std::string_view s) {
    std::u32string d = Decode(s);
    if (d.size() > 80) d.resize(80);
    return Encode(d);
}

} // namespace

std::string Canon(std::string_view s) { return CanonImpl(s); }
std::vector<std::string> Tokens(std::string_view s) { return TokensImpl(s); }

// ------------------------------------------------------------------ ScanTarget::FromJson

ScanTarget ScanTarget::FromJson(const Json& j) {
    ScanTarget t;
    if (j["fileName"].isString()) t.fileName = j["fileName"].asString();
    t.verified = j["verified"].isBool() && j["verified"].asBool();
    t.modIds = StringList(j["modIds"]);
    t.classPaths = StringList(j["classPaths"]);
    t.resourcePaths = StringList(j["resourcePaths"]);
    t.strings = StringList(j["strings"]);
    t.apiRefs = StringList(j["apiRefs"]);
    t.imports = StringList(j["imports"]);
    t.exports = StringList(j["exports"]);
    t.sections = StringList(j["sections"]);
    t.peStrings = StringList(j["peStrings"]);
    t.jvmArgs = StringList(j["jvmArgs"]);
    t.cmdlines = StringList(j["cmdlines"]);
    t.drivers = StringList(j["drivers"]);
    t.usbVids = StringList(j["usbVids"]);
    t.modsDir = StringList(j["modsDir"]);
    t.authors = StringList(j["authors"]);
    if (j["classes"].isArray()) {
        for (const Json& c : j["classes"].items()) {
            ClassInfo ci;
            ci.path = c["path"].toJsString();
            ci.apiRefs = StringList(c["apiRefs"]);
            ci.strings = StringList(c["strings"]);
            t.classes.push_back(std::move(ci));
        }
    }
    if (j["entries"].isArray()) {
        for (const Json& e : j["entries"].items()) {
            Entry en;
            en.name = e["name"].toJsString();
            if (e["magicHex"].isString()) en.magicHex = e["magicHex"].asString();
            t.entries.push_back(std::move(en));
        }
    }
    if (j["manifest"].isObject()) {
        for (const auto& m : j["manifest"].members()) t.manifest.emplace_back(m.first, m.second.isNull() ? std::string() : m.second.toJsString());
    }
    if (j["urls"].isArray()) {
        for (const Json& u : j["urls"].items()) {
            Url url;
            url.url = u["url"].toJsString();
            if (u["source"].isString()) url.source = u["source"].asString();
            t.urls.push_back(std::move(url));
        }
    }
    if (j["connections"].isArray()) {
        for (const Json& c : j["connections"].items()) t.connections.push_back(c["host"].toJsString());
    }
    if (j["processes"].isArray()) {
        for (const Json& p : j["processes"].items()) {
            Process pr;
            pr.name = p["name"].toJsString();
            const Json& r = p["ranWithin24h"];
            pr.ranWithin24h = r.isBool() ? r.asBool() : (r.isNumber() ? r.asNumber() != 0 : r.isString() && !r.asString().empty());
            t.processes.push_back(std::move(pr));
        }
    }
    if (j["javawModules"].isArray()) {
        for (const Json& m : j["javawModules"].items()) {
            Module mod;
            mod.name = m["name"].toJsString();
            mod.signedBinary = m["signed"].isBool() && m["signed"].asBool();
            t.javawModules.push_back(std::move(mod));
        }
    }
    if (j["facts"].isObject()) {
        for (const auto& m : j["facts"].members()) {
            const Json& v = m.second;
            bool truthy = v.isBool() ? v.asBool() : v.isNumber() ? v.asNumber() != 0 : v.isString() ? !v.asString().empty() : !v.isNull();
            t.facts[m.first] = truthy;
        }
    }
    if (j["signedPublisher"].isString()) t.signedPublisher = j["signedPublisher"].asString();
    if (j["fileMagicHex"].isString()) t.fileMagicHex = j["fileMagicHex"].asString();
    return t;
}

// ------------------------------------------------------------------ matcher

struct SignatureMatcher::Impl {
    struct TypeSpec {
        std::string name, tier, match, weightBy;
        int64_t weight{0};
        std::vector<std::string> scope;
        std::optional<int64_t> minDistinct, cap;
        bool policyDriven{false}, clusterDriven{false};
    };
    struct Record {
        std::string type, value, sev, status, match, group, cluster, canon, lower;
        bool hasMatch{false}, hasScope{false}, corroborated{false};
        std::vector<std::string> scope, tags;
        std::string key;  // type:value
    };
    struct Profile {
        std::vector<std::string> flag, info;
    };

    bool loaded{false};
    std::string version;
    Json db;
    std::vector<std::pair<std::string, TypeSpec>> types;  // document order
    std::unordered_map<std::string, size_t> typeIndex;
    std::map<std::string, int64_t> sevWeights, ruleWeights;
    int64_t policyFlagWeight{0};
    std::vector<std::pair<int64_t, std::string>> verdicts;
    std::vector<Record> records;
    std::unordered_map<std::string, const Record*> byKey;
    std::unordered_map<std::string, std::vector<const Record*>> byType;
    std::vector<std::string> tokTypes;  // types scanned through the n-gram index, document order
    std::unordered_map<std::string, std::unordered_map<std::string, const Record*>> tokIdx;
    std::unordered_map<std::string, std::vector<const Record*>> exactIdx;  // canon -> exact_constant records
    std::vector<std::string> exceptions;
    std::vector<std::string> legitPrefixes, trustedPublishers;
    struct Identity { std::string id; std::vector<std::string> tokens; };
    std::vector<Identity> identity;
    std::map<std::string, Profile> profiles;
    std::vector<Json> rules;
    std::unordered_set<std::string> apiValues;       // every api_jvm value
    std::unordered_set<std::string> apiPlainValues;  // those without '/', matched as '.member' suffixes

    const TypeSpec& spec(const std::string& t) const { return types[typeIndex.at(t)].second; }
    const TypeSpec* specOrNull(const std::string& t) const {
        auto it = typeIndex.find(t);
        return it == typeIndex.end() ? nullptr : &types[it->second].second;
    }

    bool Load(std::string_view text, std::string* error) {
        *this = Impl();
        if (!Json::Parse(text, db, error)) return false;
        if (!db["types"].isObject() || !db["records"].isArray() || !db["scoring"].isObject()) {
            if (error) *error = "not a Craftlime signature catalog";
            return false;
        }
        version = db["meta"]["version"].toJsString();
        if (db["meta"]["version"].isNull()) version.clear();
        for (const auto& m : db["types"].members()) {
            TypeSpec ts;
            ts.name = m.first;
            ts.tier = m.second["tier"].isString() ? m.second["tier"].asString() : "";
            ts.match = m.second["match"].isString() ? m.second["match"].asString() : "";
            ts.weightBy = m.second["weightBy"].isString() ? m.second["weightBy"].asString() : "";
            ts.weight = JInt(m.second["weight"]);
            ts.scope = StringList(m.second["scope"]);
            if (m.second["minDistinct"].isNumber()) ts.minDistinct = JInt(m.second["minDistinct"]);
            if (m.second["cap"].isNumber()) ts.cap = JInt(m.second["cap"]);
            ts.policyDriven = m.second["policyDriven"].isBool() && m.second["policyDriven"].asBool();
            ts.clusterDriven = m.second["clusterDriven"].isBool() && m.second["clusterDriven"].asBool();
            typeIndex[ts.name] = types.size();
            types.emplace_back(ts.name, std::move(ts));
        }
        for (const auto& m : db["scoring"]["severityWeights"].members()) sevWeights[m.first] = JInt(m.second);
        for (const auto& m : db["scoring"]["ruleWeights"].members()) ruleWeights[m.first] = JInt(m.second);
        policyFlagWeight = JInt(db["scoring"]["policyFlagWeight"]);
        for (const Json& v : db["scoring"]["verdicts"].items()) verdicts.emplace_back(JInt(v["min"]), v["name"].toJsString());

        records.reserve(db["records"].items().size());
        for (const Json& r : db["records"].items()) {
            Record rec;
            rec.type = r["type"].toJsString();
            rec.value = r["value"].toJsString();
            rec.sev = r["sev"].isString() ? r["sev"].asString() : "";
            rec.status = r["status"].isString() ? r["status"].asString() : "";
            rec.hasMatch = r["match"].isString();
            if (rec.hasMatch) rec.match = r["match"].asString();
            rec.hasScope = r["scope"].isArray();
            if (rec.hasScope) rec.scope = StringList(r["scope"]);
            rec.group = r["group"].isString() ? r["group"].asString() : "";
            rec.cluster = r["cluster"].isString() ? r["cluster"].asString() : "";
            rec.corroborated = r["corroborated"].isBool() && r["corroborated"].asBool();
            rec.tags = StringList(r["tags"]);
            rec.canon = CanonImpl(rec.value);
            rec.lower = Lower(rec.value);
            rec.key = rec.type + ":" + rec.value;
            if (!typeIndex.count(rec.type)) {
                if (error) *error = "record of unknown type " + rec.type;
                return false;
            }
            records.push_back(std::move(rec));
        }
        for (const Record& r : records) {
            byKey[r.key] = &r;
            byType[r.type].push_back(&r);
        }
        for (const auto& [name, ts] : types) {
            if (ts.match != "token_ngram" && ts.match != "token_exact") continue;
            tokTypes.push_back(name);
            auto& idx = tokIdx[name];
            for (const Record* r : byType[name]) {
                if ((r->hasMatch ? r->match : ts.match) == ts.match) idx[r->canon] = r;
            }
        }
        for (const Record& r : records) {
            if ((r.hasMatch ? r.match : spec(r.type).match) == "exact_constant") exactIdx[r.canon].push_back(&r);
        }
        const Json& lists = db["lists"];
        for (const Json& e : lists["exceptions"].items()) exceptions.push_back(Lower(e["path"].toJsString()));
        legitPrefixes = StringList(lists["legit_prefixes"]);
        trustedPublishers = StringList(lists["trusted_publishers"]);
        for (const Json& e : lists["identity_map"].items()) {
            Identity id;
            id.id = e["id"].toJsString();
            id.tokens = StringList(e["tokens"]);
            identity.push_back(std::move(id));
        }
        for (const auto& m : db["policy"]["profiles"].members()) {
            Profile p;
            p.flag = StringList(m.second["flag"]);
            p.info = StringList(m.second["info"]);
            profiles[m.first] = std::move(p);
        }
        for (const Json& r : db["rules"].items()) rules.push_back(r);
        if (auto it = byType.find("api_jvm"); it != byType.end()) {
            for (const Record* r : it->second) {
                apiValues.insert(r->value);
                if (!Contains(r->value, "/")) apiPlainValues.insert(r->value);
            }
        }
        loaded = true;
        return true;
    }

    bool isActive(const Record& r) const { return r.status.empty() || r.status == "active"; }

    bool scopeOK(const Record& r, const std::string& label) const {
        const std::vector<std::string>& sc = r.hasScope ? r.scope : spec(r.type).scope;
        return ListHas(sc, label) || (label == "class_path" && ListHas(sc, "class_path_prefix"));
    }

    std::string effMatch(const Record& r) const { return r.hasMatch ? r.match : spec(r.type).match; }

    std::string MaskExceptions(std::string_view p) const {
        std::u32string chars = Decode(p);
        std::u32string low;
        for (char32_t c : chars) {
            std::u32string l;
            LowerInto(l, c);
            low.push_back(l[0]);  // first code point only, so indices stay aligned
        }
        for (const std::string& e : exceptions) {
            const std::string forms[2] = {e, ReplaceAll(e, '/', '.')};
            for (const std::string& form : forms) {
                std::u32string f = Decode(form);
                if (f.empty()) continue;
                size_t i = 0;
                while (i + f.size() <= low.size()) {
                    if (low.compare(i, f.size(), f) == 0) {
                        chars.erase(i, f.size());
                        low.erase(i, f.size());
                    } else {
                        ++i;
                    }
                }
            }
        }
        return Encode(chars);
    }

    // ------------------------------------------------------------------ scan state
    struct Hit {
        const Record* rec;
        std::vector<std::string> evidence;
    };
    struct Hits {
        std::vector<Hit> list;
        std::unordered_map<std::string, size_t> index;
        void add(const Record* rec, const std::string& label, const std::string& text) {
            auto it = index.find(rec->key);
            size_t at;
            if (it == index.end()) {
                at = list.size();
                index[rec->key] = at;
                list.push_back({rec, {}});
            } else {
                at = it->second;
            }
            if (list[at].evidence.size() < 3) list[at].evidence.push_back(label + "=" + ClipEvidence(text));
        }
    };
    struct Input {
        std::string label, text;
        bool mask;
    };
    struct ExemptDropped {
        const Record* rec;
        std::string path;
    };
    struct RuleCtx {
        const std::set<std::string>* keys;
        std::set<std::string> types, tags;
        const std::map<std::string, bool>* facts;
        const std::map<std::string, std::vector<const Hit*>>* clusters;
        const std::vector<ExemptDropped>* exemptDropped;
    };

    bool IdentityOK(const ScanTarget& t) const {
        if (t.verified) return true;
        std::string joined;
        for (const auto& s : t.classPaths) joined += s + " ";
        for (const auto& c : t.classes) joined += c.path + " ";
        for (const auto& m : t.manifest) joined += m.second + " ";
        for (const auto& a : t.authors) joined += a + " ";
        std::string corpus = CanonImpl(joined);
        for (const std::string& m : t.modIds) {
            std::string cm = CanonImpl(m);
            for (const Identity& idn : identity) {
                if (CanonImpl(idn.id) != cm) continue;
                for (const std::string& tok : idn.tokens) {
                    if (Contains(corpus, CanonImpl(tok))) return true;
                }
                break;  // Array.find returns the first match only
            }
        }
        return false;
    }

    bool RefTrue(const std::string& ref, const RuleCtx& ctx) const {
        size_t i = ref.find(':');
        std::string kind = ref.substr(0, i), rest = ref.substr(i + 1);
        if (kind == "rec") return ctx.keys->count(rest) > 0;
        if (kind == "type") return ctx.types.count(rest) > 0;
        if (kind == "tag") return ctx.tags.count(rest) > 0;
        if (kind == "fact") {
            auto it = ctx.facts->find(rest);
            return it != ctx.facts->end() && it->second;
        }
        if (kind == "cluster") {
            auto it = ctx.clusters->find(rest);
            return it != ctx.clusters->end() && !it->second.empty();
        }
        return false;
    }

    static bool RegexTraversal(const std::string& n) {
        // (^|\/)\.\.(\/|$)
        for (size_t i = 0; i + 1 < n.size(); ++i) {
            if (n[i] == '.' && n[i + 1] == '.' && (i == 0 || n[i - 1] == '/') && (i + 2 == n.size() || n[i + 2] == '/')) return true;
        }
        return false;
    }

    std::optional<std::vector<std::string>> EvalRule(const Json& rule, const RuleCtx& ctx, const ScanTarget& t) const {
        std::vector<std::string> classPaths;
        for (const auto& c : t.classPaths) classPaths.push_back(ReplaceAll(Lower(c), '\\', '/'));
        for (const auto& c : t.classes) classPaths.push_back(ReplaceAll(Lower(c.path), '\\', '/'));
        struct E { std::string name, magic; };
        std::vector<E> entries;
        for (const auto& e : t.entries) entries.push_back({ReplaceAll(e.name, '\\', '/'), Lower(e.magicHex)});
        std::vector<std::string> entryNames;
        for (const auto& e : entries) entryNames.push_back(e.name);
        for (const auto& r : t.resourcePaths) entryNames.push_back(r);
        for (const auto& c : classPaths) entryNames.push_back(c + ".class");
        const Json& a = rule["args"];
        const std::string check = rule["check"].toJsString();

        if (check == "refs_all") {
            std::vector<std::string> sat;
            for (const Json& clause : rule["all"].items()) {
                const std::string* ok = nullptr;
                std::string found;
                for (const Json& ref : clause.items()) {
                    if (RefTrue(ref.toJsString(), ctx)) { found = ref.toJsString(); ok = &found; break; }
                }
                if (!ok) return std::nullopt;
                sat.push_back(*ok);
            }
            return sat;
        }
        if (check == "cluster_min") {
            size_t n = 0;
            auto it = ctx.clusters->find(a["cluster"].toJsString());
            if (it != ctx.clusters->end()) {
                for (const Hit* h : it->second) if (ctx.keys->count(h->rec->key)) ++n;
            }
            if (static_cast<int64_t>(n) >= JInt(a["min"])) return std::vector<std::string>{a["cluster"].toJsString() + ":" + std::to_string(n)};
            return std::nullopt;
        }
        if (check == "identity_mismatch_and_tier") {
            std::string joined;
            for (const auto& c : classPaths) joined += c + " ";
            for (const auto& m : t.manifest) joined += m.second + " ";
            for (const auto& au : t.authors) joined += au + " ";
            std::string corpus = CanonImpl(joined);
            std::vector<std::string> tiers = StringList(a["tiers"]);
            bool tierHit = false;
            for (const std::string& k : *ctx.keys) {
                const TypeSpec* ts = specOrNull(k.substr(0, k.find(':')));
                if (ts && ListHas(tiers, ts->tier)) { tierHit = true; break; }
            }
            if (!tierHit) return std::nullopt;
            for (const std::string& m : t.modIds) {
                std::string cm = CanonImpl(m);
                const Identity* idn = nullptr;
                for (const Identity& i : identity) if (CanonImpl(i.id) == cm) { idn = &i; break; }
                if (!idn) continue;
                bool any = false;
                for (const std::string& tok : idn->tokens) if (Contains(corpus, CanonImpl(tok))) { any = true; break; }
                if (!any) return std::vector<std::string>{"claims " + idn->id + " but none of its identity tokens present"};
            }
            return std::nullopt;
        }
        if (check == "exempt_api_misuse") {
            auto rank = [](const std::string& s) { return s == "LOW" ? 1 : s == "MEDIUM" ? 2 : s == "HIGH" ? 3 : s == "CRITICAL" ? 4 : 0; };
            int min = rank(a["minSev"].toJsString());
            std::vector<std::string> out;
            for (const ExemptDropped& x : *ctx.exemptDropped) {
                if (rank(x.rec->sev) >= min && out.size() < 3) out.push_back(x.rec->value + " @" + x.path);
            }
            if (out.empty()) return std::nullopt;
            return out;
        }
        if (check == "class_under_prefix") {
            std::string prefix = a["prefix"].toJsString();
            for (const auto& n : entryNames) {
                std::string l = Lower(n);
                if (StartsWith(l, prefix) && EndsWith(l, ".class")) return std::vector<std::string>{n};
            }
            return std::nullopt;
        }
        if (check == "resource_magic") {
            std::string magic = a["magicHex"].toJsString();
            std::vector<std::string> excl = StringList(a["excludeExt"]);
            for (const E& e : entries) {
                if (!StartsWith(e.magic, magic)) continue;
                std::string ln = Lower(e.name);
                bool ex = false;
                for (const auto& x : excl) if (EndsWith(ln, x)) { ex = true; break; }
                if (!ex) return std::vector<std::string>{e.name};
            }
            return std::nullopt;
        }
        if (check == "manifest_attr_any") {
            std::vector<std::string> ks;
            for (const auto& m : t.manifest) ks.push_back(Lower(m.first));
            for (const std::string& attr : StringList(a["attrs"])) {
                if (ListHas(ks, attr)) return std::vector<std::string>{attr};
            }
            return std::nullopt;
        }
        if (check == "nested_jar_outside") {
            std::vector<std::string> allowed = StringList(a["allowedPrefixes"]);
            for (const auto& n : entryNames) {
                std::string l = Lower(n);
                if (!EndsWith(l, ".jar")) continue;
                bool ok = false;
                for (const auto& p : allowed) if (StartsWith(l, p)) { ok = true; break; }
                if (!ok) return std::vector<std::string>{n};
            }
            return std::nullopt;
        }
        if (check == "embedded_binary") {
            std::vector<std::string> ext = StringList(a["ext"]);
            for (const auto& n : entryNames) {
                std::string l = Lower(n);
                for (const auto& x : ext) if (EndsWith(l, x)) return std::vector<std::string>{n};
            }
            return std::nullopt;
        }
        if (check == "path_traversal") {
            for (const auto& n : entryNames) {
                bool drive = n.size() >= 2 && ((n[0] >= 'a' && n[0] <= 'z') || (n[0] >= 'A' && n[0] <= 'Z')) && n[1] == ':';
                if (RegexTraversal(n) || (!n.empty() && n[0] == '/') || drive || Contains(n, "\\")) return std::vector<std::string>{n};
            }
            return std::nullopt;
        }
        if (check == "duplicate_entries") {
            std::set<std::string> seen;
            for (const auto& e : t.entries) {
                if (!seen.insert(e.name).second) return std::vector<std::string>{e.name};
            }
            return std::nullopt;
        }
        if (check == "file_magic_mismatch") {
            static const std::map<std::string, std::vector<std::string>> MAG = {
                {".jar", {"504b0304", "504b0506"}}, {".zip", {"504b0304", "504b0506"}}, {".png", {"89504e47"}},
                {".dll", {"4d5a"}}, {".exe", {"4d5a"}}, {".class", {"cafebabe"}}, {".jpg", {"ffd8ff"}}};
            std::vector<E> files = entries;
            if (!t.fileName.empty()) files.push_back({t.fileName, Lower(t.fileMagicHex)});
            for (const E& f : files) {
                // /\.[a-z0-9]+$/i
                size_t end = f.name.size(), i = end;
                while (i > 0 && std::isalnum(static_cast<unsigned char>(f.name[i - 1])) && static_cast<unsigned char>(f.name[i - 1]) < 0x80) --i;
                if (i == end || i == 0 || f.name[i - 1] != '.') continue;
                std::string ext = Lower(f.name.substr(i - 1));
                auto it = MAG.find(ext);
                if (it == MAG.end() || f.magic.empty()) continue;
                bool ok = false;
                for (const auto& m : it->second) if (StartsWith(f.magic, m)) { ok = true; break; }
                if (!ok) return std::vector<std::string>{f.name + " (" + ext + " but " + f.magic.substr(0, 8) + ")"};
            }
            return std::nullopt;
        }
        if (check == "mods_folder_nonjar") {
            std::vector<std::string> allowed = StringList(a["allowedExt"]);
            for (const auto& n : t.modsDir) {
                std::string l = Lower(n);
                bool ok = false;
                for (const auto& x : allowed) if (EndsWith(l, x)) { ok = true; break; }
                if (!ok) return std::vector<std::string>{n};
            }
            return std::nullopt;
        }
        if (check == "path_category_count") {
            std::vector<std::string> parents = StringList(a["parents"]), children = StringList(a["children"]);
            std::set<std::string> cats;
            std::vector<std::string> all = classPaths;
            for (const auto& n : entryNames) all.push_back(Lower(n));
            for (const auto& p : all) {
                std::vector<std::string> seg = Split(p, '/');
                for (size_t i = 0; i + 1 < seg.size(); ++i) {
                    if (ListHas(parents, seg[i]) && ListHas(children, seg[i + 1])) cats.insert(seg[i + 1]);
                }
            }
            if (static_cast<int64_t>(cats.size()) < JInt(a["min"])) return std::nullopt;
            std::string joined;
            for (const auto& c : cats) joined += (joined.empty() ? "" : ",") + c;
            return std::vector<std::string>{joined};
        }
        if (check == "class_name_cluster") {
            std::vector<std::string> names = StringList(a["names"]);
            std::set<std::string> found;
            for (const auto& p : classPaths) {
                std::string base = p.substr(p.rfind('/') == std::string::npos ? 0 : p.rfind('/') + 1);
                size_t d = base.find('$');
                if (d != std::string::npos) base.erase(d);
                std::string c = CanonImpl(base);
                if (ListHas(names, c)) found.insert(c);
            }
            if (static_cast<int64_t>(found.size()) < JInt(a["min"])) return std::nullopt;
            std::string joined;
            for (const auto& c : found) joined += (joined.empty() ? "" : ",") + c;
            return std::vector<std::string>{joined};
        }
        return std::nullopt;  // unknown check: never fires
    }

    ScanResult Scan(const ScanTarget& tIn, std::string_view profileName) const {
        ScanTarget t = tIn;  // facts are mutated while scanning
        ScanResult out;
        if (t.verified) {
            out.notes.push_back("verified known-good hash: name/API scoring skipped");
            return out;
        }
        Hits hits;

        // ---- gather name inputs
        std::vector<Input> inputs;
        auto add = [&](const char* label, const std::string& text, bool mask = false) {
            if (!text.empty()) inputs.push_back({label, text, mask});
        };
        auto stripClass = [](std::string s) {
            if (s.size() >= 6 && Lower(s.substr(s.size() - 6)) == ".class") s.erase(s.size() - 6);
            return s;
        };
        auto isMixinJson = [](const std::string& r) {
            std::string l = Lower(r);
            return EndsWith(l, "mixin.json") || EndsWith(l, "mixins.json");
        };
        if (!t.fileName.empty()) { add("jar_name", t.fileName); add("file_name", t.fileName); }
        for (const auto& m : t.modIds) add("mod_id", m);
        for (const auto& c : t.classPaths) add("class_path", stripClass(c), true);
        for (const auto& c : t.classes) add("class_path", stripClass(c.path), true);
        for (const auto& r : t.resourcePaths) { add("resource_path", r, true); if (isMixinJson(r)) add("mixin_config", r); }
        for (const auto& e : t.entries) if (!EndsWith(Lower(e.name), ".class")) add("resource_path", e.name, true);
        for (const auto& s : t.strings) add("string_constant", s, true);
        for (const auto& c : t.classes) for (const auto& s : c.strings) add("string_constant", s, true);
        for (const auto& m : t.manifest) add("manifest", m.second);
        for (const auto& p : t.processes) add("process_name", p.name);
        for (const auto& s : t.peStrings) add("string_constant", s);

        std::vector<std::string> embeddedUrls;  // from string constants
        auto legitClass = [&](const std::string& path) {
            std::string l = Lower(path);
            for (const auto& p : legitPrefixes) if (StartsWith(l, p)) return true;
            return false;
        };

        for (const Input& inp : inputs) {
            const std::string& raw = inp.text;
            std::string text = inp.mask ? MaskExceptions(raw) : raw;
            if (text.empty()) continue;
            std::string lower = Lower(text);
            std::vector<std::string> grams = Ngrams(text);
            std::vector<std::pair<std::string, std::vector<const Record*>>> matchedByType;
            for (const std::string& type : tokTypes) {
                const auto& idx = tokIdx.at(type);
                for (const std::string& g : grams) {
                    auto it = idx.find(g);
                    if (it == idx.end() || !scopeOK(*it->second, inp.label)) continue;
                    auto slot = std::find_if(matchedByType.begin(), matchedByType.end(), [&](const auto& p) { return p.first == type; });
                    if (slot == matchedByType.end()) { matchedByType.emplace_back(type, std::vector<const Record*>{}); slot = matchedByType.end() - 1; }
                    slot->second.push_back(it->second);
                }
            }
            for (const auto& [type, list] : matchedByType) {
                for (const Record* r : list) {
                    bool dominated = false;
                    for (const Record* o : list) {
                        if (o != r && o->canon.size() > r->canon.size() && Contains(o->canon, r->canon)) { dominated = true; break; }
                    }
                    if (!dominated) hits.add(r, inp.label, raw);
                }
            }
            // exact_constant types: whole constant, at most 64 UTF-16 units
            if (Utf16Length(inp.text) <= 64) {
                auto it = exactIdx.find(CanonImpl(inp.text));
                if (it != exactIdx.end()) {
                    for (const Record* r : it->second) if (scopeOK(*r, inp.label)) hits.add(r, inp.label, raw);
                }
            }
            // path_segment (client_path, obfuscator paths)
            if (inp.label == "class_path" || inp.label == "resource_path" || inp.label == "string_constant") {
                std::string slashForm = ReplaceAll(lower, '\\', '/');
                std::string dotted = ReplaceAll(slashForm, '.', '/');
                for (const char* type : {"client_path", "obfuscator_marker"}) {
                    auto bt = byType.find(type);
                    if (bt == byType.end()) continue;
                    for (const Record* r : bt->second) {
                        if (effMatch(*r) != "path_segment") continue;
                        if (!scopeOK(*r, inp.label) && std::string(type) != "client_path") continue;
                        if (PathSegmentMatch(slashForm, r->value) || PathSegmentMatch(dotted, r->value)) hits.add(r, inp.label, raw);
                    }
                }
            }
            if (inp.label == "resource_path") {
                auto bt = byType.find("resourcepack_shader");
                if (bt != byType.end()) {
                    std::string slashForm = ReplaceAll(lower, '\\', '/');
                    for (const Record* r : bt->second) if (StartsWith(slashForm, r->value)) hits.add(r, inp.label, raw);
                }
            }
            if (inp.label == "string_constant") {
                for (const char* type : {"malware_marker", "anti_forensic_cmd", "dotnet_obfuscator"}) {
                    auto bt = byType.find(type);
                    if (bt == byType.end()) continue;
                    for (const Record* r : bt->second) if (Contains(lower, r->value)) hits.add(r, inp.label, raw);
                }
                auto bt = byType.find("api_native");
                if (bt != byType.end()) {
                    for (const Record* r : bt->second) if (r->match == "literal_ci" && Contains(lower, r->value)) hits.add(r, inp.label, raw);
                }
                // https?://[^\s"'<>)]+ (case-insensitive), leftmost non-overlapping
                std::u32string u = Decode(raw);
                size_t i = 0;
                while (i + 7 < u.size() + 1) {
                    auto lc = [&](size_t k) -> char32_t { return k < u.size() ? (IsUpper(u[k]) ? u[k] + 32 : u[k]) : 0; };
                    if (lc(i) == 'h' && lc(i + 1) == 't' && lc(i + 2) == 't' && lc(i + 3) == 'p') {
                        size_t k = i + 4;
                        if (lc(k) == 's') ++k;
                        if (lc(k) == ':' && lc(k + 1) == '/' && lc(k + 2) == '/') {
                            size_t b = k + 3, e = b;
                            while (e < u.size() && !IsJsSpace(u[e]) && u[e] != '"' && u[e] != '\'' && u[e] != '<' && u[e] != '>' && u[e] != ')') ++e;
                            if (e > b) {
                                embeddedUrls.push_back(Encode(u.substr(i, e - i)));
                                i = e;
                                continue;
                            }
                        }
                    }
                    ++i;
                }
            }
        }

        // ---- JVM API refs
        bool idOK = IdentityOK(t);
        std::vector<ExemptDropped> exemptDropped;
        struct ApiSource { std::string ref, from; bool legit; };
        std::vector<ApiSource> apiSources;
        for (const auto& a : t.apiRefs) apiSources.push_back({a, "", false});
        for (const auto& c : t.classes) {
            bool legit = legitClass(c.path);
            if (legit && idOK) continue;
            for (const auto& a : c.apiRefs) apiSources.push_back({a, c.path, legit});
        }
        auto apiIt = byType.find("api_jvm");
        for (const ApiSource& src : apiSources) {
            if (apiIt == byType.end()) break;
            std::string rl = Lower(src.ref);
            for (const Record* r : apiIt->second) {
                const std::string& v = r->value;
                bool ok = rl == v || StartsWith(rl, v + ".") || (!Contains(v, "/") && (EndsWith(rl, "." + v) || rl == v));
                if (!ok) continue;
                hits.add(r, "api", src.ref + (src.from.empty() ? "" : " @" + src.from));
                if (src.legit && isActive(*r)) exemptDropped.push_back({r, src.from});
            }
        }
        // ---- native symbols
        bool trustedPub = false;
        {
            std::string sp = Lower(t.signedPublisher);
            for (const auto& p : trustedPublishers) if (Contains(sp, p)) { trustedPub = true; break; }
        }
        if (trustedPub) out.notes.push_back("signed by allowlisted publisher: native symbol check skipped");
        {
            std::vector<std::string> syms;
            if (!trustedPub) { syms = t.imports; syms.insert(syms.end(), t.exports.begin(), t.exports.end()); }
            auto nat = byType.find("api_native");
            for (const std::string& s : syms) {
                if (nat == byType.end()) break;
                std::string sl = Lower(s);
                if (StartsWith(sl, "__imp_")) sl.erase(0, 6);
                if (!sl.empty() && sl[0] == '_') sl.erase(0, 1);
                {
                    size_t i = sl.size();
                    while (i > 0 && sl[i - 1] >= '0' && sl[i - 1] <= '9') --i;
                    if (i < sl.size() && i > 0 && sl[i - 1] == '@') sl.erase(i - 1);
                }
                for (const Record* r : nat->second) {
                    if (r->match == "literal_ci") { if (Contains(sl, r->value)) hits.add(r, "symbol", s); continue; }
                    if (sl == r->value || sl == r->value + "a" || sl == r->value + "w") hits.add(r, "symbol", s);
                }
            }
        }
        // ---- manifest attributes
        if (auto bt = byType.find("manifest_attr"); bt != byType.end()) {
            for (const auto& m : t.manifest) {
                std::string kl = Lower(m.first);
                for (const Record* r : bt->second) if (kl == r->value) hits.add(r, "manifest", m.first);
            }
        }
        // ---- JVM args: longest prefix wins per argument
        {
            std::vector<std::string> args = t.jvmArgs;
            for (const auto& c : t.cmdlines) {
                // c.split(/\s+(?=-)/)
                std::u32string u = Decode(c);
                std::u32string cur;
                size_t i = 0;
                while (i < u.size()) {
                    if (IsJsSpace(u[i])) {
                        size_t j = i;
                        while (j < u.size() && IsJsSpace(u[j])) ++j;
                        if (j < u.size() && u[j] == '-') { args.push_back(Encode(cur)); cur.clear(); i = j; continue; }
                    }
                    cur.push_back(u[i++]);
                }
                args.push_back(Encode(cur));
            }
            if (auto bt = byType.find("jvm_arg"); bt != byType.end()) {
                for (const std::string& a : args) {
                    std::u32string u = Decode(a);
                    size_t b = 0, e = u.size();
                    while (b < e && IsJsSpace(u[b])) ++b;
                    while (e > b && IsJsSpace(u[e - 1])) --e;
                    std::string al = Lower(Encode(u.substr(b, e - b)));
                    const Record* best = nullptr;
                    for (const Record* r : bt->second) {
                        if (StartsWith(al, r->value) && (!best || r->value.size() > best->value.size())) best = r;
                    }
                    if (best) hits.add(best, "jvm_arg", a);
                }
            }
            for (const auto& c : t.cmdlines) {
                std::string cl = Lower(c);
                for (const char* type : {"anti_forensic_cmd", "malware_marker"}) {
                    if (auto bt = byType.find(type); bt != byType.end()) {
                        for (const Record* r : bt->second) if (Contains(cl, r->value)) hits.add(r, "cmdline", c);
                    }
                }
            }
        }
        // ---- process names (exact, extension stripped)
        for (const auto& p : t.processes) {
            std::string n = Lower(p.name);
            for (const char* ext : {".exe", ".com", ".bat", ".cmd"}) {
                if (EndsWith(n, ext)) { n.erase(n.size() - std::string(ext).size()); break; }
            }
            for (const char* type : {"macro_process", "hardware_app"}) {
                auto it = byKey.find(std::string(type) + ":" + n);
                if (it != byKey.end()) hits.add(it->second, "process_name", p.name);
            }
            if (p.ranWithin24h) t.facts["ran_within_24h"] = true;
        }
        // ---- PE sections, drivers, USB, modules
        for (const auto& s : t.sections) if (auto it = byKey.find("pe_section:" + Lower(s)); it != byKey.end()) hits.add(it->second, "section", s);
        for (const auto& d : t.drivers) if (auto it = byKey.find("vulnerable_driver:" + Lower(d)); it != byKey.end()) hits.add(it->second, "driver", d);
        for (const auto& v : t.usbVids) if (auto it = byKey.find("usb_vid:" + Lower(v)); it != byKey.end()) hits.add(it->second, "usb", v);
        {
            std::unordered_set<std::string> allow;
            for (const char* type : {"javaw_expected_module", "javaw_benign_injected_module"}) {
                if (auto bt = byType.find(type); bt != byType.end()) for (const Record* r : bt->second) allow.insert(r->value);
            }
            for (const auto& m : t.javawModules) {
                std::string n = Lower(m.name);
                if (auto it = byKey.find("javaw_agent_module:" + n); it != byKey.end()) { hits.add(it->second, "javaw_module", m.name); continue; }
                if (!allow.count(n) && !m.signedBinary) {
                    Finding f;
                    f.kind = "forensic"; f.id = "javaw_unknown_module"; f.weight = sevWeights.at("HIGH"); f.sev = "HIGH"; f.evidence = {m.name};
                    out.findings.push_back(std::move(f));
                }
            }
        }

        // ---- origins / domains
        auto hostMatches = [&](const Record& r, const HostPath& h) {
            const std::string& v = r.lower;
            if (r.match == "label_prefix") {
                std::string name = v;
                if (!name.empty() && name.back() == '.') name.pop_back();
                std::vector<std::string> labels = Split(h.host, '.');
                if (labels.size() < 2) return false;
                for (size_t i = 0; i + 1 < labels.size(); ++i) if (labels[i] == name) return true;
                return false;
            }
            size_t slash = v.find('/');
            std::string vh = slash == std::string::npos ? v : v.substr(0, slash);
            std::string vp = slash == std::string::npos ? std::string() : v.substr(slash);
            if (!(h.host == vh || EndsWith(h.host, "." + vh))) return false;
            return vp.empty() || StartsWith(h.path, vp);
        };
        {
            std::vector<ScanTarget::Url> urls = t.urls;
            for (const auto& e : embeddedUrls) urls.push_back({e, "string_constant_url"});
            static const char* prio[] = {"domain_cheat", "domain_forum", "domain_alt", "domain_tool", "origin_suspicious", "origin_weak", "origin_trusted"};
            auto prioOf = [&](const std::string& ty) { for (int i = 0; i < 7; ++i) if (ty == prio[i]) return i; return -1; };
            for (const auto& u : urls) {
                std::string label = u.source.empty() ? "zone_identifier" : u.source;
                HostPath h = HostOf(u.url);
                std::vector<const Record*> cands;
                for (const char* type : prio) {
                    if (auto bt = byType.find(type); bt != byType.end()) {
                        for (const Record* r : bt->second) {
                            if (!scopeOK(*r, label)) continue;
                            if (hostMatches(*r, h)) cands.push_back(r);
                        }
                    }
                }
                if (cands.empty()) { out.origin.push_back({u.url, "unknown", std::nullopt, std::nullopt}); continue; }
                std::stable_sort(cands.begin(), cands.end(), [&](const Record* x, const Record* y) {
                    if (x->value.size() != y->value.size()) return x->value.size() > y->value.size();
                    return prioOf(x->type) < prioOf(y->type);
                });
                const Record* pick = cands[0];
                for (const Record* c : cands) if (c->type == "domain_cheat") { pick = c; break; }
                out.origin.push_back({u.url, pick->type, pick->value, std::nullopt});
                if (pick->type != "origin_trusted") hits.add(pick, label, u.url);
            }
            for (const auto& host : t.connections) {
                HostPath h = HostOf(host);
                const Record* best = nullptr;
                if (auto bt = byType.find("origin_standard"); bt != byType.end()) {
                    for (const Record* r : bt->second) {
                        if (hostMatches(*r, h) && (!best || r->value.size() > best->value.size())) best = r;
                    }
                }
                out.origin.push_back({host, best ? "origin_standard" : "unknown", best ? std::optional<std::string>(best->value) : std::nullopt,
                                      std::optional<std::string>("network_destination")});
            }
        }

        // ---- scoring of record hits
        std::vector<const Hit*> active, shadowHits;
        for (const Hit& h : hits.list) {
            if (isActive(*h.rec)) active.push_back(&h);
            else if (h.rec->status == "candidate") shadowHits.push_back(&h);
        }
        for (const Hit* h : shadowHits) out.shadow.push_back({"record", h->rec->key, h->evidence});

        std::vector<std::pair<std::string, std::vector<const Hit*>>> byTypeHits;
        for (const Hit* h : active) {
            auto slot = std::find_if(byTypeHits.begin(), byTypeHits.end(), [&](const auto& p) { return p.first == h->rec->type; });
            if (slot == byTypeHits.end()) { byTypeHits.emplace_back(h->rec->type, std::vector<const Hit*>{}); slot = byTypeHits.end() - 1; }
            slot->second.push_back(h);
        }
        std::map<std::string, std::vector<const Hit*>> clusterMatches;
        for (const Hit& h : hits.list) if (h.rec->type == "cluster_term") clusterMatches[h.rec->cluster].push_back(&h);

        auto typeWeight = [&](const Record& r, const TypeSpec& ts) -> int64_t {
            if (ts.weightBy == "sev") { auto it = sevWeights.find(r.sev); return it == sevWeights.end() ? 0 : it->second; }
            return ts.weight;
        };

        // rules first: active rules see active hits; candidate rules see every hit and carry weight 0
        std::set<std::string> keysActive, keysAll;
        for (const Hit* h : active) keysActive.insert(h->rec->key);
        for (const Hit& h : hits.list) keysAll.insert(h.rec->key);
        auto tagsOf = [&](const std::set<std::string>& keys) {
            std::set<std::string> s;
            for (const auto& k : keys) if (auto it = byKey.find(k); it != byKey.end()) for (const auto& tg : it->second->tags) s.insert(tg);
            return s;
        };
        std::set<std::string> tagsActive = tagsOf(keysActive), tagsAllSet = tagsOf(keysAll);
        std::vector<Finding> ruleFindings;
        for (const Json& rule : rules) {
            bool cand = rule["status"].isString() && rule["status"].asString() == "candidate";
            const std::set<std::string>& keys = cand ? keysAll : keysActive;
            RuleCtx ctx;
            ctx.keys = &keys;
            for (const auto& k : keys) ctx.types.insert(k.substr(0, k.find(':')));
            ctx.tags = cand ? tagsAllSet : tagsActive;
            ctx.facts = &t.facts;
            ctx.clusters = &clusterMatches;
            ctx.exemptDropped = &exemptDropped;
            auto ev = EvalRule(rule, ctx, t);
            if (!ev) continue;
            std::string sev = rule["sev"].toJsString();
            int64_t w = 0;
            if (!cand) { auto it = ruleWeights.find(sev); w = it == ruleWeights.end() ? 0 : it->second; }
            out.rules.push_back({rule["id"].toJsString(), sev, rule["status"].isString() ? rule["status"].asString() : "", w, *ev});
            if (cand) out.shadow.push_back({"rule", rule["id"].toJsString(), *ev});
            else ruleFindings.push_back({"rule", rule["id"].toJsString(), w, sev, *ev});
        }
        bool ruleFired = !ruleFindings.empty();

        auto isWeighted = [&](const Hit* h) {
            const TypeSpec& s = spec(h->rec->type);
            return !s.clusterDriven && !s.policyDriven && s.tier != "ALLOW" && h->rec->type != "common_word" && (s.weightBy == "sev" || s.weight > 0);
        };
        bool independent = ruleFired;
        for (const Hit* h : active) if (!independent && !h->rec->corroborated && isWeighted(h)) independent = true;
        size_t strongCount = 0;
        for (const Hit* h : active) {
            const std::string& ty = h->rec->type;
            if (!h->rec->corroborated && (ty == "client_identity" || ty == "client_path" || ty == "module_high" || ty == "api_jvm" || ty == "api_native")) ++strongCount;
        }

        std::vector<Finding>& findings = out.findings;
        for (const auto& [type, list0] : byTypeHits) {
            const TypeSpec& ts = spec(type);
            if (ts.clusterDriven || ts.policyDriven || ts.tier == "ALLOW") continue;
            if (type == "common_word") continue;
            if (type == "module_contextual" && static_cast<int64_t>(list0.size() + strongCount) < ts.minDistinct.value_or(2)) {
                for (const Hit* h : list0) out.shadow.push_back({"below_threshold", type + ":" + h->rec->value, h->evidence});
                continue;
            }
            std::vector<const Hit*> list;
            for (const Hit* h : list0) {
                if (h->rec->corroborated && !independent) {
                    out.shadow.push_back({"below_threshold", type + ":" + h->rec->value + " (corroborated-only)", h->evidence});
                    continue;
                }
                list.push_back(h);
            }
            int64_t sum = 0;
            for (const Hit* h : list) {
                int64_t w = typeWeight(*h->rec, ts);
                sum += w;
                findings.push_back({"record", type + ":" + h->rec->value, w, h->rec->sev, h->evidence});
            }
            if (ts.cap && sum > *ts.cap) findings.push_back({"cap", "cap:" + type, *ts.cap - sum, "", {"cap " + std::to_string(*ts.cap)}});
        }
        findings.insert(findings.end(), ruleFindings.begin(), ruleFindings.end());

        // common words: whole-constant matches; need minDistinct of them AND one weighted finding of another type
        {
            std::vector<const Hit*> list;
            for (const auto& [type, l] : byTypeHits) if (type == "common_word") list = l;
            const TypeSpec* ts = specOrNull("common_word");
            bool nonCommonSignal = false;
            for (const Finding& f : findings) if (f.weight > 0 && f.kind != "cap") { nonCommonSignal = true; break; }
            if (ts && ts->minDistinct && static_cast<int64_t>(list.size()) >= *ts->minDistinct && nonCommonSignal) {
                for (const Hit* h : list) findings.push_back({"record", "common_word:" + h->rec->value, ts->weight, "", h->evidence});
            } else {
                for (const Hit* h : list) out.shadow.push_back({"below_threshold", "common_word:" + h->rec->value, h->evidence});
            }
        }

        // restricted mods (policy driven)
        {
            const Profile* profile = nullptr;
            if (!profileName.empty()) {
                auto it = profiles.find(std::string(profileName));
                if (it != profiles.end()) profile = &it->second;
            }
            for (const auto& [type, list] : byTypeHits) {
                if (type != "restricted_mod") continue;
                for (const Hit* h : list) {
                    const std::string& g = h->rec->group;
                    std::string action = !profile ? "unprofiled" : ListHas(profile->flag, g) ? "flag" : ListHas(profile->info, g) ? "info" : "ignore";
                    out.policy.push_back({h->rec->value, g, action, h->evidence});
                    if (action == "flag") findings.push_back({"policy", "policy:" + g + ":" + h->rec->value, policyFlagWeight, "", h->evidence});
                }
            }
        }

        int64_t score = 0;
        for (const Finding& f : findings) score += f.weight;
        out.score = std::max<int64_t>(0, score);
        for (const auto& [min, name] : verdicts) {
            if (out.score >= min) { out.verdict = name; break; }
        }
        for (const Hit& h : hits.list) if (isActive(*h.rec)) out.hits.push_back(h.rec->key);
        return out;
    }
};

SignatureMatcher::SignatureMatcher() : impl_(std::make_unique<Impl>()) {}
SignatureMatcher::~SignatureMatcher() = default;
SignatureMatcher::SignatureMatcher(SignatureMatcher&&) noexcept = default;
SignatureMatcher& SignatureMatcher::operator=(SignatureMatcher&&) noexcept = default;

bool SignatureMatcher::LoadJson(std::string_view text, std::string* error) {
    std::string local;
    auto fresh = std::make_unique<Impl>();
    if (!fresh->Load(text, error ? error : &local)) return false;
    impl_ = std::move(fresh);
    return true;
}

bool SignatureMatcher::LoadFile(const std::string& path, std::string* error) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        if (error) *error = "cannot open " + path;
        return false;
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    return LoadJson(ss.str(), error);
}

bool SignatureMatcher::loaded() const { return impl_ && impl_->loaded; }
const std::string& SignatureMatcher::version() const { return impl_->version; }
size_t SignatureMatcher::recordCount() const { return impl_->records.size(); }

std::vector<ForensicCheck> SignatureMatcher::ForensicChecks() const {
    std::vector<ForensicCheck> out;
    if (!loaded()) return out;
    const Json& arr = impl_->db["forensic_checks"];
    if (!arr.isArray()) return out;
    for (const auto& c : arr.items()) {
        ForensicCheck f;
        f.id = c["id"].toJsString(); f.kind = c["kind"].toJsString(); f.target = c["target"].toJsString();
        f.violation = c["violation"].toJsString(); f.sev = c["sev"].toJsString(); f.conf = c["conf"].toJsString();
        f.description = c["d"].toJsString();
        out.push_back(std::move(f));
    }
    return out;
}

bool SignatureMatcher::ApiRefRelevant(std::string_view ref) const {
    if (!loaded()) return false;
    const auto& values = impl_->apiValues;
    std::string rl = Lower(ref);
    if (values.count(rl)) return true;
    for (size_t i = rl.find('.'); i != std::string::npos; i = rl.find('.', i + 1)) {
        if (values.count(rl.substr(0, i))) return true;                 // startsWith(v + '.')
        if (impl_->apiPlainValues.count(rl.substr(i + 1))) return true;  // endsWith('.' + v), v without '/'
    }
    return false;
}

ScanResult SignatureMatcher::Scan(const ScanTarget& target, std::string_view profile) const {
    if (!loaded()) return ScanResult{};
    return impl_->Scan(target, profile);
}

} // namespace noescape::minecraft
