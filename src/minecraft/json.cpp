#include "noescape/minecraft/json.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace noescape::minecraft {

namespace {
const Json& NullJson() {
    static const Json kNull;
    return kNull;
}

void AppendUtf8(std::string& out, uint32_t cp) {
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
} // namespace

class JsonParser {
public:
    JsonParser(std::string_view text, std::string* error) : s_(text), error_(error) {}

    bool Run(Json& out) {
        if (s_.size() >= 3 && static_cast<unsigned char>(s_[0]) == 0xEF && static_cast<unsigned char>(s_[1]) == 0xBB &&
            static_cast<unsigned char>(s_[2]) == 0xBF) {
            pos_ = 3;
        }
        SkipWs();
        if (!Value(out, 0)) return false;
        SkipWs();
        if (pos_ != s_.size()) return Fail("trailing characters");
        return true;
    }

private:
    static constexpr int kMaxDepth = 256;
    std::string_view s_;
    size_t pos_{0};
    std::string* error_;

    bool Fail(const char* msg) {
        if (error_) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "%s at offset %zu", msg, pos_);
            *error_ = buf;
        }
        return false;
    }

    void SkipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r')) ++pos_;
    }

    bool Literal(std::string_view lit) {
        if (s_.substr(pos_, lit.size()) == lit) {
            pos_ += lit.size();
            return true;
        }
        return false;
    }

    bool Value(Json& out, int depth) {
        if (depth > kMaxDepth) return Fail("nesting too deep");
        if (pos_ >= s_.size()) return Fail("unexpected end");
        char c = s_[pos_];
        switch (c) {
            case '{': return Object(out, depth);
            case '[': return Array(out, depth);
            case '"':
                out.kind_ = Json::Kind::String;
                return String(out.string_);
            case 't':
                if (!Literal("true")) return Fail("bad literal");
                out.kind_ = Json::Kind::Bool;
                out.bool_ = true;
                return true;
            case 'f':
                if (!Literal("false")) return Fail("bad literal");
                out.kind_ = Json::Kind::Bool;
                out.bool_ = false;
                return true;
            case 'n':
                if (!Literal("null")) return Fail("bad literal");
                out.kind_ = Json::Kind::Null;
                return true;
            default: return Number(out);
        }
    }

    bool Number(Json& out) {
        size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        size_t digits = 0;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') { ++pos_; ++digits; }
        if (digits == 0) return Fail("bad number");
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            size_t frac = 0;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') { ++pos_; ++frac; }
            if (frac == 0) return Fail("bad number");
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            size_t exp = 0;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') { ++pos_; ++exp; }
            if (exp == 0) return Fail("bad number");
        }
        std::string tmp(s_.substr(start, pos_ - start));
        out.kind_ = Json::Kind::Number;
        out.number_ = std::strtod(tmp.c_str(), nullptr);
        return true;
    }

    bool Hex4(uint32_t& v) {
        if (pos_ + 4 > s_.size()) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_ + i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        pos_ += 4;
        return true;
    }

    bool String(std::string& out) {
        ++pos_;  // opening quote
        out.clear();
        while (true) {
            if (pos_ >= s_.size()) return Fail("unterminated string");
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return true;
            if (c < 0x20) return Fail("control character in string");
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= s_.size()) return Fail("bad escape");
            char e = s_[pos_++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp;
                    if (!Hex4(cp)) return Fail("bad \\u escape");
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        size_t save = pos_;
                        pos_ += 2;
                        uint32_t lo;
                        if (Hex4(lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        } else {
                            pos_ = save;
                        }
                    }
                    if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;  // lone surrogate
                    AppendUtf8(out, cp);
                    break;
                }
                default: return Fail("bad escape");
            }
        }
    }

    bool Array(Json& out, int depth) {
        ++pos_;
        out.kind_ = Json::Kind::Array;
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        while (true) {
            SkipWs();
            Json item;
            if (!Value(item, depth + 1)) return false;
            out.array_.push_back(std::move(item));
            SkipWs();
            if (pos_ >= s_.size()) return Fail("unterminated array");
            if (s_[pos_] == ',') { ++pos_; continue; }
            if (s_[pos_] == ']') { ++pos_; return true; }
            return Fail("expected , or ]");
        }
    }

    bool Object(Json& out, int depth) {
        ++pos_;
        out.kind_ = Json::Kind::Object;
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        while (true) {
            SkipWs();
            if (pos_ >= s_.size() || s_[pos_] != '"') return Fail("expected key");
            std::string key;
            if (!String(key)) return false;
            SkipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') return Fail("expected :");
            ++pos_;
            SkipWs();
            Json value;
            if (!Value(value, depth + 1)) return false;
            bool replaced = false;
            for (auto& m : out.object_) {
                if (m.first == key) { m.second = std::move(value); replaced = true; break; }
            }
            if (!replaced) out.object_.emplace_back(std::move(key), std::move(value));
            SkipWs();
            if (pos_ >= s_.size()) return Fail("unterminated object");
            if (s_[pos_] == ',') { ++pos_; continue; }
            if (s_[pos_] == '}') { ++pos_; return true; }
            return Fail("expected , or }");
        }
    }
};

const Json& Json::operator[](std::string_view key) const {
    if (kind_ == Kind::Object) {
        for (const auto& m : object_) {
            if (m.first == key) return m.second;
        }
    }
    return NullJson();
}

bool Json::has(std::string_view key) const {
    if (kind_ != Kind::Object) return false;
    for (const auto& m : object_) {
        if (m.first == key) return true;
    }
    return false;
}

std::string Json::toJsString() const {
    switch (kind_) {
        case Kind::String: return string_;
        case Kind::Bool: return bool_ ? "true" : "false";
        case Kind::Null: return "null";
        case Kind::Number: {
            if (std::isfinite(number_) && number_ == std::floor(number_) && std::fabs(number_) < 1e15) {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(number_));
                return buf;
            }
            char buf[40];
            std::snprintf(buf, sizeof(buf), "%.17g", number_);
            return buf;
        }
        default: return "[object]";
    }
}

bool Json::Parse(std::string_view text, Json& out, std::string* error) {
    out = Json();
    JsonParser p(text, error);
    return p.Run(out);
}

} // namespace noescape::minecraft
