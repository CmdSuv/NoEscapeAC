#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace noescape::minecraft {

// Minimal JSON document model. Objects keep document order (the signature catalog relies on it), a repeated
// key keeps its first position and its last value (JavaScript object semantics).
class Json {
public:
    enum class Kind : uint8_t { Null, Bool, Number, String, Array, Object };
    using Member = std::pair<std::string, Json>;

    Json() = default;

    Kind kind() const { return kind_; }
    bool isNull() const { return kind_ == Kind::Null; }
    bool isBool() const { return kind_ == Kind::Bool; }
    bool isNumber() const { return kind_ == Kind::Number; }
    bool isString() const { return kind_ == Kind::String; }
    bool isArray() const { return kind_ == Kind::Array; }
    bool isObject() const { return kind_ == Kind::Object; }

    bool asBool() const { return bool_; }
    double asNumber() const { return number_; }
    const std::string& asString() const { return string_; }
    const std::vector<Json>& items() const { return array_; }
    const std::vector<Member>& members() const { return object_; }

    // Object lookup; returns a shared null value when absent or when this is not an object.
    const Json& operator[](std::string_view key) const;
    bool has(std::string_view key) const;

    // JavaScript String(x) for scalars (numbers print like JS for integers).
    std::string toJsString() const;

    // Parses UTF-8 text (a leading BOM is tolerated). Returns false and fills error on malformed input.
    static bool Parse(std::string_view text, Json& out, std::string* error = nullptr);

private:
    Kind kind_{Kind::Null};
    bool bool_{false};
    double number_{0.0};
    std::string string_;
    std::vector<Json> array_;
    std::vector<Member> object_;

    friend class JsonParser;
};

} // namespace noescape::minecraft
