#include "approval_verification.hpp"

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace omarchy::privilege {
namespace {

struct ParseState {
    bool in_privilege{false};
    bool touch{false};
    std::string current_table;
    std::vector<std::string> explicit_tables;
    std::vector<std::string> array_tables;
    std::vector<std::string> keyed_tables;
    std::vector<std::string> keys;
};

enum class ValueKind {
    touch,
    other,
    scalar,
    invalid,
};

auto is_space(const char character) -> bool { return character == ' ' || character == '\t'; }

auto trim(std::string_view text) -> std::string_view {
    while (!text.empty() && is_space(text.front())) {
        text.remove_prefix(1);
    }
    while (!text.empty() && is_space(text.back())) {
        text.remove_suffix(1);
    }
    return text;
}

auto is_bare_or_dotted(const std::string_view name) -> bool {
    if (name.empty() || name.front() == '.' || name.back() == '.') {
        return false;
    }
    bool previous_dot = false;
    for (const char character : name) {
        if (character == '.') {
            if (previous_dot) {
                return false;
            }
            previous_dot = true;
            continue;
        }
        previous_dot = false;
        const bool digit = character >= '0' && character <= '9';
        const bool upper = character >= 'A' && character <= 'Z';
        const bool lower = character >= 'a' && character <= 'z';
        if (!digit && !upper && !lower && character != '_' && character != '-') {
            return false;
        }
    }
    return true;
}

// A quoted name is the exact inner text. Escapes are rejected by the caller.
auto normalize_name(const std::string_view raw) -> std::optional<std::string> {
    const std::string_view name = trim(raw);
    std::string_view bare = name;
    if (name.size() >= 2 && (name.front() == '"' || name.front() == '\'') &&
        name.back() == name.front()) {
        if (name.find(name.front(), 1) != name.size() - 1) {
            return std::nullopt;
        }
        bare = name.substr(1, name.size() - 2);
    }
    if (!is_bare_or_dotted(bare)) {
        return std::nullopt;
    }
    return std::string{bare};
}

// A fully quoted key is one segment. Dots inside the quotes are part of the name.
auto is_quoted_key(const std::string_view raw) -> bool {
    const std::string_view name = trim(raw);
    if (name.size() < 2) {
        return false;
    }
    const char quote = name.front();
    if ((quote != '"' && quote != '\'') || name.back() != quote) {
        return false;
    }
    return name.find(quote, 1) == name.size() - 1;
}

auto contains_name(const std::vector<std::string> &names, const std::string &name) -> bool {
    return std::ranges::find(names, name) != names.end();
}

auto defined_table(const ParseState &state, const std::string &name) -> bool {
    return contains_name(state.explicit_tables, name) || contains_name(state.array_tables, name) ||
           contains_name(state.keyed_tables, name);
}

// A dotted key defines each table before its last segment. Parents of the table that is already
// open stay open: a key inside [privilege.extra] must not stop a later [privilege]. A dotted
// header does not define its parents either, so [privilege.extra] followed by [privilege] stays
// valid.
auto mark_assignment_tables(ParseState &state, const std::string &key) -> void {
    std::size_t dot = key.find('.');
    while (dot != std::string::npos) {
        const std::string relative = key.substr(0, dot);
        const std::string parent =
            state.current_table.empty() ? relative : state.current_table + "." + relative;
        if (!defined_table(state, parent)) {
            state.keyed_tables.push_back(parent);
        }
        dot = key.find('.', dot + 1);
    }
}

auto parse_table(const std::string_view line, ParseState &state) -> bool {
    const bool array = line.size() >= 2 && line[1] == '[';
    const auto closer = array ? line.find("]]") : line.find(']');
    if (closer == std::string_view::npos || (array && closer < 2)) {
        return false;
    }
    const auto after = trim(line.substr(closer + (array ? 2 : 1)));
    if (!after.empty() && after.front() != '#') {
        return false;
    }
    const auto name_begin = array ? std::size_t{2} : std::size_t{1};
    const auto name = normalize_name(line.substr(name_begin, closer - name_begin));
    if (!name.has_value()) {
        return false;
    }
    if (array) {
        // Repeating the same [[name]] is valid. Mixing it with [name] or a dotted assignment is
        // not.
        if (contains_name(state.explicit_tables, *name) ||
            contains_name(state.keyed_tables, *name)) {
            return false;
        }
        if (!contains_name(state.array_tables, *name)) {
            state.array_tables.push_back(*name);
        }
    } else if (defined_table(state, *name)) {
        return false;
    } else {
        state.explicit_tables.push_back(*name);
    }
    state.keys.clear();
    state.current_table = *name;
    // [[privilege]] is a list, which the Python reader does not treat as the setting table.
    state.in_privilege = !array && *name == "privilege";
    return true;
}

struct Split {
    std::string_view key;
    std::string_view value;
};

auto split_equals(const std::string_view line) -> std::optional<Split> {
    bool in_single = false;
    bool in_double = false;
    for (std::size_t index = 0; index < line.size(); ++index) {
        const char character = line[index];
        if (character == '\\') {
            return std::nullopt;
        }
        if (character == '"' && !in_single) {
            in_double = !in_double;
        } else if (character == '\'' && !in_double) {
            in_single = !in_single;
        } else if (character == '=' && !in_single && !in_double) {
            return Split{line.substr(0, index), line.substr(index + 1)};
        }
    }
    return std::nullopt;
}

auto strip_comment(const std::string_view value) -> std::optional<std::string_view> {
    bool in_single = false;
    bool in_double = false;
    for (std::size_t index = 0; index < value.size(); ++index) {
        const char character = value[index];
        if (character == '\\') {
            return std::nullopt;
        }
        if (character == '"' && !in_single) {
            in_double = !in_double;
        } else if (character == '\'' && !in_double) {
            in_single = !in_single;
        } else if (character == '#' && !in_single && !in_double) {
            return trim(value.substr(0, index));
        }
    }
    if (in_single || in_double) {
        return std::nullopt;
    }
    return trim(value);
}

auto quoted_text(const std::string_view value) -> std::optional<std::string_view> {
    if (value.size() < 2 || (value.front() != '"' && value.front() != '\'')) {
        return std::nullopt;
    }
    if (value.size() >= 3 && value[1] == value.front() && value[2] == value.front()) {
        return std::nullopt;
    }
    const auto end = value.find(value.front(), 1);
    if (end != value.size() - 1) {
        return std::nullopt;
    }
    return value.substr(1, end - 1);
}

auto skip_digits(const std::string_view text, std::size_t &cursor) -> bool {
    const std::size_t start = cursor;
    while (cursor < text.size() && text[cursor] >= '0' && text[cursor] <= '9') {
        ++cursor;
    }
    return cursor > start;
}

// Integers and simple fractions. An exponent or a special value fails the file closed.
auto is_number(const std::string_view value) -> bool {
    std::size_t index = 0;
    if (!value.empty() && (value.front() == '+' || value.front() == '-')) {
        index = 1;
    }
    if (index >= value.size()) {
        return false;
    }
    if (value[index] == '0') {
        ++index;
    } else if (!skip_digits(value, index)) {
        return false;
    }
    if (index < value.size() && value[index] == '.') {
        ++index;
        if (!skip_digits(value, index)) {
            return false;
        }
    }
    return index == value.size();
}

auto classify(const std::string_view value) -> ValueKind {
    if (value.empty() || value.front() == '[' || value.front() == '{') {
        return ValueKind::invalid;
    }
    if (value.front() == '"' || value.front() == '\'') {
        const auto text = quoted_text(value);
        if (!text.has_value()) {
            return ValueKind::invalid;
        }
        return *text == "touch" ? ValueKind::touch : ValueKind::other;
    }
    if (value == "true" || value == "false" || is_number(value)) {
        return ValueKind::scalar;
    }
    return ValueKind::invalid;
}

auto parse_assignment(const std::string_view line, ParseState &state) -> bool {
    const auto parts = split_equals(line);
    if (!parts.has_value()) {
        return false;
    }
    const auto key = normalize_name(parts->key);
    if (!key.has_value() || std::ranges::find(state.keys, *key) != state.keys.end()) {
        return false;
    }
    const auto value = strip_comment(parts->value);
    if (!value.has_value()) {
        return false;
    }
    const ValueKind kind = classify(*value);
    if (kind == ValueKind::invalid) {
        return false;
    }
    const bool one_segment = is_quoted_key(parts->key);
    if (!one_segment) {
        mark_assignment_tables(state, *key);
    }
    state.keys.push_back(*key);
    // A bare root privilege.approval is the same setting as [privilege] approval. A quoted key
    // is one segment, so "privilege.approval" does not select touch or define a table.
    if (!one_segment && state.current_table.empty() && *key == "privilege.approval" &&
        kind == ValueKind::touch) {
        state.touch = true;
    }
    if (state.in_privilege && *key == "approval") {
        state.touch = kind == ValueKind::touch;
    }
    return true;
}

auto parse_line(const std::string_view raw, ParseState &state) -> bool {
    const std::string_view line = trim(raw);
    if (line.empty() || line.front() == '#') {
        return true;
    }
    if (line.front() == '[') {
        return parse_table(line, state);
    }
    return parse_assignment(line, state);
}

} // namespace

auto approval_verification_from_shell_toml(const std::filesystem::path &path)
    -> ApprovalVerification {
    std::ifstream input{path};
    if (!input.is_open()) {
        return ApprovalVerification::pin;
    }
    ParseState state;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (!parse_line(line, state)) {
            return ApprovalVerification::pin;
        }
    }
    // getline sets failbit at a normal end. A failed read that is not end-of-file stays PIN.
    if (input.bad() || !input.eof()) {
        return ApprovalVerification::pin;
    }
    return state.touch ? ApprovalVerification::touch : ApprovalVerification::pin;
}

} // namespace omarchy::privilege
