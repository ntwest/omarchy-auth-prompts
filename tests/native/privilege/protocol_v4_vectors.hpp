#pragma once

// Test-only reader for the card_record_v2 and verifier_context_v2 sections of
// privilege/protocol-v4.json. The file has a fixed layout, so this reads only the keys a test
// needs and ignores the rest, the same way protocol_test.cpp reads the challenge vectors.

#include "types.hpp"

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace omarchy::privilege::test_vectors {

struct NegativeFrame final {
    std::string name;
    Bytes frame;
};

struct RecordVectors final {
    Bytes golden;
    std::vector<NegativeFrame> negatives;
};

[[nodiscard]] inline auto from_hex(const std::string_view text) -> std::optional<Bytes> {
    const auto nibble = [](const char character) -> int {
        if (character >= '0' && character <= '9') {
            return character - '0';
        }
        return character >= 'a' && character <= 'f' ? character - 'a' + 10 : -1;
    };
    if (text.size() % 2U != 0U) {
        return std::nullopt;
    }
    Bytes result;
    result.reserve(text.size() / 2U);
    for (std::size_t index{}; index < text.size(); index += 2U) {
        const int high = nibble(text[index]);
        const int low = nibble(text[index + 1U]);
        if (high < 0 || low < 0) {
            return std::nullopt;
        }
        result.push_back(static_cast<std::byte>(high * 16 + low));
    }
    return result;
}

[[nodiscard]] inline auto hex(const ByteView value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned int>(byte);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0FU]);
    }
    return result;
}

// Reads the quoted string after `"name": "` at or after `from` and before `limit`.
[[nodiscard]] inline auto string_value(const std::string_view document, const std::string_view name,
                                       const std::size_t from, const std::size_t limit)
    -> std::optional<std::string> {
    const std::string marker = "\"" + std::string{name} + "\": \"";
    const auto found = document.find(marker, from);
    if (found == std::string_view::npos || found >= limit) {
        return std::nullopt;
    }
    const auto begin = found + marker.size();
    const auto end = document.find('"', begin);
    if (end == std::string_view::npos || end > limit) {
        return std::nullopt;
    }
    return std::string{document.substr(begin, end - begin)};
}

[[nodiscard]] inline auto number_value(const std::string_view document, const std::string_view name,
                                       const std::size_t from, const std::size_t limit)
    -> std::optional<std::size_t> {
    const std::string marker = "\"" + std::string{name} + "\": ";
    const auto found = document.find(marker, from);
    if (found == std::string_view::npos || found >= limit) {
        return std::nullopt;
    }
    std::size_t position = found + marker.size();
    std::size_t value{};
    bool any{};
    while (position < limit && document[position] >= '0' && document[position] <= '9') {
        value = value * 10U + static_cast<std::size_t>(document[position] - '0');
        any = true;
        ++position;
    }
    return any ? std::optional<std::size_t>{value} : std::nullopt;
}

// replace is bytes[:offset] + value + bytes[offset + len(value):], and may lengthen the frame.
[[nodiscard]] inline auto apply_negative_vector(const Bytes &golden,
                                                const std::string_view operation,
                                                const std::size_t offset, const Bytes &value)
    -> std::optional<Bytes> {
    if (operation == "replace" && offset <= golden.size()) {
        Bytes result{golden.begin(), golden.begin() + static_cast<std::ptrdiff_t>(offset)};
        result.insert(result.end(), value.begin(), value.end());
        const auto tail = std::min(golden.size(), offset + value.size());
        result.insert(result.end(), golden.begin() + static_cast<std::ptrdiff_t>(tail),
                      golden.end());
        return result;
    }
    if (operation == "append") {
        Bytes result = golden;
        result.insert(result.end(), value.begin(), value.end());
        return result;
    }
    if (operation == "truncate" && offset <= golden.size()) {
        return Bytes{golden.begin(), golden.end() - static_cast<std::ptrdiff_t>(offset)};
    }
    return std::nullopt;
}

// Loads one named section: its golden vector and every negative vector applied to it.
[[nodiscard]] inline auto load_record_vectors(const std::string_view section_name)
    -> std::optional<RecordVectors> {
    const std::filesystem::path header{__FILE__};
    const auto repository =
        header.parent_path().parent_path().parent_path().parent_path().lexically_normal();
    std::ifstream input{repository / "privilege/protocol-v4.json"};
    if (!input) {
        return std::nullopt;
    }
    const std::string document{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    const std::string_view text{document};
    const auto section = text.find("\"" + std::string{section_name} + "\": {");
    const auto vectors =
        section == std::string_view::npos ? section : text.find("\"negative_vectors\": [", section);
    // A section's vector array closes at four-space indent.
    const auto vectors_end =
        vectors == std::string_view::npos ? vectors : text.find("\n    ]", vectors);
    if (vectors_end == std::string_view::npos) {
        return std::nullopt;
    }
    const auto golden_hex = string_value(text, "golden_vector_hex", section, vectors);
    auto golden = golden_hex.has_value() ? from_hex(*golden_hex) : std::nullopt;
    if (!golden.has_value()) {
        return std::nullopt;
    }
    RecordVectors result{.golden = std::move(*golden), .negatives = {}};
    constexpr std::string_view name_marker{R"("name": ")"};
    std::size_t position = vectors;
    while (true) {
        const auto start = text.find(name_marker, position);
        if (start == std::string_view::npos || start > vectors_end) {
            break;
        }
        const auto next = text.find(name_marker, start + name_marker.size());
        const auto limit = std::min(next, vectors_end);
        const auto name = string_value(text, "name", start, limit);
        const auto operation = string_value(text, "operation", start, limit);
        const auto offset = number_value(text, "offset", start, limit);
        const auto value = from_hex(string_value(text, "value_hex", start, limit).value_or(""));
        const auto frame = operation.has_value() && offset.has_value() && value.has_value()
                               ? apply_negative_vector(result.golden, *operation, *offset, *value)
                               : std::nullopt;
        if (!name.has_value() || !frame.has_value()) {
            return std::nullopt;
        }
        result.negatives.push_back({.name = *name, .frame = *frame});
        position = start + name_marker.size();
    }
    return result;
}

} // namespace omarchy::privilege::test_vectors
