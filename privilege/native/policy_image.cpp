#include "policy_image.hpp"

#include "authority_instance.hpp"
#include "types.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <linux/fsverity.h>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::string_view, policy_source_directory_count> expected_sources{
    "/etc/polkit-1/actions",
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/actions",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/actions",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/actions",
    "/usr/share/polkit-1/rules.d",
};

constexpr char profile_epoch_path[] = "/var/lib/omarchy-privilege/profile-epoch";
constexpr char runtime_profile_image_path[]{
    "/var/lib/omarchy-privilege/policy/profile.squashfs",
};
constexpr char runtime_profile_enrollment_path[]{
    "/var/lib/omarchy-privilege/policy/policy.enrollment",
};
constexpr char runtime_profile_review_path[]{
    "/var/lib/omarchy-privilege/policy/policy.review",
};
constexpr char runtime_profile_manifest_path[]{
    "/var/lib/omarchy-privilege/policy/profile-manifest.json",
};

constexpr std::array<std::string_view, 7> unsupported_rule_tokens{
    "_KEEP", "polkit.spawn", "polkit.spawnSync", "require(", "load(", "eval(", "readFile(",
};

class Sha256 final {
  public:
    void update(std::string_view value) {
        for (const char value_byte : value) {
            update_byte(static_cast<unsigned char>(value_byte));
        }
    }

    void update(const Bytes &value) {
        for (const std::byte value_byte : value) {
            update_byte(std::to_integer<unsigned char>(value_byte));
        }
    }

    [[nodiscard]] auto finish() -> Bytes {
        const std::uint64_t original_bits = bit_count_;
        update_byte(0x80U);
        while (buffer_size_ != 56U) {
            update_byte(0U);
        }
        for (std::size_t index = 0U; index < 8U; ++index) {
            const auto shift = static_cast<unsigned int>((7U - index) * 8U);
            update_byte(static_cast<unsigned char>(original_bits >> shift));
        }
        Bytes result;
        result.reserve(32U);
        for (const std::uint32_t word : state_) {
            for (std::size_t index = 0U; index < 4U; ++index) {
                const auto shift = static_cast<unsigned int>((3U - index) * 8U);
                result.push_back(static_cast<std::byte>(word >> shift));
            }
        }
        return result;
    }

  private:
    static constexpr std::array<std::uint32_t, 64> round_constants{
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
        0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
        0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
        0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
        0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
        0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
        0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
        0xc67178f2U,
    };

    [[nodiscard]] static auto rotate_right(const std::uint32_t value, const unsigned int bits)
        -> std::uint32_t {
        return (value >> bits) | (value << (32U - bits));
    }

    void update_byte(const unsigned char value) {
        buffer[buffer_size_] = value;
        ++buffer_size_;
        bit_count_ += 8U;
        if (buffer_size_ == buffer.size()) {
            transform();
            buffer_size_ = 0U;
        }
    }

    void transform() {
        std::array<std::uint32_t, 64> schedule{};
        for (std::size_t index = 0U; index < 16U; ++index) {
            const auto offset = index * 4U;
            schedule[index] = (static_cast<std::uint32_t>(buffer[offset]) << 24U) |
                              (static_cast<std::uint32_t>(buffer[offset + 1U]) << 16U) |
                              (static_cast<std::uint32_t>(buffer[offset + 2U]) << 8U) |
                              static_cast<std::uint32_t>(buffer[offset + 3U]);
        }
        for (std::size_t index = 16U; index < schedule.size(); ++index) {
            const std::uint32_t first = rotate_right(schedule[index - 15U], 7U) ^
                                        rotate_right(schedule[index - 15U], 18U) ^
                                        (schedule[index - 15U] >> 3U);
            const std::uint32_t second = rotate_right(schedule[index - 2U], 17U) ^
                                         rotate_right(schedule[index - 2U], 19U) ^
                                         (schedule[index - 2U] >> 10U);
            schedule[index] = schedule[index - 16U] + first + schedule[index - 7U] + second;
        }
        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];
        for (std::size_t index = 0U; index < schedule.size(); ++index) {
            const std::uint32_t sigma_one =
                rotate_right(e, 6U) ^ rotate_right(e, 11U) ^ rotate_right(e, 25U);
            const std::uint32_t choose = (e & f) ^ ((~e) & g);
            const std::uint32_t temporary_one =
                h + sigma_one + choose + round_constants[index] + schedule[index];
            const std::uint32_t sigma_zero =
                rotate_right(a, 2U) ^ rotate_right(a, 13U) ^ rotate_right(a, 22U);
            const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temporary_two = sigma_zero + majority;
            h = g;
            g = f;
            f = e;
            e = d + temporary_one;
            d = c;
            c = b;
            b = a;
            a = temporary_one + temporary_two;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_{
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    std::array<unsigned char, 64> buffer{};
    std::size_t buffer_size_{};
    std::uint64_t bit_count_{};
};

auto contains_nul(const std::string &value) -> bool { return value.contains('\0'); }

auto valid_path(const std::filesystem::path &path) -> bool {
    return path.is_absolute() && !path.empty();
}

auto parse_epoch(const Bytes &contents) -> Result<PolicyGeneration> {
    if (contents.empty() || contents.size() > 21U ||
        std::to_integer<unsigned char>(contents.back()) != static_cast<unsigned char>('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    PolicyGeneration epoch{};
    for (std::size_t index = 0U; index + 1U < contents.size(); ++index) {
        const auto character = std::to_integer<unsigned char>(contents[index]);
        if (character < static_cast<unsigned char>('0') ||
            character > static_cast<unsigned char>('9')) {
            return std::unexpected{Error::invalid_input};
        }
        const auto digit =
            static_cast<PolicyGeneration>(character - static_cast<unsigned char>('0'));
        if (epoch > (std::numeric_limits<PolicyGeneration>::max() - digit) / 10U) {
            return std::unexpected{Error::invalid_input};
        }
        epoch = epoch * 10U + digit;
    }
    return epoch;
}

auto valid_sources(const ProfileSources &sources) -> bool {
    for (std::size_t index = 0U; index < expected_sources.size(); ++index) {
        if (sources.source_directories[index] != expected_sources[index]) {
            return false;
        }
    }
    return sources.compiled_action_directory == expected_sources[6] &&
           sources.compiled_rules_directory == expected_sources[7] &&
           sources.source_build_path == "/usr/lib/polkit-1/polkitd";
}

auto secure_root_ancestors(const std::filesystem::path &path) -> bool {
    std::filesystem::path current = path.parent_path();
    while (!current.empty()) {
        struct stat metadata{};
        if (::lstat(current.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0 ||
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
            return false;
        }
        if (current == current.root_path()) {
            return true;
        }
        current = current.parent_path();
    }
    return false;
}

struct Enrollment final {
    Bytes source_tree_digest;
    Bytes review_evidence_digest;
    std::vector<ExecutableActionMapping> mappings;
};

auto read_regular_file(const std::filesystem::path &path, const bool root_owned,
                       const std::size_t maximum_bytes = std::numeric_limits<std::size_t>::max())
    -> Result<Bytes> {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        (root_owned && !secure_root_ancestors(path))) {
        return std::unexpected{Error::denied};
    }
    const auto mode = static_cast<unsigned int>(metadata.st_mode);
    const auto unsafe_write_bits =
        static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH);
    if (root_owned && (metadata.st_uid != 0 || (mode & unsafe_write_bits) != 0U)) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened_metadata{};
    if (::fstat(descriptor, &opened_metadata) != 0 || opened_metadata.st_dev != metadata.st_dev ||
        opened_metadata.st_ino != metadata.st_ino) {
        (void)::close(descriptor);
        return std::unexpected{Error::denied};
    }
    Bytes result;
    std::array<unsigned char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        const auto byte_count = static_cast<std::size_t>(count);
        if (byte_count > maximum_bytes - result.size()) {
            (void)::close(descriptor);
            return std::unexpected{Error::denied};
        }
        result.reserve(result.size() + byte_count);
        for (std::size_t index = 0U; index < byte_count; ++index) {
            result.push_back(static_cast<std::byte>(buffer[index]));
        }
    }
    if (::close(descriptor) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return result;
}

auto hex_value(const char value) -> unsigned char {
    if (value >= '0' && value <= '9') {
        return static_cast<unsigned char>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<unsigned char>(value - 'a' + 10);
    }
    return 0xffU;
}

auto decode_hex(const std::string_view value, const std::size_t expected_bytes) -> Result<Bytes> {
    if (value.size() != expected_bytes * 2U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(expected_bytes);
    for (std::size_t index = 0U; index < value.size(); index += 2U) {
        const unsigned char high = hex_value(value[index]);
        const unsigned char low = hex_value(value[index + 1U]);
        if (high == 0xffU || low == 0xffU) {
            return std::unexpected{Error::invalid_input};
        }
        const auto byte_value =
            (static_cast<std::uint32_t>(high) << 4U) | static_cast<std::uint32_t>(low);
        result.push_back(static_cast<std::byte>(byte_value));
    }
    return result;
}

auto decode_digest(const std::string_view value) -> Result<Bytes> { return decode_hex(value, 32U); }

auto parse_mapping(const std::string_view value) -> Result<ExecutableActionMapping> {
    const std::size_t first = value.find('|');
    const std::size_t second =
        first == std::string_view::npos ? first : value.find('|', first + 1U);
    if (first == std::string_view::npos || second == std::string_view::npos ||
        value.find('|', second + 1U) != std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    ExecutableActionMapping mapping{
        .executable_path = std::filesystem::path{value.substr(0U, first)},
        .action_id = std::string{value.substr(first + 1U, second - first - 1U)},
        .argv1 = std::string{value.substr(second + 1U)},
        .reviewed = true,
    };
    if (!valid_path(mapping.executable_path) ||
        mapping.action_id != "org.freedesktop.policykit.exec" || contains_nul(mapping.action_id) ||
        mapping.argv1.empty() || contains_nul(mapping.argv1)) {
        return std::unexpected{Error::unsupported_operation};
    }
    return mapping;
}

auto duplicate_mapping(const std::vector<ExecutableActionMapping> &mappings) -> bool {
    return std::ranges::adjacent_find(mappings, [](const ExecutableActionMapping &left,
                                                   const ExecutableActionMapping &right) {
               return left.executable_path == right.executable_path && left.argv1 == right.argv1;
           }) != mappings.end();
}

auto parse_enrollment(const Bytes &contents) -> Result<Enrollment> {
    // INVARIANT: Bytes contains opaque file bytes; std::string preserves its exact byte count.
    const std::string text{reinterpret_cast<const char *>(contents.data()), contents.size()};
    std::vector<std::string_view> lines;
    std::size_t cursor{};
    while (cursor < text.size()) {
        const std::size_t next = text.find('\n', cursor);
        if (next == std::string::npos) {
            lines.push_back(std::string_view{text}.substr(cursor));
            break;
        }
        lines.push_back(std::string_view{text}.substr(cursor, next - cursor));
        cursor = next + 1U;
    }
    constexpr std::string_view source_prefix{"source_tree_sha256="};
    constexpr std::string_view review_prefix{"review_evidence_sha256="};
    constexpr std::string_view mapping_prefix{"mapping="};
    if (lines.size() < 4U || lines[0] != "version=1" || !lines[1].starts_with(source_prefix) ||
        !lines[2].starts_with(review_prefix)) {
        return std::unexpected{Error::invalid_input};
    }
    auto source_tree = decode_digest(lines[1].substr(source_prefix.size()));
    auto review = decode_digest(lines[2].substr(review_prefix.size()));
    if (!source_tree.has_value() || !review.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Enrollment enrollment{
        .source_tree_digest = std::move(*source_tree),
        .review_evidence_digest = std::move(*review),
        .mappings = {},
    };
    for (std::size_t index = 3U; index < lines.size(); ++index) {
        if (!lines[index].starts_with(mapping_prefix)) {
            return std::unexpected{Error::invalid_input};
        }
        auto mapping = parse_mapping(lines[index].substr(mapping_prefix.size()));
        if (!mapping.has_value()) {
            return std::unexpected{mapping.error()};
        }
        enrollment.mappings.push_back(std::move(*mapping));
    }
    std::ranges::sort(enrollment.mappings, [](const ExecutableActionMapping &left,
                                              const ExecutableActionMapping &right) {
        if (left.executable_path != right.executable_path) {
            return left.executable_path.native() < right.executable_path.native();
        }
        return left.argv1 < right.argv1;
    });
    if (enrollment.mappings.empty() || duplicate_mapping(enrollment.mappings)) {
        return std::unexpected{Error::unsupported_operation};
    }
    return enrollment;
}

struct RuntimeJsonValue;
using RuntimeJsonArray = std::vector<RuntimeJsonValue>;
using RuntimeJsonObject = std::vector<std::pair<std::string, RuntimeJsonValue>>;

struct RuntimeJsonValue final {
    std::variant<std::string, std::uint64_t, bool, RuntimeJsonArray, RuntimeJsonObject> value;
};

class RuntimeJsonParser final {
  public:
    explicit RuntimeJsonParser(const ByteView input) : input_{input} {}

    [[nodiscard]] auto parse() -> Result<RuntimeJsonValue> {
        skip_space();
        auto value = parse_value();
        skip_space();
        if (!value.has_value() || position_ != input_.size()) {
            return std::unexpected{Error::invalid_input};
        }
        return value;
    }

  private:
    [[nodiscard]] auto peek() const noexcept -> char {
        return position_ < input_.size()
                   ? static_cast<char>(std::to_integer<unsigned char>(input_[position_]))
                   : '\0';
    }

    auto skip_space() noexcept -> void {
        while (position_ < input_.size() &&
               (peek() == ' ' || peek() == '\n' || peek() == '\r' || peek() == '\t')) {
            ++position_;
        }
    }

    [[nodiscard]] auto consume(const char expected) noexcept -> bool {
        if (peek() != expected) {
            return false;
        }
        ++position_;
        return true;
    }

    [[nodiscard]] auto consume_literal(const std::string_view expected) noexcept -> bool {
        if (input_.size() - position_ < expected.size()) {
            return false;
        }
        for (std::size_t index{}; index < expected.size(); ++index) {
            if (static_cast<char>(std::to_integer<unsigned char>(input_[position_ + index])) !=
                expected[index]) {
                return false;
            }
        }
        position_ += expected.size();
        return true;
    }

    [[nodiscard]] auto parse_string() -> Result<std::string> {
        if (!consume('"')) {
            return std::unexpected{Error::invalid_input};
        }
        std::string value;
        while (position_ < input_.size()) {
            const char character = peek();
            ++position_;
            if (character == '"') {
                return value;
            }
            if (character == '\\' || static_cast<unsigned char>(character) < 0x20U) {
                return std::unexpected{Error::invalid_input};
            }
            if (value.size() == maximum_string_bytes) {
                return std::unexpected{Error::invalid_input};
            }
            value.push_back(character);
        }
        return std::unexpected{Error::invalid_input};
    }

    [[nodiscard]] auto parse_number() -> Result<std::uint64_t> {
        std::uint64_t result{};
        const std::size_t start = position_;
        if (peek() == '0') {
            ++position_;
            return peek() >= '0' && peek() <= '9'
                       ? Result<std::uint64_t>{std::unexpected{Error::invalid_input}}
                       : Result<std::uint64_t>{result};
        }
        while (peek() >= '0' && peek() <= '9') {
            const auto digit = static_cast<std::uint64_t>(peek() - '0');
            if (result > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
                return std::unexpected{Error::invalid_input};
            }
            result = result * 10U + digit;
            ++position_;
        }
        return position_ == start ? Result<std::uint64_t>{std::unexpected{Error::invalid_input}}
                                  : Result<std::uint64_t>{result};
    }

    [[nodiscard]] auto parse_array() -> Result<RuntimeJsonValue> {
        if (!consume('[')) {
            return std::unexpected{Error::invalid_input};
        }
        if (depth_ == maximum_depth) {
            return std::unexpected{Error::invalid_input};
        }
        ++depth_;
        RuntimeJsonArray values;
        skip_space();
        if (consume(']')) {
            --depth_;
            return RuntimeJsonValue{.value = std::move(values)};
        }
        for (;;) {
            skip_space();
            auto item = parse_value();
            if (!item.has_value()) {
                --depth_;
                return std::unexpected{item.error()};
            }
            if (values.size() == maximum_collection_members) {
                --depth_;
                return std::unexpected{Error::invalid_input};
            }
            values.push_back(std::move(*item));
            skip_space();
            if (consume(']')) {
                --depth_;
                return RuntimeJsonValue{.value = std::move(values)};
            }
            if (!consume(',')) {
                --depth_;
                return std::unexpected{Error::invalid_input};
            }
        }
    }

    [[nodiscard]] auto parse_object() -> Result<RuntimeJsonValue> {
        if (!consume('{')) {
            return std::unexpected{Error::invalid_input};
        }
        if (depth_ == maximum_depth) {
            return std::unexpected{Error::invalid_input};
        }
        ++depth_;
        RuntimeJsonObject members;
        skip_space();
        if (consume('}')) {
            --depth_;
            return RuntimeJsonValue{.value = std::move(members)};
        }
        for (;;) {
            skip_space();
            auto key = parse_string();
            skip_space();
            if (!key.has_value() || !consume(':')) {
                --depth_;
                return std::unexpected{Error::invalid_input};
            }
            skip_space();
            auto value = parse_value();
            if (!value.has_value()) {
                --depth_;
                return std::unexpected{value.error()};
            }
            if (members.size() == maximum_collection_members ||
                std::ranges::any_of(members,
                                    [&key](const auto &member) { return member.first == *key; })) {
                --depth_;
                return std::unexpected{Error::invalid_input};
            }
            members.emplace_back(std::move(*key), std::move(*value));
            skip_space();
            if (consume('}')) {
                --depth_;
                return RuntimeJsonValue{.value = std::move(members)};
            }
            if (!consume(',')) {
                --depth_;
                return std::unexpected{Error::invalid_input};
            }
        }
    }

    [[nodiscard]] auto parse_value() -> Result<RuntimeJsonValue> {
        switch (peek()) {
        case '"': {
            auto value = parse_string();
            return value.has_value()
                       ? Result<RuntimeJsonValue>{RuntimeJsonValue{.value = std::move(*value)}}
                       : Result<RuntimeJsonValue>{std::unexpected{value.error()}};
        }
        case '{':
            return parse_object();
        case '[':
            return parse_array();
        case 't':
            return consume_literal("true")
                       ? Result<RuntimeJsonValue>{RuntimeJsonValue{.value = true}}
                       : Result<RuntimeJsonValue>{std::unexpected{Error::invalid_input}};
        case 'f':
            return consume_literal("false")
                       ? Result<RuntimeJsonValue>{RuntimeJsonValue{.value = false}}
                       : Result<RuntimeJsonValue>{std::unexpected{Error::invalid_input}};
        default: {
            auto value = parse_number();
            return value.has_value() ? Result<RuntimeJsonValue>{RuntimeJsonValue{.value = *value}}
                                     : Result<RuntimeJsonValue>{std::unexpected{value.error()}};
        }
        }
    }

    static constexpr std::size_t maximum_depth{16U};
    static constexpr std::size_t maximum_string_bytes{4'096U};
    static constexpr std::size_t maximum_collection_members{128U};

    ByteView input_;
    std::size_t position_{};
    std::size_t depth_{};
};

[[nodiscard]] auto runtime_object(const RuntimeJsonValue &value) -> const RuntimeJsonObject * {
    return std::get_if<RuntimeJsonObject>(&value.value);
}

[[nodiscard]] auto runtime_array(const RuntimeJsonValue &value) -> const RuntimeJsonArray * {
    return std::get_if<RuntimeJsonArray>(&value.value);
}

[[nodiscard]] auto runtime_string(const RuntimeJsonValue &value) -> const std::string * {
    return std::get_if<std::string>(&value.value);
}

[[nodiscard]] auto runtime_number(const RuntimeJsonValue &value) -> const std::uint64_t * {
    return std::get_if<std::uint64_t>(&value.value);
}

[[nodiscard]] auto runtime_boolean(const RuntimeJsonValue &value) -> const bool * {
    return std::get_if<bool>(&value.value);
}

[[nodiscard]] auto runtime_member(const RuntimeJsonObject &object, const std::string_view name)
    -> const RuntimeJsonValue * {
    const auto found = std::ranges::find_if(
        object, [name](const auto &entry) { return std::string_view{entry.first} == name; });
    return found == object.end() ? nullptr : &found->second;
}

auto runtime_exact_fields(const RuntimeJsonObject &object,
                          const std::initializer_list<std::string_view> expected) -> bool {
    if (object.size() != expected.size()) {
        return false;
    }
    for (const std::string_view field : expected) {
        const auto count = std::ranges::count_if(
            object, [field](const auto &entry) { return std::string_view{entry.first} == field; });
        if (count != 1) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto runtime_required_string(const RuntimeJsonObject &object,
                                           const std::string_view field) -> const std::string * {
    const RuntimeJsonValue *const value = runtime_member(object, field);
    const std::string *const text = value == nullptr ? nullptr : runtime_string(*value);
    return text == nullptr || text->empty() ? nullptr : text;
}

struct RuntimeProfileMetadata final {
    ProfileId profile;
    Bytes inventory_digest;
    Bytes source_digest;
    Bytes review_digest;
    Bytes image_digest;
    Bytes verity_digest;
};

auto parse_runtime_profile_metadata(const Bytes &contents) -> Result<RuntimeProfileMetadata> {
    const auto parsed = RuntimeJsonParser{contents}.parse();
    const RuntimeJsonObject *const root = parsed.has_value() ? runtime_object(*parsed) : nullptr;
    if (root == nullptr || !runtime_exact_fields(*root, {
                                                            "state",
                                                            "inventory_sha256",
                                                            "source_tree_sha256",
                                                            "review_sha256",
                                                            "profile",
                                                        })) {
        return std::unexpected{Error::invalid_input};
    }
    const RuntimeJsonValue *const profile_value = runtime_member(*root, "profile");
    const RuntimeJsonObject *const profile =
        profile_value == nullptr ? nullptr : runtime_object(*profile_value);
    if (profile == nullptr || !runtime_exact_fields(*profile, {
                                                                  "profile",
                                                                  "profile_id",
                                                                  "source_tree_sha256",
                                                                  "image_sha256",
                                                                  "verity_sha256",
                                                              })) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string *const state = runtime_required_string(*root, "state");
    const std::string *const inventory = runtime_required_string(*root, "inventory_sha256");
    const std::string *const source = runtime_required_string(*root, "source_tree_sha256");
    const std::string *const review = runtime_required_string(*root, "review_sha256");
    const std::string *const status = runtime_required_string(*profile, "profile");
    const std::string *const identifier = runtime_required_string(*profile, "profile_id");
    const std::string *const profile_source =
        runtime_required_string(*profile, "source_tree_sha256");
    const std::string *const image = runtime_required_string(*profile, "image_sha256");
    const std::string *const verity = runtime_required_string(*profile, "verity_sha256");
    if (state == nullptr || inventory == nullptr || source == nullptr || review == nullptr ||
        status == nullptr || identifier == nullptr || profile_source == nullptr ||
        image == nullptr || verity == nullptr || *state != "pending-activation" ||
        (*status != "verified" && *status != "inspected") || *source != *profile_source) {
        return std::unexpected{Error::invalid_input};
    }
    auto inventory_digest = decode_digest(*inventory);
    auto source_digest = decode_digest(*source);
    auto review_digest = decode_digest(*review);
    auto profile_identifier = decode_hex(*identifier, 64U);
    auto image_digest = decode_digest(*image);
    auto verity_digest = decode_digest(*verity);
    if (!inventory_digest.has_value() || !source_digest.has_value() || !review_digest.has_value() ||
        !profile_identifier.has_value() || !image_digest.has_value() ||
        !verity_digest.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    return RuntimeProfileMetadata{
        .profile = {.value = std::move(*profile_identifier)},
        .inventory_digest = std::move(*inventory_digest),
        .source_digest = std::move(*source_digest),
        .review_digest = std::move(*review_digest),
        .image_digest = std::move(*image_digest),
        .verity_digest = std::move(*verity_digest),
    };
}

auto parse_runtime_review(const Bytes &contents, const RuntimeProfileMetadata &metadata)
    -> Result<std::vector<ExecutableActionMapping>> {
    const auto parsed = RuntimeJsonParser{contents}.parse();
    const RuntimeJsonObject *const root = parsed.has_value() ? runtime_object(*parsed) : nullptr;
    if (root == nullptr || !runtime_exact_fields(*root, {
                                                            "version",
                                                            "inventory_sha256",
                                                            "source_tree_sha256",
                                                            "complete_dependency_review",
                                                            "no_retained_authorization",
                                                            "reviewed_mappings",
                                                        })) {
        return std::unexpected{Error::invalid_input};
    }
    const RuntimeJsonValue *const version_value = runtime_member(*root, "version");
    const RuntimeJsonValue *const complete_value =
        runtime_member(*root, "complete_dependency_review");
    const RuntimeJsonValue *const retained_value =
        runtime_member(*root, "no_retained_authorization");
    const RuntimeJsonValue *const mappings_value = runtime_member(*root, "reviewed_mappings");
    const std::uint64_t *const version =
        version_value == nullptr ? nullptr : runtime_number(*version_value);
    const bool *const complete =
        complete_value == nullptr ? nullptr : runtime_boolean(*complete_value);
    const bool *const no_retained =
        retained_value == nullptr ? nullptr : runtime_boolean(*retained_value);
    const RuntimeJsonArray *const mappings =
        mappings_value == nullptr ? nullptr : runtime_array(*mappings_value);
    const std::string *const inventory = runtime_required_string(*root, "inventory_sha256");
    const std::string *const source = runtime_required_string(*root, "source_tree_sha256");
    auto inventory_digest = inventory == nullptr
                                ? Result<Bytes>{std::unexpected{Error::invalid_input}}
                                : decode_digest(*inventory);
    auto source_digest = source == nullptr ? Result<Bytes>{std::unexpected{Error::invalid_input}}
                                           : decode_digest(*source);
    if (version == nullptr || *version != 1U || complete == nullptr || !*complete ||
        no_retained == nullptr || !*no_retained || mappings == nullptr || mappings->empty() ||
        !inventory_digest.has_value() || !source_digest.has_value() ||
        *inventory_digest != metadata.inventory_digest ||
        *source_digest != metadata.source_digest) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<ExecutableActionMapping> result;
    result.reserve(mappings->size());
    for (const RuntimeJsonValue &value : *mappings) {
        const RuntimeJsonObject *const mapping = runtime_object(value);
        if (mapping == nullptr ||
            !runtime_exact_fields(*mapping, {"executable_path", "action_id", "argv1"})) {
            return std::unexpected{Error::invalid_input};
        }
        const std::string *const executable = runtime_required_string(*mapping, "executable_path");
        const std::string *const action = runtime_required_string(*mapping, "action_id");
        const std::string *const argv1 = runtime_required_string(*mapping, "argv1");
        if (executable == nullptr || action == nullptr || argv1 == nullptr) {
            return std::unexpected{Error::invalid_input};
        }
        ExecutableActionMapping entry{
            .executable_path = std::filesystem::path{*executable},
            .action_id = *action,
            .argv1 = *argv1,
            .reviewed = true,
        };
        if (!valid_path(entry.executable_path) ||
            entry.action_id != "org.freedesktop.policykit.exec" || contains_nul(entry.action_id) ||
            contains_nul(entry.argv1) || entry.executable_path.native().contains('|') ||
            entry.argv1.contains('|')) {
            return std::unexpected{Error::invalid_input};
        }
        result.push_back(std::move(entry));
    }
    std::ranges::sort(
        result, [](const ExecutableActionMapping &left, const ExecutableActionMapping &right) {
            if (left.executable_path != right.executable_path) {
                return left.executable_path.native() < right.executable_path.native();
            }
            return left.argv1 < right.argv1;
        });
    if (duplicate_mapping(result)) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

// The root-owned runtime manifest, enrollment, and review are the same trusted configuration
// boundary as RootPolicy. The manifest binds the frozen image to the source/review digests; the
// review digest and exact mapping set bind the review decision to that manifest. The image alone
// never authorizes an executable mapping.
[[nodiscard]] auto profile_id(const Bytes &image, const Bytes &verity) -> ProfileId;

auto runtime_eligibility_manifest_from_documents(
    const Bytes &metadata_contents, const Bytes &enrollment_contents, const Bytes &review_contents,
    const ImageMeasurement &image, const AuthorityInstance &authority) -> Result<ProfileManifest> {
    const auto metadata = parse_runtime_profile_metadata(metadata_contents);
    const auto enrollment = parse_enrollment(enrollment_contents);
    if (!metadata.has_value() || !enrollment.has_value()) {
        return std::unexpected{Error::denied};
    }
    Sha256 review_hasher;
    review_hasher.update(review_contents);
    const Bytes review_digest = review_hasher.finish();
    const auto review = parse_runtime_review(review_contents, *metadata);
    if (!review.has_value() || review_digest != metadata->review_digest ||
        enrollment->source_tree_digest != metadata->source_digest ||
        enrollment->review_evidence_digest != metadata->review_digest ||
        enrollment->mappings != *review) {
        return std::unexpected{Error::denied};
    }
    if (image.digest != metadata->image_digest || image.verity_digest != metadata->verity_digest ||
        profile_id(image.digest, image.verity_digest).value != metadata->profile.value ||
        metadata->profile.value != authority.profile.value ||
        image.digest != authority.policy_snapshot_digest ||
        image.verity_digest != authority.policy_snapshot_verity_digest ||
        image.device != authority.policy_snapshot_device ||
        image.inode != authority.policy_snapshot_inode) {
        return std::unexpected{Error::denied};
    }
    return ProfileManifest{
        .id = metadata->profile,
        .source_directories =
            {
                std::filesystem::path{expected_sources[0]},
                std::filesystem::path{expected_sources[1]},
                std::filesystem::path{expected_sources[2]},
                std::filesystem::path{expected_sources[3]},
                std::filesystem::path{expected_sources[4]},
                std::filesystem::path{expected_sources[5]},
                std::filesystem::path{expected_sources[6]},
                std::filesystem::path{expected_sources[7]},
            },
        .compiled_action_directory = std::filesystem::path{expected_sources[6]},
        .compiled_rules_directory = std::filesystem::path{expected_sources[7]},
        .source_build_path = "/usr/lib/polkit-1/polkitd",
        .image_path = runtime_profile_image_path,
        .enrollment_path = runtime_profile_enrollment_path,
        .review_evidence_path = runtime_profile_review_path,
        .source_tree_digest = metadata->source_digest,
        .image_digest = image.digest,
        .verity_digest = image.verity_digest,
        .reviewed_non_retention_evidence = review_digest,
        .mappings = enrollment->mappings,
        .capture_epoch = authority.policy_generation,
        .capture_boot_identity = authority.broker_boot_identity,
    };
}

auto load_runtime_eligibility_manifest(const AuthorityInstance &authority)
    -> Result<ProfileManifest> {
    const auto metadata_contents =
        read_regular_file(runtime_profile_manifest_path, true, Limits::maximum_frame_bytes);
    const auto enrollment_contents =
        read_regular_file(runtime_profile_enrollment_path, true, Limits::maximum_frame_bytes);
    const auto review_contents =
        read_regular_file(runtime_profile_review_path, true, Limits::maximum_frame_bytes);
    const auto image = measure_profile_image(runtime_profile_image_path);
    if (!metadata_contents.has_value() || !enrollment_contents.has_value() ||
        !review_contents.has_value() || !image.has_value()) {
        return std::unexpected{Error::denied};
    }
    return runtime_eligibility_manifest_from_documents(*metadata_contents, *enrollment_contents,
                                                       *review_contents, *image, authority);
}

auto collect_entries(const std::filesystem::path &source)
    -> Result<std::vector<std::filesystem::path>> {
    std::error_code error;
    std::vector<std::filesystem::path> entries;
    std::filesystem::recursive_directory_iterator iterator{source, error};
    if (error) {
        return std::unexpected{Error::unavailable};
    }
    const std::filesystem::recursive_directory_iterator end{};
    while (iterator != end) {
        entries.push_back(iterator->path());
        iterator.increment(error);
        if (error) {
            return std::unexpected{Error::unavailable};
        }
    }
    std::ranges::sort(
        entries, [&source](const std::filesystem::path &left, const std::filesystem::path &right) {
            return left.lexically_relative(source).generic_string() <
                   right.lexically_relative(source).generic_string();
        });
    return entries;
}

auto hash_entry(Sha256 &digest, const std::filesystem::path &source,
                const std::filesystem::path &entry) -> Result<void> {
    std::error_code error;
    const std::filesystem::file_status status = std::filesystem::symlink_status(entry, error);
    if (error || std::filesystem::is_symlink(status)) {
        return std::unexpected{Error::unsupported_operation};
    }
    digest.update(entry.lexically_relative(source).generic_string());
    digest.update("\n");
    if (std::filesystem::is_directory(status)) {
        digest.update("directory\n");
        return {};
    }
    if (!std::filesystem::is_regular_file(status)) {
        return std::unexpected{Error::unsupported_operation};
    }
    auto contents = read_regular_file(entry, false);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    // INVARIANT: the rule scanner interprets each regular file as the source bytes it hashes.
    const std::string content{reinterpret_cast<const char *>(contents->data()), contents->size()};
    if (entry.extension() == ".rules" &&
        std::ranges::any_of(unsupported_rule_tokens, [&content](const std::string_view token) {
            return content.contains(token);
        })) {
        return std::unexpected{Error::unsupported_operation};
    }
    digest.update("file\n");
    digest.update(*contents);
    return {};
}

auto hash_source_directory(Sha256 &digest, const std::filesystem::path &source,
                           const std::size_t source_index) -> Result<void> {
    std::error_code error;
    const std::filesystem::file_status status = std::filesystem::symlink_status(source, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        return std::unexpected{Error::unavailable};
    }
    digest.update("source:");
    digest.update(std::to_string(source_index));
    digest.update("\n");
    if (error == std::errc::no_such_file_or_directory ||
        status.type() == std::filesystem::file_type::not_found) {
        digest.update("absent\n");
        return {};
    }
    if (!std::filesystem::is_directory(status) || std::filesystem::is_symlink(status)) {
        return std::unexpected{Error::unsupported_operation};
    }
    auto entries = collect_entries(source);
    if (!entries.has_value()) {
        return std::unexpected{entries.error()};
    }
    for (const std::filesystem::path &entry : *entries) {
        auto result = hash_entry(digest, source, entry);
        if (!result.has_value()) {
            return result;
        }
    }
    return {};
}

auto source_tree_digest(const ProfileSources &sources) -> Result<Bytes> {
    Sha256 digest;
    for (std::size_t index = 0U; index < sources.source_directories.size(); ++index) {
        auto result = hash_source_directory(digest, sources.source_directories[index], index);
        if (!result.has_value()) {
            return std::unexpected{result.error()};
        }
    }
    return digest.finish();
}

auto verify_source_directories(
    const std::array<std::filesystem::path, policy_source_directory_count> &directories,
    const Bytes &expected_digest,
    const ProfileSourceVerification verification = ProfileSourceVerification::exact)
    -> Result<void> {
    if (expected_digest.size() != 32U || (verification != ProfileSourceVerification::exact &&
                                          verification != ProfileSourceVerification::closure)) {
        return std::unexpected{Error::denied};
    }
    const ProfileSources sources{
        .source_directories = directories,
        .compiled_action_directory = {},
        .compiled_rules_directory = {},
        .source_build_path = {},
        .image_path = {},
        .enrollment_path = {},
        .review_evidence_path = {},
    };
    const auto measured = source_tree_digest(sources);
    if (!measured.has_value() ||
        (verification == ProfileSourceVerification::exact && *measured != expected_digest)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto root_owned_source_entry(const std::filesystem::path &path,
                                           const bool source_directory) -> Result<void> {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0) {
        return errno == ENOENT && source_directory
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }
    const auto mode = static_cast<unsigned int>(metadata.st_mode);
    const auto unsafe_write_bits =
        static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH);
    if (metadata.st_uid != 0U || (mode & unsafe_write_bits) != 0U || S_ISLNK(metadata.st_mode) ||
        (!S_ISDIR(metadata.st_mode) && (!S_ISREG(metadata.st_mode) || metadata.st_nlink != 1U))) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto root_owned_source_tree(const std::filesystem::path &source) -> Result<void> {
    if (!source.is_absolute() || source.empty() || source != source.lexically_normal() ||
        !secure_root_ancestors(source)) {
        return std::unexpected{Error::denied};
    }
    const auto source_checked = root_owned_source_entry(source, true);
    if (!source_checked.has_value()) {
        return source_checked;
    }
    std::error_code status_error;
    const auto status = std::filesystem::symlink_status(source, status_error);
    if (status_error == std::errc::no_such_file_or_directory ||
        status.type() == std::filesystem::file_type::not_found) {
        return {};
    }
    if (status_error || !std::filesystem::is_directory(status)) {
        return std::unexpected{Error::denied};
    }
    const auto entries = collect_entries(source);
    if (!entries.has_value()) {
        return std::unexpected{entries.error()};
    }
    for (const std::filesystem::path &entry : *entries) {
        const auto checked = root_owned_source_entry(entry, false);
        if (!checked.has_value()) {
            return checked;
        }
    }
    return {};
}

auto measured_image(const std::filesystem::path &image) -> Result<ImageMeasurement> {
    struct stat expected_metadata{};
    if (::lstat(image.c_str(), &expected_metadata) != 0 || !S_ISREG(expected_metadata.st_mode) ||
        expected_metadata.st_uid != 0 || !secure_root_ancestors(image) ||
        (static_cast<unsigned int>(expected_metadata.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(image.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened_metadata{};
    if (::fstat(descriptor, &opened_metadata) != 0 ||
        opened_metadata.st_dev != expected_metadata.st_dev ||
        opened_metadata.st_ino != expected_metadata.st_ino) {
        (void)::close(descriptor);
        return std::unexpected{Error::denied};
    }
    Sha256 hasher;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        hasher.update(std::string_view{buffer.data(), static_cast<std::size_t>(count)});
    }
    alignas(fsverity_digest) std::array<unsigned char, sizeof(fsverity_digest) + 64U> measurement{};
    // INVARIANT: buffer is aligned and begins with fsverity_digest followed by flexible bytes.
    auto *const header = reinterpret_cast<fsverity_digest *>(measurement.data());
    header->digest_size = 64U;
    const int ioctl_result = ::ioctl(descriptor, FS_IOC_MEASURE_VERITY, header);
    const int close_result = ::close(descriptor);
    if (ioctl_result != 0 || close_result != 0 || header->digest_size != 32U) {
        return std::unexpected{Error::unavailable};
    }
    Bytes verity_digest;
    verity_digest.reserve(header->digest_size);
    for (std::size_t index = 0U; index < header->digest_size; ++index) {
        verity_digest.push_back(
            static_cast<std::byte>(measurement[sizeof(fsverity_digest) + index]));
    }
    return ImageMeasurement{
        .digest = hasher.finish(),
        .verity_digest = std::move(verity_digest),
        .device = static_cast<std::uint64_t>(opened_metadata.st_dev),
        .inode = static_cast<std::uint64_t>(opened_metadata.st_ino),
    };
}

auto profile_epoch() -> Result<PolicyGeneration> {
    const std::filesystem::path path{profile_epoch_path};
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0) {
        if (errno == ENOENT) {
            return 0U;
        }
        return std::unexpected{Error::unavailable};
    }
    auto contents = read_regular_file(path, true);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    return parse_epoch(*contents);
}

auto profile_id(const Bytes &image, const Bytes &verity) -> ProfileId {
    Bytes value = image;
    value.insert(value.end(), verity.begin(), verity.end());
    return ProfileId{.value = std::move(value)};
}

[[nodiscard]] auto offline_review_metadata(const Bytes &review, const Enrollment &enrollment,
                                           const ImageMeasurement &image)
    -> Result<RuntimeProfileMetadata> {
    const auto parsed = RuntimeJsonParser{review}.parse();
    const RuntimeJsonObject *const root = parsed.has_value() ? runtime_object(*parsed) : nullptr;
    const std::string *const inventory =
        root == nullptr ? nullptr : runtime_required_string(*root, "inventory_sha256");
    auto inventory_digest = inventory == nullptr
                                ? Result<Bytes>{std::unexpected{Error::invalid_input}}
                                : decode_digest(*inventory);
    Sha256 hasher;
    hasher.update(review);
    const Bytes review_digest = hasher.finish();
    if (!inventory_digest.has_value() || review_digest != enrollment.review_evidence_digest) {
        return std::unexpected{Error::denied};
    }
    return RuntimeProfileMetadata{
        .profile = profile_id(image.digest, image.verity_digest),
        .inventory_digest = std::move(*inventory_digest),
        .source_digest = enrollment.source_tree_digest,
        .review_digest = review_digest,
        .image_digest = image.digest,
        .verity_digest = image.verity_digest,
    };
}

[[nodiscard]] auto offline_inspection_from_documents(const Bytes &enrollment_contents,
                                                     const Bytes &review,
                                                     const ImageMeasurement &image)
    -> Result<OfflineProfileInspection> {
    const auto enrollment = parse_enrollment(enrollment_contents);
    if (!enrollment.has_value() || image.digest.size() != 32U ||
        image.verity_digest.size() != 32U) {
        return std::unexpected{Error::denied};
    }
    const auto metadata = offline_review_metadata(review, *enrollment, image);
    const auto reviewed =
        metadata.has_value()
            ? parse_runtime_review(review, *metadata)
            : Result<std::vector<ExecutableActionMapping>>{std::unexpected{metadata.error()}};
    if (!reviewed.has_value() || enrollment->mappings != *reviewed) {
        return std::unexpected{Error::denied};
    }
    return OfflineProfileInspection{
        .profile = metadata->profile,
        .source_tree_digest = enrollment->source_tree_digest,
        .image_digest = image.digest,
        .verity_digest = image.verity_digest,
        .review_evidence_digest = metadata->review_digest,
    };
}

} // namespace

auto capture_profile(const ProfileSources &sources) -> Result<ProfileManifest> {
    if (::geteuid() != 0 || !valid_sources(sources) || !valid_path(sources.image_path) ||
        !valid_path(sources.enrollment_path) || !valid_path(sources.review_evidence_path)) {
        return std::unexpected{Error::denied};
    }
    auto enrollment_contents = read_regular_file(sources.enrollment_path, true);
    auto review_evidence = read_regular_file(sources.review_evidence_path, true);
    if (!enrollment_contents.has_value() || !review_evidence.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto enrollment = parse_enrollment(*enrollment_contents);
    auto actual_source_tree = source_tree_digest(sources);
    auto actual_image = measured_image(sources.image_path);
    auto epoch = profile_epoch();
    auto boot = current_boot_identity();
    if (!enrollment.has_value() || !actual_source_tree.has_value() || !actual_image.has_value() ||
        !epoch.has_value() || !boot.has_value()) {
        return std::unexpected{Error::unsupported_operation};
    }
    Sha256 review_hasher;
    review_hasher.update(*review_evidence);
    Bytes review_digest = review_hasher.finish();
    if (enrollment->source_tree_digest != *actual_source_tree ||
        enrollment->review_evidence_digest != review_digest) {
        return std::unexpected{Error::denied};
    }
    return ProfileManifest{
        .id = profile_id(actual_image->digest, actual_image->verity_digest),
        .source_directories = sources.source_directories,
        .compiled_action_directory = sources.compiled_action_directory,
        .compiled_rules_directory = sources.compiled_rules_directory,
        .source_build_path = sources.source_build_path,
        .image_path = sources.image_path,
        .enrollment_path = sources.enrollment_path,
        .review_evidence_path = sources.review_evidence_path,
        .source_tree_digest = std::move(*actual_source_tree),
        .image_digest = std::move(actual_image->digest),
        .verity_digest = std::move(actual_image->verity_digest),
        .reviewed_non_retention_evidence = std::move(review_digest),
        .mappings = std::move(enrollment->mappings),
        .capture_epoch = *epoch,
        .capture_boot_identity = std::move(*boot),
    };
}

auto measure_profile_sources(const ProfileSources &sources) -> Result<Bytes> {
    if (!valid_sources(sources)) {
        return std::unexpected{Error::invalid_input};
    }
    return source_tree_digest(sources);
}

auto measure_root_owned_profile_sources(
    const std::array<std::filesystem::path, policy_source_directory_count> &source_directories)
    -> Result<Bytes> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    for (const std::filesystem::path &source : source_directories) {
        const auto checked = root_owned_source_tree(source);
        if (!checked.has_value()) {
            return std::unexpected{checked.error()};
        }
    }
    const ProfileSources sources{
        .source_directories = source_directories,
        .compiled_action_directory = {},
        .compiled_rules_directory = {},
        .source_build_path = {},
        .image_path = {},
        .enrollment_path = {},
        .review_evidence_path = {},
    };
    return source_tree_digest(sources);
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
auto verify_live_profile_source_directories_for_test(
    const std::array<std::filesystem::path, policy_source_directory_count> &source_directories,
    const Bytes &expected_digest) -> Result<void> {
    return verify_source_directories(source_directories, expected_digest);
}

auto measure_profile_source_directories_for_test(
    const std::array<std::filesystem::path, policy_source_directory_count> &source_directories)
    -> Result<Bytes> {
    const ProfileSources sources{
        .source_directories = source_directories,
        .compiled_action_directory = {},
        .compiled_rules_directory = {},
        .source_build_path = {},
        .image_path = {},
        .enrollment_path = {},
        .review_evidence_path = {},
    };
    return source_tree_digest(sources);
}
#endif

auto measure_profile_image(const std::filesystem::path &image) -> Result<ImageMeasurement> {
    if (::geteuid() != 0 || !valid_path(image)) {
        return std::unexpected{Error::denied};
    }
    return measured_image(image);
}

auto verify_live_profile_sources(const AuthorityInstance &authority,
                                 const ProfileSourceVerification verification) -> Result<void> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    const auto contents =
        read_regular_file(runtime_profile_manifest_path, true, Limits::maximum_frame_bytes);
    const auto metadata = contents.has_value()
                              ? parse_runtime_profile_metadata(*contents)
                              : Result<RuntimeProfileMetadata>{std::unexpected{Error::denied}};
    if (!metadata.has_value() || metadata->profile.value != authority.profile.value ||
        metadata->image_digest != authority.policy_snapshot_digest ||
        metadata->verity_digest != authority.policy_snapshot_verity_digest) {
        return std::unexpected{Error::denied};
    }
    std::array<std::filesystem::path, policy_source_directory_count> directories{};
    for (std::size_t index{}; index < directories.size(); ++index) {
        directories[index] = expected_sources[index];
    }
    for (const auto &source : directories) {
        if (!root_owned_source_tree(source).has_value()) {
            return std::unexpected{Error::denied};
        }
    }
    return verify_source_directories(directories, metadata->source_digest, verification);
}

auto inspect_profile_image(const ProfileSources &sources) -> Result<OfflineProfileInspection> {
    if (::geteuid() != 0 || !valid_path(sources.image_path) ||
        !valid_path(sources.enrollment_path) || !valid_path(sources.review_evidence_path)) {
        return std::unexpected{Error::denied};
    }
    const auto enrollment = read_regular_file(sources.enrollment_path, true);
    const auto review = read_regular_file(sources.review_evidence_path, true);
    const auto image = measured_image(sources.image_path);
    if (!enrollment.has_value() || !review.has_value() || !image.has_value()) {
        return std::unexpected{Error::denied};
    }
    return offline_inspection_from_documents(*enrollment, *review, *image);
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
auto inspect_profile_image_documents_for_test(const Bytes &enrollment, const Bytes &review,
                                              const ImageMeasurement &image)
    -> Result<OfflineProfileInspection> {
    return offline_inspection_from_documents(enrollment, review, image);
}
#endif

auto authority_record_digest(const std::string_view contents) -> Result<Bytes> {
    constexpr std::size_t maximum_authority_record_bytes{1'048'576U};
    if (contents.empty() || contents.size() > maximum_authority_record_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Sha256 hasher;
    hasher.update(contents);
    return hasher.finish();
}

auto current_boot_identity() -> Result<BootIdentity> {
    auto contents = read_regular_file("/proc/sys/kernel/random/boot_id", false);
    if (!contents.has_value() || contents->size() != 37U || contents->back() != std::byte{'\n'}) {
        return std::unexpected{Error::unavailable};
    }
    for (std::size_t index = 0; index < 36U; ++index) {
        const auto character =
            static_cast<char>(std::to_integer<unsigned char>((*contents)[index]));
        const bool separator = index == 8U || index == 13U || index == 18U || index == 23U;
        if ((separator && character != '-') || (!separator && hex_value(character) == 0xffU)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    Sha256 digest;
    digest.update(*contents);
    return BootIdentity{.value = digest.finish()};
}

auto current_profile_epoch() -> Result<PolicyGeneration> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    return profile_epoch();
}

VerifiedRuntimeEligibility::VerifiedRuntimeEligibility(
    ProfileId profile, BootIdentity boot, const PolicyGeneration generation,
    std::vector<ExecutableActionMapping> mappings) noexcept
    : profile_{std::move(profile)}, boot_{std::move(boot)}, generation_{generation},
      mappings_{std::move(mappings)} {}

auto VerifiedRuntimeEligibility::capture_active(const AuthorityInstance &authority)
    -> Result<VerifiedRuntimeEligibility> {
    if (!verify_instance(authority).has_value()) {
        std::cerr << "broker startup stage=eligibility-authority error="
                  << static_cast<int>(Error::denied) << '\n';
        return std::unexpected{Error::denied};
    }
    const auto manifest = load_runtime_eligibility_manifest(authority);
    if (!manifest.has_value()) {
        std::cerr << "broker startup stage=eligibility-metadata error="
                  << static_cast<int>(manifest.error()) << '\n';
        return std::unexpected{manifest.error()};
    }
    auto eligibility = bind_captured_profile(*manifest, authority);
    if (!eligibility.has_value()) {
        std::cerr << "broker startup stage=eligibility-binding error="
                  << static_cast<int>(eligibility.error()) << '\n';
        return std::unexpected{eligibility.error()};
    }
    return eligibility;
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
auto VerifiedRuntimeEligibility::runtime_eligibility_is_allowed_for_test(
    const Bytes &metadata, const Bytes &enrollment, const Bytes &review,
    const ImageMeasurement &image, const AuthorityInstance &authority, const Invocation &invocation)
    -> Result<bool> {
    const auto manifest =
        runtime_eligibility_manifest_from_documents(metadata, enrollment, review, image, authority);
    if (!manifest.has_value()) {
        return false;
    }
    const auto eligibility = bind_captured_profile(*manifest, authority);
    return eligibility.has_value() ? Result<bool>{eligibility->allows(invocation)}
                                   : Result<bool>{false};
}
#endif

auto VerifiedRuntimeEligibility::bind_captured_profile(const ProfileManifest &manifest,
                                                       const AuthorityInstance &authority)
    -> Result<VerifiedRuntimeEligibility> {
    if (manifest.id.value.size() != 64U || manifest.capture_boot_identity.value.size() != 32U ||
        manifest.mappings.empty() || manifest.id.value != authority.profile.value ||
        manifest.capture_boot_identity.value != authority.broker_boot_identity.value ||
        manifest.capture_epoch != authority.policy_generation) {
        return std::unexpected{Error::denied};
    }
    for (std::size_t index{}; index < manifest.mappings.size(); ++index) {
        const ExecutableActionMapping &mapping = manifest.mappings[index];
        if (!mapping.reviewed || !valid_path(mapping.executable_path) ||
            mapping.action_id != "org.freedesktop.policykit.exec" || mapping.argv1.empty() ||
            contains_nul(mapping.action_id) || contains_nul(mapping.argv1)) {
            return std::unexpected{Error::denied};
        }
        for (std::size_t other = index + 1U; other < manifest.mappings.size(); ++other) {
            if (mapping.executable_path == manifest.mappings[other].executable_path &&
                mapping.argv1 == manifest.mappings[other].argv1) {
                return std::unexpected{Error::denied};
            }
        }
    }
    return VerifiedRuntimeEligibility{manifest.id, manifest.capture_boot_identity,
                                      manifest.capture_epoch, manifest.mappings};
}

auto VerifiedRuntimeEligibility::allows(const Invocation &invocation) const noexcept -> bool {
    if (invocation.argv.empty() || invocation.argv.front() != invocation.executable.path) {
        return false;
    }
    return std::ranges::any_of(mappings_, [&invocation](const ExecutableActionMapping &mapping) {
        const std::string path = mapping.executable_path.native();
        const auto matches = [](const ByteView value, const std::string_view expected) {
            return value.size() == expected.size() &&
                   std::ranges::equal(value, expected, [](const std::byte byte, const char text) {
                       return std::to_integer<unsigned char>(byte) ==
                              static_cast<unsigned char>(text);
                   });
        };
        return matches(invocation.executable.path, path) &&
               matches(invocation.argv.front(), path) &&
               matches(invocation.argv.front(), mapping.argv1);
    });
}

auto VerifiedRuntimeEligibility::matches(const AuthorityInstance &authority) const noexcept
    -> bool {
    return profile_.value == authority.profile.value &&
           boot_.value == authority.broker_boot_identity.value &&
           generation_ == authority.policy_generation;
}

} // namespace omarchy::privilege
