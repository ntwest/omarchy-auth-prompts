#include "broker.hpp"

#include "approval_verification.hpp"
#include "authority_instance.hpp"
#include "interactive_exit.hpp"
#include "interactive_launch_wire.hpp"
#include "launcher.hpp"
#include "origin_preflight.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "requester_origin_proof.hpp"
#include "scope.hpp"
#include "seat_challenge_verifier.hpp"
#include "types.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <linux/sched.h>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <pwd.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {
static_assert(std::is_nothrow_move_constructible_v<VerifiedDirectQueuedPrepare>);
static_assert(std::is_nothrow_move_constructible_v<RootSelectedDirectQueuedRole>);
static_assert(std::is_nothrow_move_constructible_v<ChallengeDigest>);
static_assert(std::is_nothrow_move_constructible_v<RootValidatedDirectQueuedControllerCapability>);

constexpr UserId version_one_requester_uid{1000U};
constexpr char interactive_account_name[]{"ntw"};
constexpr std::string_view interactive_path{"/home/ntw/.local/bin:/usr/bin:/bin"};

struct InteractiveAccount final {
    std::string home;
    std::string shell;
};

[[nodiscard]] auto normalized_absolute_path(const std::string_view value) -> bool {
    if (value.empty() || value.front() != '/' || value.contains('\0')) {
        return false;
    }
    const std::filesystem::path path{value};
    return path.is_absolute() && path == path.lexically_normal();
}

[[nodiscard]] auto interactive_account() -> Result<InteractiveAccount> {
    constexpr std::size_t account_buffer_size{static_cast<std::size_t>(16U) * 1024U};
    std::array<char, account_buffer_size> buffer{};
    passwd record{};
    passwd *result{};
    const int lookup =
        ::getpwnam_r(interactive_account_name, &record, buffer.data(), buffer.size(), &result);
    if (lookup != 0 || result == nullptr || record.pw_uid != version_one_requester_uid ||
        record.pw_name == nullptr || std::string_view{interactive_account_name} != record.pw_name ||
        record.pw_dir == nullptr || record.pw_shell == nullptr ||
        !normalized_absolute_path(record.pw_dir) || !normalized_absolute_path(record.pw_shell)) {
        return std::unexpected{Error::denied};
    }
    return InteractiveAccount{
        .home = record.pw_dir,
        .shell = record.pw_shell,
    };
}

[[nodiscard]] auto environment_name(const std::string_view entry) -> std::string_view {
    const std::size_t separator = entry.find('=');
    return separator == std::string_view::npos ? std::string_view{} : entry.substr(0U, separator);
}

[[nodiscard]] auto environment_value(const std::string_view entry) -> std::string_view {
    const std::size_t separator = entry.find('=');
    return separator == std::string_view::npos ? std::string_view{} : entry.substr(separator + 1U);
}

[[nodiscard]] auto root_environment(const InteractiveAccount &account,
                                    const std::vector<std::string> &requested)
    -> Result<std::vector<std::string>> {
    const std::array<std::pair<std::string_view, std::string>, 5> fixed{
        std::pair{"HOME", account.home},
        std::pair{"USER", std::string{interactive_account_name}},
        std::pair{"LOGNAME", std::string{interactive_account_name}},
        std::pair{"SHELL", account.shell},
        std::pair{"PATH", std::string{interactive_path}},
    };
    std::vector<std::string> expanded;
    expanded.reserve(fixed.size() + requested.size());
    std::vector<std::string_view> supplied_names;
    supplied_names.reserve(requested.size());
    for (const auto &[name, value] : fixed) {
        expanded.push_back(std::string{name} + "=" + value);
    }
    for (const std::string &entry : requested) {
        const std::string_view name = environment_name(entry);
        const std::string_view value = environment_value(entry);
        if (name.empty()) {
            return std::unexpected{Error::invalid_input};
        }
        if (std::ranges::find(supplied_names, name) != supplied_names.end()) {
            return std::unexpected{Error::invalid_input};
        }
        supplied_names.push_back(name);
        const auto fixed_value = std::ranges::find_if(
            fixed, [&name](const auto &candidate) { return candidate.first == name; });
        if (fixed_value != fixed.end()) {
            if (value != fixed_value->second) {
                return std::unexpected{Error::denied};
            }
            continue;
        }
        if (name != "TERM" && name != "COLORTERM" && name != "LANG" && name != "TZ" &&
            !name.starts_with("LC_")) {
            return std::unexpected{Error::denied};
        }
        expanded.push_back(entry);
    }
    return expanded;
}

[[nodiscard]] auto shell_argv(const std::string_view shell) -> Argv {
    Bytes argument;
    argument.reserve(shell.size());
    for (const char character : shell) {
        argument.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return Argv{std::move(argument)};
}

template <typename Value>
[[nodiscard]] auto target_prepare_failure(const std::string_view stage, const Error error)
    -> Result<Value> {
    std::cerr << "broker target-prepare stage=" << stage << " error=" << static_cast<int>(error)
              << '\n';
    return std::unexpected{error};
}

[[nodiscard]] auto nonempty(const Bytes &value) noexcept -> bool { return !value.empty(); }

[[nodiscard]] auto valid_identity(const MachineIdentity &identity) noexcept -> bool {
    return nonempty(identity.pinned_key);
}

// Broker identities are decoded SSH public-key wire blobs, not host fingerprints or labels.
[[nodiscard]] auto valid_broker_identity(const MachineIdentity &identity) noexcept -> bool {
    constexpr std::size_t ed25519_wire_size{51U};
    constexpr std::array<unsigned char, 11> ed25519_name{
        's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9',
    };
    if (identity.pinned_key.size() != ed25519_wire_size ||
        std::to_integer<unsigned char>(identity.pinned_key[0]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[1]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[2]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[3]) != ed25519_name.size() ||
        std::to_integer<unsigned char>(identity.pinned_key[15]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[16]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[17]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[18]) != 32U) {
        return false;
    }
    for (std::size_t index{}; index < ed25519_name.size(); ++index) {
        if (std::to_integer<unsigned char>(identity.pinned_key[4U + index]) !=
            ed25519_name[index]) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto valid_key(const HardwareKeyFingerprint &key) noexcept -> bool {
    return nonempty(key.value);
}

template <std::size_t Size>
[[nodiscard]] auto random_nonzero(std::array<std::byte, Size> &output) -> Result<void> {
    for (unsigned int attempt{}; attempt < 8U; ++attempt) {
        std::size_t offset{};
        while (offset < output.size()) {
            const ssize_t received =
                ::getrandom(output.data() + offset, output.size() - offset, GRND_NONBLOCK);
            if (received < 0 && errno == EINTR) {
                continue;
            }
            if (received <= 0) {
                return std::unexpected{Error::unavailable};
            }
            offset += static_cast<std::size_t>(received);
        }
        if (std::ranges::any_of(output,
                                [](const std::byte value) { return value != std::byte{}; })) {
            return {};
        }
    }
    return std::unexpected{Error::unavailable};
}

[[nodiscard]] auto valid_hardware_public_key(const ByteView wire) -> bool {
    if (wire.size() < 4U * 3U + 26U + 32U + 7U || wire.size() > 512U) {
        return false;
    }
    std::size_t offset{};
    const auto next_field = [&wire, &offset] -> std::optional<ByteView> {
        if (wire.size() - offset < 4U) {
            return std::nullopt;
        }
        std::uint32_t length{};
        for (unsigned int index{}; index < 4U; ++index) {
            length = (length << 8U) | std::to_integer<std::uint8_t>(wire[offset++]);
        }
        if (length > wire.size() - offset) {
            return std::nullopt;
        }
        const ByteView field = wire.subspan(offset, length);
        offset += length;
        return field;
    };
    const auto type = next_field();
    const auto key = type.has_value() ? next_field() : std::nullopt;
    const auto application = key.has_value() ? next_field() : std::nullopt;
    const auto matches = [](const ByteView field, const std::string_view expected) {
        return field.size() == expected.size() &&
               std::ranges::equal(field, expected, [](const std::byte left, const char right) {
                   return std::to_integer<unsigned char>(left) == static_cast<unsigned char>(right);
               });
    };
    return type.has_value() && key.has_value() && application.has_value() &&
           matches(*type, "sk-ssh-ed25519@openssh.com") && key->size() == 32U &&
           std::ranges::any_of(*key, [](const std::byte byte) { return byte != std::byte{}; }) &&
           matches(*application, "ssh:ntw") && offset == wire.size();
}

[[nodiscard]] auto valid_fingerprint_text(const ByteView fingerprint) noexcept -> bool {
    constexpr std::array<std::byte, 7> prefix{
        std::byte{'S'}, std::byte{'H'}, std::byte{'A'}, std::byte{'2'},
        std::byte{'5'}, std::byte{'6'}, std::byte{':'},
    };
    if (fingerprint.size() != 50U ||
        !std::ranges::equal(fingerprint.first(prefix.size()), prefix)) {
        return false;
    }
    return std::ranges::all_of(fingerprint.subspan(prefix.size()), [](const std::byte value) {
        const auto character = std::to_integer<unsigned char>(value);
        return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
               (character >= '0' && character <= '9') || character == '+' || character == '/';
    });
}

[[nodiscard]] auto id_less(const RouteId &left, const RouteId &right) noexcept -> bool {
    return std::ranges::lexicographical_compare(left.value, right.value);
}

[[nodiscard]] auto has_duplicate_route(const std::vector<RouteEnrollment> &routes) -> bool {
    std::vector<RouteId> identifiers;
    identifiers.reserve(routes.size());
    for (const RouteEnrollment &route : routes) {
        identifiers.push_back(route.route.id);
    }
    std::ranges::sort(identifiers, id_less);
    return std::ranges::adjacent_find(identifiers, [](const RouteId &left, const RouteId &right) {
               return left.value == right.value;
           }) != identifiers.end();
}

[[nodiscard]] auto route_is_valid(const RouteEnrollment &enrollment,
                                  const RootPolicyConfiguration &configuration) noexcept -> bool {
    const Route &route = enrollment.route;
    return route.profile.value == configuration.profile.value &&
           route.policy_generation == configuration.policy_generation &&
           valid_identity(route.requester) && valid_identity(route.target) &&
           valid_identity(route.seat) && valid_broker_identity(enrollment.requester_broker) &&
           valid_broker_identity(enrollment.target_broker) &&
           valid_broker_identity(enrollment.seat_broker) && valid_key(route.selected_key) &&
           !enrollment.allowed_keys.empty() && !enrollment.caller_uids.empty() &&
           !enrollment.administrator_uids.empty() &&
           std::ranges::all_of(enrollment.caller_uids,
                               [](const UserId uid) { return uid == version_one_requester_uid; }) &&
           route.remaining_lifetime > std::chrono::nanoseconds{0} &&
           route.remaining_lifetime <= configuration.limits.maximum_route_lifetime &&
           std::ranges::any_of(enrollment.allowed_keys,
                               [&route](const HardwareKeyFingerprint &key) {
                                   return key.value == route.selected_key.value;
                               }) &&
           std::ranges::all_of(enrollment.allowed_keys, valid_key);
}

[[nodiscard]] auto displayed_key_is_used_by_a_route(const DisplayedHardwareKeyEnrollment &displayed,
                                                    const std::vector<RouteEnrollment> &routes)
    -> bool {
    return std::ranges::any_of(routes, [&displayed](const RouteEnrollment &route) {
        return std::ranges::any_of(route.allowed_keys,
                                   [&displayed](const HardwareKeyFingerprint &allowed) {
                                       return allowed.value == displayed.fingerprint.value;
                                   });
    });
}

[[nodiscard]] auto
displayed_keys_are_valid(const std::vector<DisplayedHardwareKeyEnrollment> &displayed,
                         const std::vector<RouteEnrollment> &routes) -> bool {
    if (displayed.empty()) {
        return true;
    }
    if (displayed.size() > Limits::maximum_allowed_keys) {
        return false;
    }
    const bool entries_valid = std::ranges::all_of(
        displayed, [&displayed, &routes](const DisplayedHardwareKeyEnrollment &entry) {
            return valid_key_label(entry.label) && valid_key(entry.fingerprint) &&
                   (entry.public_key.empty() ||
                    (valid_hardware_public_key(entry.public_key) &&
                     public_key_matches_fingerprint(entry.public_key, entry.fingerprint))) &&
                   displayed_key_is_used_by_a_route(entry, routes) &&
                   std::ranges::count_if(
                       displayed, [&entry](const DisplayedHardwareKeyEnrollment &other) {
                           return other.label == entry.label ||
                                  other.fingerprint.value == entry.fingerprint.value;
                       }) == 1;
        });
    return entries_valid && std::ranges::all_of(routes, [&displayed](const RouteEnrollment &route) {
               return route.allowed_keys.size() == displayed.size() &&
                      std::ranges::all_of(
                          displayed, [&route](const DisplayedHardwareKeyEnrollment &entry) {
                              return std::ranges::any_of(
                                  route.allowed_keys,
                                  [&entry](const HardwareKeyFingerprint &allowed) {
                                      return allowed.value == entry.fingerprint.value;
                                  });
                          });
           });
}

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::vector<std::pair<std::string, JsonValue>>;

struct JsonValue final {
    std::variant<std::string, std::uint64_t, bool, JsonArray, JsonObject> value;
};

class JsonParser final {
  public:
    explicit JsonParser(const ByteView input) : input_{input} {}

    [[nodiscard]] auto parse() -> Result<JsonValue> {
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
        while (position_ < input_.size() && std::isspace(static_cast<unsigned char>(peek())) != 0) {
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
            value.push_back(character);
        }
        return std::unexpected{Error::invalid_input};
    }

    [[nodiscard]] auto parse_number() -> Result<std::uint64_t> {
        std::uint64_t result{};
        const std::size_t start = position_;
        while (std::isdigit(static_cast<unsigned char>(peek())) != 0) {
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

    [[nodiscard]] auto parse_array() -> Result<JsonValue> {
        if (!consume('[')) {
            return std::unexpected{Error::invalid_input};
        }
        JsonArray values;
        skip_space();
        if (consume(']')) {
            return JsonValue{.value = std::move(values)};
        }
        for (;;) {
            skip_space();
            auto item = parse_value();
            if (!item.has_value()) {
                return std::unexpected{item.error()};
            }
            values.push_back(std::move(*item));
            skip_space();
            if (consume(']')) {
                return JsonValue{.value = std::move(values)};
            }
            if (!consume(',')) {
                return std::unexpected{Error::invalid_input};
            }
        }
    }

    [[nodiscard]] auto parse_object() -> Result<JsonValue> {
        if (!consume('{')) {
            return std::unexpected{Error::invalid_input};
        }
        JsonObject members;
        skip_space();
        if (consume('}')) {
            return JsonValue{.value = std::move(members)};
        }
        for (;;) {
            skip_space();
            auto key = parse_string();
            skip_space();
            if (!key.has_value() || !consume(':')) {
                return std::unexpected{Error::invalid_input};
            }
            skip_space();
            auto value = parse_value();
            if (!value.has_value()) {
                return std::unexpected{value.error()};
            }
            if (std::ranges::any_of(members,
                                    [&key](const auto &member) { return member.first == *key; })) {
                return std::unexpected{Error::invalid_input};
            }
            members.emplace_back(std::move(*key), std::move(*value));
            skip_space();
            if (consume('}')) {
                return JsonValue{.value = std::move(members)};
            }
            if (!consume(',')) {
                return std::unexpected{Error::invalid_input};
            }
        }
    }

    [[nodiscard]] auto consume_literal(const std::string_view literal) noexcept -> bool {
        if (input_.size() - position_ < literal.size()) {
            return false;
        }
        for (std::size_t index{}; index < literal.size(); ++index) {
            if (static_cast<char>(std::to_integer<unsigned char>(input_[position_ + index])) !=
                literal[index]) {
                return false;
            }
        }
        position_ += literal.size();
        return true;
    }

    [[nodiscard]] auto parse_value() -> Result<JsonValue> {
        switch (peek()) {
        case 't':
            return consume_literal("true")
                       ? Result<JsonValue>{JsonValue{.value = true}}
                       : Result<JsonValue>{std::unexpected{Error::invalid_input}};
        case 'f':
            return consume_literal("false")
                       ? Result<JsonValue>{JsonValue{.value = false}}
                       : Result<JsonValue>{std::unexpected{Error::invalid_input}};
        case '"': {
            auto value = parse_string();
            return value.has_value() ? Result<JsonValue>{JsonValue{.value = std::move(*value)}}
                                     : Result<JsonValue>{std::unexpected{value.error()}};
        }
        case '{':
            return parse_object();
        case '[':
            return parse_array();
        default: {
            auto value = parse_number();
            return value.has_value() ? Result<JsonValue>{JsonValue{.value = *value}}
                                     : Result<JsonValue>{std::unexpected{value.error()}};
        }
        }
    }

    ByteView input_;
    std::size_t position_{};
};

[[nodiscard]] auto as_object(const JsonValue &value) -> const JsonObject * {
    return std::get_if<JsonObject>(&value.value);
}

[[nodiscard]] auto as_array(const JsonValue &value) -> const JsonArray * {
    return std::get_if<JsonArray>(&value.value);
}

[[nodiscard]] auto as_string(const JsonValue &value) -> const std::string * {
    return std::get_if<std::string>(&value.value);
}

[[nodiscard]] auto as_number(const JsonValue &value) -> const std::uint64_t * {
    return std::get_if<std::uint64_t>(&value.value);
}

[[nodiscard]] auto as_bool(const JsonValue &value) -> const bool * {
    return std::get_if<bool>(&value.value);
}

[[nodiscard]] auto member(const JsonObject &object, const std::string_view name)
    -> const JsonValue * {
    const auto found =
        std::ranges::find_if(object, [name](const auto &item) { return item.first == name; });
    return found == object.end() ? nullptr : &found->second;
}

auto only_fields(const JsonObject &object, const std::initializer_list<std::string_view> allowed)
    -> bool {
    return std::ranges::all_of(object, [&allowed](const auto &entry) {
        return std::ranges::find(allowed, std::string_view{entry.first}) != allowed.end();
    });
}

[[nodiscard]] auto required_string(const JsonObject &object, const std::string_view name)
    -> Result<Bytes> {
    const JsonValue *const value = member(object, name);
    const std::string *const text = value == nullptr ? nullptr : as_string(*value);
    if (text == nullptr || text->empty()) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(text->size());
    for (const char character : *text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

// An absent field is false. A present field must be a JSON boolean.
[[nodiscard]] auto optional_bool(const JsonObject &object, const std::string_view name)
    -> Result<bool> {
    const JsonValue *const value = member(object, name);
    if (value == nullptr) {
        return false;
    }
    const bool *const flag = as_bool(*value);
    if (flag == nullptr) {
        return std::unexpected{Error::invalid_input};
    }
    return *flag;
}

[[nodiscard]] auto base64_value(const char character) -> std::optional<std::uint8_t> {
    if (character >= 'A' && character <= 'Z') {
        return static_cast<std::uint8_t>(character - 'A');
    }
    if (character >= 'a' && character <= 'z') {
        return static_cast<std::uint8_t>(character - 'a' + 26);
    }
    if (character >= '0' && character <= '9') {
        return static_cast<std::uint8_t>(character - '0' + 52);
    }
    if (character == '+') {
        return 62U;
    }
    if (character == '/') {
        return 63U;
    }
    return std::nullopt;
}

// JSON stores the printable OpenSSH form; the policy retains only its exact decoded wire blob.
[[nodiscard]] auto required_broker_public_key(const JsonObject &object, const std::string_view name)
    -> Result<Bytes> {
    constexpr std::string_view key_type{"ssh-ed25519"};
    constexpr std::size_t base64_size{68U};
    const JsonValue *const value = member(object, name);
    const std::string *const text = value == nullptr ? nullptr : as_string(*value);
    if (text == nullptr || text->size() != key_type.size() + 1U + base64_size ||
        !text->starts_with(key_type) || text->at(key_type.size()) != ' ') {
        return std::unexpected{Error::invalid_input};
    }
    Bytes decoded;
    decoded.reserve(51U);
    for (std::size_t index = key_type.size() + 1U; index < text->size(); index += 4U) {
        const auto first = base64_value(text->at(index));
        const auto second = base64_value(text->at(index + 1U));
        const auto third = base64_value(text->at(index + 2U));
        const auto fourth = base64_value(text->at(index + 3U));
        if (!first.has_value() || !second.has_value() || !third.has_value() ||
            !fourth.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        const std::uint32_t group = (static_cast<std::uint32_t>(*first) << 18U) |
                                    (static_cast<std::uint32_t>(*second) << 12U) |
                                    (static_cast<std::uint32_t>(*third) << 6U) |
                                    static_cast<std::uint32_t>(*fourth);
        decoded.push_back(static_cast<std::byte>(group >> 16U));
        decoded.push_back(static_cast<std::byte>(group >> 8U));
        decoded.push_back(static_cast<std::byte>(group));
    }
    const MachineIdentity identity{.pinned_key = decoded};
    return valid_broker_identity(identity) ? Result<Bytes>{std::move(decoded)}
                                           : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto required_hardware_public_key(const JsonObject &object,
                                                const std::string_view name) -> Result<Bytes> {
    constexpr std::string_view prefix{"sk-ssh-ed25519@openssh.com "};
    const JsonValue *const value = member(object, name);
    const std::string *const text = value == nullptr ? nullptr : as_string(*value);
    if (text == nullptr || !text->starts_with(prefix)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string_view encoded{text->data() + prefix.size(), text->size() - prefix.size()};
    if (encoded.empty() || encoded.size() > 1'024U || encoded.size() % 4U != 0U) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<unsigned char> input;
    input.reserve(encoded.size());
    for (const char character : encoded) {
        input.push_back(static_cast<unsigned char>(character));
    }
    std::vector<unsigned char> decoded(encoded.size() * 3U / 4U);
    const int length =
        EVP_DecodeBlock(decoded.data(), input.data(), static_cast<int>(input.size()));
    const std::size_t padding = encoded.ends_with("==") ? 2U : encoded.ends_with('=') ? 1U : 0U;
    if (std::cmp_less(length, padding)) {
        return std::unexpected{Error::invalid_input};
    }
    decoded.resize(static_cast<std::size_t>(length) - padding);
    std::vector<unsigned char> canonical(4U * ((decoded.size() + 2U) / 3U) + 1U);
    const int canonical_length =
        EVP_EncodeBlock(canonical.data(), decoded.data(), static_cast<int>(decoded.size()));
    if (std::cmp_not_equal(canonical_length, input.size()) ||
        !std::ranges::equal(input, std::span{canonical.data(), input.size()})) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes wire;
    wire.reserve(decoded.size());
    for (const unsigned char byte : decoded) {
        wire.push_back(static_cast<std::byte>(byte));
    }
    return valid_hardware_public_key(wire) ? Result<Bytes>{std::move(wire)}
                                           : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto required_number(const JsonObject &object, const std::string_view name)
    -> Result<std::uint64_t> {
    const JsonValue *const value = member(object, name);
    const auto *const number = value == nullptr ? nullptr : as_number(*value);
    return number == nullptr ? Result<std::uint64_t>{std::unexpected{Error::invalid_input}}
                             : Result<std::uint64_t>{*number};
}

[[nodiscard]] auto lowercase_hex_digit(const std::byte byte) -> unsigned int {
    const auto value = std::to_integer<unsigned char>(byte);
    if (value >= static_cast<unsigned char>('0') && value <= static_cast<unsigned char>('9')) {
        return value - static_cast<unsigned char>('0');
    }
    if (value >= static_cast<unsigned char>('a') && value <= static_cast<unsigned char>('f')) {
        return value - static_cast<unsigned char>('a') + 10U;
    }
    return 16U;
}

[[nodiscard]] auto required_hex_identity(const JsonObject &object, const std::string_view name,
                                         const std::size_t byte_count) -> Result<Bytes> {
    const auto text = required_string(object, name);
    if (!text.has_value() || text->size() != byte_count * 2U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(byte_count);
    for (std::size_t index{}; index < byte_count; ++index) {
        const unsigned int high = lowercase_hex_digit((*text)[index * 2U]);
        const unsigned int low = lowercase_hex_digit((*text)[index * 2U + 1U]);
        if (high > 15U || low > 15U) {
            return std::unexpected{Error::invalid_input};
        }
        result.push_back(static_cast<std::byte>((high << 4U) | low));
    }
    return result;
}

[[nodiscard]] auto parse_route_id(const Bytes &text) -> Result<RouteId> {
    if (text.size() != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    RouteId id;
    for (std::size_t index{}; index < id.value.size(); ++index) {
        const unsigned int high = lowercase_hex_digit(text[index * 2U]);
        const unsigned int low = lowercase_hex_digit(text[index * 2U + 1U]);
        if (high > 15U || low > 15U) {
            return std::unexpected{Error::invalid_input};
        }
        id.value[index] = static_cast<std::byte>((high << 4U) | low);
    }
    return id;
}

[[nodiscard]] auto parse_uids(const JsonObject &object, const std::string_view name)
    -> Result<std::vector<UserId>> {
    const JsonValue *const value = member(object, name);
    const JsonArray *const values = value == nullptr ? nullptr : as_array(*value);
    if (values == nullptr || values->empty()) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<UserId> result;
    result.reserve(values->size());
    for (const JsonValue &entry : *values) {
        const auto *const number = as_number(entry);
        if (number == nullptr || *number > std::numeric_limits<UserId>::max() ||
            std::ranges::find(result, static_cast<UserId>(*number)) != result.end()) {
            return std::unexpected{Error::invalid_input};
        }
        result.push_back(static_cast<UserId>(*number));
    }
    return result;
}

[[nodiscard]] auto parse_keys(const JsonObject &object)
    -> Result<std::vector<HardwareKeyFingerprint>> {
    const JsonValue *const value = member(object, "allowed_keys");
    const JsonArray *const values = value == nullptr ? nullptr : as_array(*value);
    if (values == nullptr || values->empty()) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<HardwareKeyFingerprint> result;
    result.reserve(values->size());
    for (const JsonValue &entry : *values) {
        const auto *const text = as_string(entry);
        if (text == nullptr || text->empty()) {
            return std::unexpected{Error::invalid_input};
        }
        HardwareKeyFingerprint key{.value = {}};
        for (const char character : *text) {
            key.value.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
        }
        if (!valid_fingerprint_text(key.value) ||
            std::ranges::any_of(result, [&key](const HardwareKeyFingerprint &candidate) {
                return candidate.value == key.value;
            })) {
            return std::unexpected{Error::invalid_input};
        }
        result.push_back(std::move(key));
    }
    return result;
}

// A missing field is pin. Only the exact strings pin and touch are accepted.
[[nodiscard]] auto optional_approval_factor(const JsonObject &object) -> Result<ApprovalFactor> {
    const JsonValue *const value = member(object, "approval");
    if (value == nullptr) {
        return ApprovalFactor::pin;
    }
    const std::string *const text = as_string(*value);
    if (text != nullptr && *text == "pin") {
        return ApprovalFactor::pin;
    }
    if (text != nullptr && *text == "touch") {
        return ApprovalFactor::touch;
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto parse_displayed_keys(const JsonArray &values)
    -> Result<std::vector<DisplayedHardwareKeyEnrollment>> {
    if (values.size() < 2U || values.size() > Limits::maximum_allowed_keys) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<DisplayedHardwareKeyEnrollment> result;
    result.reserve(values.size());
    for (const JsonValue &value : values) {
        const JsonObject *const displayed_key = as_object(value);
        if (displayed_key == nullptr ||
            !only_fields(*displayed_key, {"label", "fingerprint", "public_key", "approval"})) {
            return std::unexpected{Error::invalid_input};
        }
        const auto label = required_string(*displayed_key, "label");
        const auto fingerprint = required_string(*displayed_key, "fingerprint");
        const auto public_key = required_hardware_public_key(*displayed_key, "public_key");
        const auto approval = optional_approval_factor(*displayed_key);
        if (!label.has_value() || !fingerprint.has_value() || !public_key.has_value() ||
            !approval.has_value() || !valid_key_label(*label) ||
            !valid_fingerprint_text(*fingerprint) ||
            !public_key_matches_fingerprint(*public_key, {.value = *fingerprint})) {
            return std::unexpected{Error::invalid_input};
        }
        result.push_back({
            .label = *label,
            .fingerprint = {.value = *fingerprint},
            .public_key = *public_key,
            .approval = *approval,
        });
    }
    return result;
}

auto append_u32(Bytes &target, const std::size_t value) -> bool {
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    const auto narrow = static_cast<std::uint32_t>(value);
    for (int shift = 24; shift >= 0; shift -= 8) {
        target.push_back(static_cast<std::byte>(narrow >> static_cast<unsigned int>(shift)));
    }
    return true;
}

auto append_field(Bytes &target, const ByteView field) -> bool {
    if (!append_u32(target, field.size())) {
        return false;
    }
    target.insert(target.end(), field.begin(), field.end());
    return true;
}

auto append_identity(Bytes &target, const ProcessIdentity identity) -> void {
    for (const std::uint64_t value : {
             static_cast<std::uint64_t>(identity.uid),
             static_cast<std::uint64_t>(identity.pid),
             identity.start_identity,
         }) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            target.push_back(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)));
        }
    }
}

auto append_origin_field(Bytes &target, const ByteView field) -> bool {
    constexpr std::size_t length_prefix_bytes{sizeof(std::uint32_t)};
    if (field.empty() || target.size() > Limits::maximum_frame_bytes - length_prefix_bytes ||
        field.size() > Limits::maximum_frame_bytes - target.size() - length_prefix_bytes) {
        return false;
    }
    return append_field(target, field);
}

class OriginRecordReader final {
  public:
    explicit OriginRecordReader(const ByteView record) : record_{record} {}

    [[nodiscard]] auto take(const std::size_t size) -> std::optional<ByteView> {
        if (size > record_.size() - offset_) {
            return std::nullopt;
        }
        const ByteView value = record_.subspan(offset_, size);
        offset_ += size;
        return value;
    }

    [[nodiscard]] auto u32() -> std::optional<std::uint32_t> {
        const auto value = take(sizeof(std::uint32_t));
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::uint32_t result{};
        for (const std::byte byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint32_t>(byte);
        }
        return result;
    }

    [[nodiscard]] auto u64() -> std::optional<std::uint64_t> {
        const auto value = take(sizeof(std::uint64_t));
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::uint64_t result{};
        for (const std::byte byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint64_t>(byte);
        }
        return result;
    }

    [[nodiscard]] auto field() -> std::optional<Bytes> {
        const auto size = u32();
        const auto value = size.has_value() ? take(*size) : std::nullopt;
        return value.has_value() ? std::optional<Bytes>{Bytes{value->begin(), value->end()}}
                                 : std::nullopt;
    }

    [[nodiscard]] auto finished() const noexcept -> bool { return offset_ == record_.size(); }

  private:
    ByteView record_;
    std::size_t offset_{};
};

template <std::size_t Size>
[[nodiscard]] auto origin_identifier(OriginRecordReader &reader)
    -> std::optional<std::array<std::byte, Size>> {
    const auto source = reader.take(Size);
    if (!source.has_value()) {
        return std::nullopt;
    }
    std::array<std::byte, Size> result{};
    std::ranges::copy(*source, result.begin());
    return result;
}

using MonotonicClock = std::chrono::steady_clock;

[[nodiscard]] auto milliseconds_until(const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    const auto remaining = deadline - MonotonicClock::now();
    if (remaining <= MonotonicClock::duration::zero()) {
        return std::nullopt;
    }
    const auto rounded = std::chrono::ceil<std::chrono::milliseconds>(remaining);
    if (rounded.count() > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(rounded.count());
}

[[nodiscard]] auto wait_for_descriptor(const int descriptor, const short events,
                                       const MonotonicClock::time_point deadline) -> bool {
    for (;;) {
        const auto timeout = milliseconds_until(deadline);
        if (!timeout.has_value()) {
            return false;
        }
        pollfd ready{.fd = descriptor, .events = events, .revents = 0};
        const int polled = ::poll(&ready, 1U, *timeout);
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        return polled > 0;
    }
}

auto write_all_until(const int descriptor, const ByteView contents,
                     const MonotonicClock::time_point deadline) -> bool {
    std::size_t offset{};
    while (offset < contents.size()) {
        if (!wait_for_descriptor(descriptor, POLLOUT, deadline)) {
            return false;
        }
        const auto count =
            ::send(descriptor, contents.data() + offset, contents.size() - offset, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto reap_child_now(const int child) -> Result<std::optional<int>> {
    int status{};
    constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
    const int waited = ::waitpid(child, &status, do_not_block);
    if (waited == child) {
        return std::optional<int>{status};
    }
    if (waited < 0 && errno != EINTR) {
        return std::unexpected{Error::unavailable};
    }
    return std::optional<int>{};
}

[[nodiscard]] auto reap_child_until(const int child_pidfd, const int child,
                                    const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    for (;;) {
        const auto reaped = reap_child_now(child);
        if (!reaped.has_value()) {
            return std::nullopt;
        }
        if (reaped->has_value()) {
            return *reaped;
        }
        if (!wait_for_descriptor(child_pidfd, POLLIN, deadline)) {
            return std::nullopt;
        }
    }
}

auto terminate_and_reap(const int child_pidfd, const int child) -> void {
    constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    (void)::syscall(SYS_pidfd_send_signal, child_pidfd, kill_signal, nullptr, 0U);
    (void)reap_child_until(child_pidfd, child, MonotonicClock::now() + cleanup_timeout);
}

[[nodiscard]] auto terminate_and_reap_relay(const RootValidatedRelayCapability &capability)
    -> Result<void> {
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    const long signalled =
        ::syscall(SYS_pidfd_send_signal, capability.pidfd(), kill_signal, nullptr, 0U);
    if (signalled != 0 && errno != ESRCH) {
        return std::unexpected{Error::unavailable};
    }
    constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
    const auto deadline = MonotonicClock::now() + cleanup_timeout;
    for (;;) {
        int status{};
        constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
        const int reaped = ::waitpid(capability.scope().launcher.pid, &status, do_not_block);
        if (reaped == capability.scope().launcher.pid || (reaped < 0 && errno == ECHILD)) {
            return {};
        }
        if (reaped < 0 && errno == EINTR) {
            continue;
        }
        if (reaped < 0 || !wait_for_descriptor(capability.pidfd(), POLLIN, deadline)) {
            return std::unexpected{Error::unavailable};
        }
    }
}

auto read_all(const int descriptor, const MonotonicClock::time_point deadline) -> Result<Bytes> {
    constexpr std::size_t maximum_response_bytes = Limits::maximum_frame_bytes + 8'192U;
    Bytes contents;
    std::array<std::byte, 4096> buffer{};
    for (;;) {
        if (!wait_for_descriptor(descriptor, POLLIN, deadline)) {
            return std::unexpected{Error::unavailable};
        }
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            return contents;
        }
        const auto read_size = static_cast<std::size_t>(count);
        if (read_size > maximum_response_bytes - contents.size()) {
            return std::unexpected{Error::unavailable};
        }
        contents.insert(contents.end(), buffer.begin(),
                        buffer.begin() + static_cast<std::ptrdiff_t>(count));
    }
}

auto response_matches(const ByteView response, const ByteView key, const ByteView record,
                      const SignedPurpose purpose) -> bool {
    const std::array<std::byte, 6> prefix{
        std::byte{'P'}, std::byte{'V'},
        std::byte{'F'}, std::byte{'Y'},
        std::byte{1},   static_cast<std::byte>(static_cast<std::uint8_t>(purpose) + 1U),
    };
    if (response.size() < prefix.size() ||
        !std::ranges::equal(response.first(prefix.size()), prefix)) {
        return false;
    }
    std::size_t cursor = prefix.size();
    const auto parse = [&response, &cursor](const ByteView expected) -> bool {
        if (response.size() - cursor < 4U) {
            return false;
        }
        std::uint32_t size{};
        for (unsigned int index{}; index < 4U; ++index) {
            size = (size << 8U) | std::to_integer<std::uint8_t>(response[cursor++]);
        }
        if (size != expected.size() || response.size() - cursor < size) {
            return false;
        }
        const bool equal = std::ranges::equal(response.subspan(cursor, size), expected);
        cursor += size;
        return equal;
    };
    return parse(key) && parse(record) && cursor == response.size();
}

auto secure_root_ancestors(const std::filesystem::path &path) -> bool {
    const std::filesystem::path parent = path.parent_path();
    if (!parent.is_absolute()) {
        return false;
    }
    int descriptor = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    for (const std::filesystem::path &component : parent.relative_path()) {
        const std::string name = component.string();
        const int child =
            ::openat(descriptor, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        (void)::close(descriptor);
        if (child < 0) {
            return false;
        }
        struct stat metadata{};
        if (::fstat(child, &metadata) != 0 || !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0 ||
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
            (void)::close(child);
            return false;
        }
        descriptor = child;
    }
    (void)::close(descriptor);
    return true;
}

[[nodiscard]] auto secure_root_file(const std::filesystem::path &path, const bool private_key)
    -> bool {
    struct stat metadata{};
    return path.is_absolute() && ::lstat(path.c_str(), &metadata) == 0 &&
           S_ISREG(metadata.st_mode) && metadata.st_uid == 0 && secure_root_ancestors(path) &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
           (!private_key ||
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IRWXG) | static_cast<unsigned int>(S_IRWXO))) == 0U);
}

template <std::size_t Size>
[[nodiscard]] auto all_zero(const std::array<std::byte, Size> &value) -> bool {
    return std::ranges::all_of(value, [](const std::byte byte) { return byte == std::byte{0}; });
}

[[nodiscard]] auto challenge_matches_enrollment(const RootPolicy &policy,
                                                const Challenge &challenge)
    -> const RouteEnrollment * {
    const RouteEnrollment *const enrollment = policy.find_route(challenge.route_id);
    if (enrollment == nullptr || challenge.protocol_version != 1U ||
        challenge.purpose != SignedPurpose::challenge || challenge.execution_uid != 0U ||
        challenge.caller.pid <= 0 || challenge.caller.start_identity == 0U ||
        all_zero(challenge.request_id.value) || all_zero(challenge.nonce.value) ||
        challenge.approval_deadline <= std::chrono::nanoseconds{0} ||
        challenge.approval_deadline > policy.limits().maximum_approval_lifetime ||
        challenge.broker_boot_identity.value != policy.boot_identity().value ||
        challenge.policy_generation != policy.policy_generation() ||
        challenge.policy_generation != enrollment->route.policy_generation ||
        challenge.requester.pinned_key != enrollment->route.requester.pinned_key ||
        challenge.target.pinned_key != enrollment->route.target.pinned_key ||
        challenge.seat.pinned_key != enrollment->route.seat.pinned_key ||
        !valid_broker_identity(enrollment->target_broker) ||
        std::ranges::find(enrollment->caller_uids, challenge.caller.uid) ==
            enrollment->caller_uids.end() ||
        !std::ranges::any_of(enrollment->allowed_keys, [&challenge](const auto &key) {
            return key.value == challenge.selected_key.value;
        })) {
        return nullptr;
    }
    return enrollment;
}

[[nodiscard]] auto administrator_policy_for(const RouteEnrollment &enrollment) -> Bytes {
    Bytes result;
    result.reserve(enrollment.administrator_uids.size() * 11U);
    for (const UserId uid : enrollment.administrator_uids) {
        if (!result.empty()) {
            result.push_back(std::byte{','});
        }
        for (const char digit : std::to_string(uid)) {
            result.push_back(static_cast<std::byte>(static_cast<unsigned char>(digit)));
        }
    }
    return result;
}

[[nodiscard]] auto challenge_v2_matches_claim(const RootPolicy &policy,
                                              const ChallengeV2 &challenge,
                                              const VerifiedOriginPreflight &claim)
    -> const RouteEnrollment * {
    const RouteEnrollment *const enrollment = policy.find_route(challenge.route_id);
    const auto invocation = invocation_digest(challenge.invocation);
    const auto origin_record = encode_origin_attestation_record(claim.attestation());
    const auto origin_binding =
        origin_record.has_value()
            ? origin_proof_binding_digest(*origin_record, claim.attestation().signature)
            : Result<OriginProofBindingDigest>{std::unexpected{Error::invalid_input}};
    const auto wire_boot = canonical_wire_boot_identity(policy.boot_identity());
    const bool boot_matches =
        wire_boot.has_value() && challenge.broker_boot_identity.value == wire_boot->value &&
        claim.preflight().target_boot_identity.value == policy.boot_identity().value;
    const Bytes administrators =
        enrollment == nullptr ? Bytes{} : administrator_policy_for(*enrollment);
    if (enrollment == nullptr || !invocation.has_value() || !origin_record.has_value() ||
        !origin_binding.has_value() ||
        !onward_challenge_keys_match_route(
            *enrollment, challenge,
            approval_verification_from_shell_toml(approval_verification_shell_path)) ||
        challenge.execution_uid != 0U || challenge.attested_original_caller.uid == 0U ||
        challenge.attested_original_caller.pid <= 0 ||
        challenge.attested_original_caller.start_identity == 0U ||
        all_zero(challenge.request_id.value) || all_zero(challenge.target_nonce.value) ||
        challenge.approval_deadline <= std::chrono::nanoseconds{0} ||
        challenge.approval_deadline > policy.limits().maximum_approval_lifetime ||
        challenge.approval_deadline > enrollment->route.remaining_lifetime || !boot_matches ||
        challenge.policy_generation != policy.policy_generation() ||
        challenge.policy_generation != enrollment->route.policy_generation ||
        challenge.requester.pinned_key != enrollment->route.requester.pinned_key ||
        challenge.target.pinned_key != enrollment->route.target.pinned_key ||
        challenge.seat.pinned_key != enrollment->route.seat.pinned_key ||
        challenge.administrator_policy.digest != administrators ||
        !valid_broker_identity(enrollment->target_broker) ||
        std::ranges::find(enrollment->caller_uids, challenge.attested_original_caller.uid) ==
            enrollment->caller_uids.end() ||
        claim.preflight().request_id.value != challenge.request_id.value ||
        claim.preflight().route_id.value != challenge.route_id.value ||
        claim.preflight().target_nonce.value != challenge.target_nonce.value ||
        claim.preflight().policy_generation != challenge.policy_generation ||
        claim.preflight().invocation_digest.value != invocation->value ||
        claim.original_caller().uid != challenge.attested_original_caller.uid ||
        claim.original_caller().pid != challenge.attested_original_caller.pid ||
        claim.original_caller().start_identity !=
            challenge.attested_original_caller.start_identity ||
        claim.requester_broker().pinned_key != enrollment->requester_broker.pinned_key ||
        claim.attestation().route_id.value != claim.preflight().route_id.value ||
        claim.attestation().request_id.value != claim.preflight().request_id.value ||
        claim.attestation().target_nonce.value != claim.preflight().target_nonce.value ||
        claim.attestation().requester_caller.uid != claim.original_caller().uid ||
        claim.attestation().requester_caller.pid != claim.original_caller().pid ||
        claim.attestation().requester_caller.start_identity !=
            claim.original_caller().start_identity ||
        claim.attestation().invocation_digest.value != claim.preflight().invocation_digest.value ||
        claim.attestation().requester_broker.pinned_key != claim.requester_broker().pinned_key ||
        claim.attestation().signature.empty() || claim.origin_record() != *origin_record ||
        claim.origin_proof_binding().value != origin_binding->value ||
        challenge.origin_proof_binding.value != claim.origin_proof_binding().value) {
        return nullptr;
    }
    return enrollment;
}

[[nodiscard]] auto signing_purpose_text(const SignedPurpose purpose) noexcept -> const char * {
    switch (purpose) {
    case SignedPurpose::origin:
        return "origin";
    case SignedPurpose::challenge:
        return "challenge";
    case SignedPurpose::challenge_v2:
        return "challenge-v2";
    case SignedPurpose::challenge_v4:
        return "challenge-v4";
    case SignedPurpose::route:
    case SignedPurpose::approval:
    case SignedPurpose::approval_v2:
    case SignedPurpose::approval_v4:
        return nullptr;
    }
    return nullptr;
}

[[nodiscard]] auto invoke_broker_signer(const std::filesystem::path &private_key,
                                        const ByteView frame, const SignedPurpose purpose)
    -> Result<Bytes> {
    constexpr char helper[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
    constexpr auto signing_timeout = std::chrono::seconds{5};
    const char *const purpose_text = signing_purpose_text(purpose);
    if (::geteuid() != 0 || !secure_root_file(helper, false) ||
        !secure_root_file(private_key, true) || purpose_text == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto deadline = MonotonicClock::now() + signing_timeout;
    std::array<int, 2> input{};
    std::array<int, 2> output{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, input.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    if (::pipe2(output.data(), O_CLOEXEC) != 0) {
        (void)::close(input[0]);
        (void)::close(input[1]);
        return std::unexpected{Error::unavailable};
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
    char purpose_option[] = "--purpose";
    char key_option[] = "--key";
    std::string key_path = private_key.string();
    std::string purpose_argument{purpose_text};
    char *const arguments[]{
        executable, purpose_option, purpose_argument.data(), key_option, key_path.data(), nullptr,
    };
    char *const environment[]{nullptr};
    std::array<int, 1> child_pidfd_storage{-1};
    clone_args child_settings{};
    child_settings.flags = CLONE_PIDFD;
    child_settings.pidfd = std::bit_cast<std::uintptr_t>(child_pidfd_storage.data());
    constexpr int child_exit_signal = 17; // SIGCHLD, checked by CMake for this target.
    child_settings.exit_signal = child_exit_signal;
    const long spawned = ::syscall(SYS_clone3, &child_settings, sizeof(child_settings));
    if (spawned == 0) {
        if (::dup2(input[0], STDIN_FILENO) < 0 || ::dup2(output[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        const int null_descriptor = ::open("/dev/null", O_WRONLY);
        if (null_descriptor < 0 || ::dup2(null_descriptor, STDERR_FILENO) < 0 ||
            ::syscall(SYS_close_range, 3U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
            _exit(127);
        }
        ::execve(helper, arguments, environment);
        _exit(127);
    }
    (void)::close(input[0]);
    (void)::close(output[1]);
    if (spawned < 0) {
        (void)::close(input[1]);
        (void)::close(output[0]);
        return std::unexpected{Error::unavailable};
    }
    const int child = static_cast<int>(spawned);
    const int child_pidfd = child_pidfd_storage.front();
    const bool sent = write_all_until(input[1], frame, deadline);
    (void)::close(input[1]);
    const auto signature =
        sent ? read_all(output[0], deadline) : Result<Bytes>{std::unexpected{Error::unavailable}};
    (void)::close(output[0]);
    const auto status =
        signature.has_value() ? reap_child_until(child_pidfd, child, deadline) : std::nullopt;
    if (!signature.has_value() || !status.has_value()) {
        terminate_and_reap(child_pidfd, child);
        (void)::close(child_pidfd);
        return std::unexpected{Error::unavailable};
    }
    (void)::close(child_pidfd);
    if (*status != 0 || signature->empty() || signature->size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::denied};
    }
    return signature;
}

auto verify_broker_signature(const ByteView key, const ByteView record, const ByteView signature,
                             const SignedPurpose purpose) -> Result<void> {
    constexpr char helper[] = "/usr/libexec/omarchy-privilege/privilege-verify";
    constexpr auto verifier_timeout = std::chrono::seconds{5};
    const char *const purpose_text = signing_purpose_text(purpose);
    if (purpose_text == nullptr || !secure_root_file(helper, false)) {
        return std::unexpected{Error::denied};
    }
    const auto deadline = MonotonicClock::now() + verifier_timeout;
    std::array<int, 2> input{};
    std::array<int, 2> output{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, input.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    if (::pipe2(output.data(), O_CLOEXEC) != 0) {
        (void)::close(input[0]);
        (void)::close(input[1]);
        return std::unexpected{Error::unavailable};
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-verify";
    char role_option[] = "--role";
    char role[] = "broker";
    char purpose_option[] = "--purpose";
    std::string purpose_argument{purpose_text};
    char *const arguments[]{
        executable, role_option, role, purpose_option, purpose_argument.data(), nullptr,
    };
    char *const environment[]{nullptr};
    std::array<int, 1> child_pidfd_storage{-1};
    clone_args child_settings{};
    child_settings.flags = CLONE_PIDFD;
    child_settings.pidfd = std::bit_cast<std::uintptr_t>(child_pidfd_storage.data());
    constexpr int child_exit_signal = 17; // SIGCHLD, checked by CMake for this target.
    child_settings.exit_signal = child_exit_signal;
    const long spawned = ::syscall(SYS_clone3, &child_settings, sizeof(child_settings));
    if (spawned == 0) {
        if (::dup2(input[0], STDIN_FILENO) < 0 || ::dup2(output[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        const int null_descriptor = ::open("/dev/null", O_WRONLY);
        if (null_descriptor < 0 || ::dup2(null_descriptor, STDERR_FILENO) < 0 ||
            ::syscall(SYS_close_range, 3U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
            _exit(127);
        }
        ::execve(helper, arguments, environment);
        _exit(127);
    }
    (void)::close(input[0]);
    (void)::close(output[1]);
    if (spawned < 0) {
        (void)::close(input[1]);
        (void)::close(output[0]);
        return std::unexpected{Error::unavailable};
    }
    const int child = static_cast<int>(spawned);
    const int child_pidfd = child_pidfd_storage.front();
    Bytes request{
        std::byte{'P'}, std::byte{'V'},
        std::byte{'R'}, std::byte{'Q'},
        std::byte{1},   static_cast<std::byte>(static_cast<std::uint8_t>(purpose) + 1U),
    };
    const bool complete = append_field(request, key) && append_field(request, record) &&
                          append_field(request, signature);
    const bool sent = complete && write_all_until(input[1], request, deadline);
    (void)::close(input[1]);
    const auto response =
        sent ? read_all(output[0], deadline) : Result<Bytes>{std::unexpected{Error::unavailable}};
    (void)::close(output[0]);
    const auto status =
        response.has_value() ? reap_child_until(child_pidfd, child, deadline) : std::nullopt;
    if (!response.has_value() || !status.has_value()) {
        terminate_and_reap(child_pidfd, child);
        (void)::close(child_pidfd);
        return std::unexpected{Error::denied};
    }
    (void)::close(child_pidfd);
    if (*status != 0 || !response_matches(*response, key, record, purpose)) {
        return std::unexpected{Error::denied};
    }
    return {};
}
} // namespace

// A v2 challenge fixes one of the route's keys. A v4 challenge lists the route's set, or one
// member of it. PIN mode allows that list only on a route flagged for key choice. Touch mode
// allows it while the flag stays off.
auto onward_challenge_keys_match_route(const RouteEnrollment &enrollment,
                                       const ChallengeV2 &challenge,
                                       const ApprovalVerification mode) -> bool {
    if (challenge.protocol_version == 4U) {
        const bool listed = enrollment.seat_key_choice || mode == ApprovalVerification::touch;
        return challenge.purpose == SignedPurpose::challenge_v4 && listed &&
               challenge.selected_key.value.empty() &&
               onward_list_matches_route(enrollment, challenge);
    }
    return challenge.protocol_version == 2U && challenge.purpose == SignedPurpose::challenge_v2 &&
           std::ranges::any_of(enrollment.allowed_keys, [&challenge](const auto &key) {
               return key.value == challenge.selected_key.value;
           });
}

RootPolicy::RootPolicy(BootIdentity boot_identity, ProfileId profile,
                       const PolicyGeneration policy_generation, BrokerLimits limits,
                       std::vector<RouteEnrollment> routes,
                       std::vector<DisplayedHardwareKeyEnrollment> displayed_keys) noexcept
    : boot_identity_{std::move(boot_identity)}, profile_{std::move(profile)},
      policy_generation_{policy_generation}, limits_{limits}, routes_{std::move(routes)},
      displayed_keys_{std::move(displayed_keys)} {}

auto RootPolicy::create(RootPolicyConfiguration configuration) -> Result<RootPolicy> {
    if (!nonempty(configuration.boot_identity.value) || !nonempty(configuration.profile.value) ||
        configuration.policy_generation == 0U || configuration.routes.empty() ||
        configuration.limits.maximum_route_lifetime <= std::chrono::nanoseconds{0} ||
        configuration.limits.maximum_route_lifetime > Limits::maximum_route_duration ||
        configuration.limits.maximum_approval_lifetime <= std::chrono::nanoseconds{0} ||
        configuration.limits.maximum_approval_lifetime > Limits::maximum_approval_duration ||
        configuration.limits.maximum_pending_jobs_per_uid == 0U ||
        configuration.limits.maximum_pending_jobs_per_uid > Limits::maximum_pending_jobs_per_uid ||
        configuration.limits.maximum_active_routes_per_uid == 0U ||
        configuration.limits.maximum_active_routes_per_uid >
            Limits::maximum_active_routes_per_uid ||
        has_duplicate_route(configuration.routes) ||
        !std::ranges::all_of(configuration.routes,
                             [&configuration](const RouteEnrollment &route) {
                                 return route_is_valid(route, configuration);
                             }) ||
        !displayed_keys_are_valid(configuration.displayed_keys, configuration.routes)) {
        return std::unexpected{Error::denied};
    }
    return RootPolicy{
        std::move(configuration.boot_identity), std::move(configuration.profile),
        configuration.policy_generation,        configuration.limits,
        std::move(configuration.routes),        std::move(configuration.displayed_keys)};
}

auto RootPolicy::find_route(const RouteId &id) const noexcept -> const RouteEnrollment * {
    const auto found = std::ranges::find_if(
        routes_, [&id](const RouteEnrollment &route) { return route.route.id.value == id.value; });
    return found == routes_.end() ? nullptr : &*found;
}

auto route_enrollments_equal(const RouteEnrollment &first, const RouteEnrollment &second) noexcept
    -> bool {
    const Route &a = first.route;
    const Route &b = second.route;
    return a.id.value == b.id.value && a.profile.value == b.profile.value &&
           a.requester.pinned_key == b.requester.pinned_key &&
           a.target.pinned_key == b.target.pinned_key && a.seat.pinned_key == b.seat.pinned_key &&
           a.selected_key.value == b.selected_key.value &&
           a.policy_generation == b.policy_generation &&
           a.remaining_lifetime == b.remaining_lifetime &&
           first.requester_broker.pinned_key == second.requester_broker.pinned_key &&
           first.target_broker.pinned_key == second.target_broker.pinned_key &&
           first.seat_broker.pinned_key == second.seat_broker.pinned_key &&
           first.caller_uids == second.caller_uids &&
           first.administrator_uids == second.administrator_uids &&
           first.seat_key_choice == second.seat_key_choice &&
           first.allowed_keys.size() == second.allowed_keys.size() &&
           std::ranges::equal(first.allowed_keys, second.allowed_keys,
                              [](const HardwareKeyFingerprint &x, const HardwareKeyFingerprint &y) {
                                  return x.value == y.value;
                              });
}

auto root_policies_equal(const RootPolicy &left, const RootPolicy &right) noexcept -> bool {
    const BrokerLimits &a = left.limits();
    const BrokerLimits &b = right.limits();
    return left.boot_identity().value == right.boot_identity().value &&
           left.profile().value == right.profile().value &&
           left.policy_generation() == right.policy_generation() &&
           a.maximum_route_lifetime == b.maximum_route_lifetime &&
           a.maximum_approval_lifetime == b.maximum_approval_lifetime &&
           a.maximum_pending_jobs_per_uid == b.maximum_pending_jobs_per_uid &&
           a.maximum_active_routes_per_uid == b.maximum_active_routes_per_uid &&
           left.routes().size() == right.routes().size() &&
           std::ranges::equal(left.routes(), right.routes(), route_enrollments_equal) &&
           left.displayed_keys().size() == right.displayed_keys().size() &&
           std::ranges::equal(left.displayed_keys(), right.displayed_keys(),
                              [](const DisplayedHardwareKeyEnrollment &first,
                                 const DisplayedHardwareKeyEnrollment &second) {
                                  return first.label == second.label &&
                                         first.fingerprint.value == second.fingerprint.value &&
                                         first.public_key == second.public_key &&
                                         first.approval == second.approval;
                              });
}

auto RootPolicy::resolve_displayed_key(const ByteView label) const
    -> Result<HardwareKeyFingerprint> {
    const auto found =
        std::ranges::find_if(displayed_keys_, [label](const DisplayedHardwareKeyEnrollment &entry) {
            return std::ranges::equal(entry.label, label);
        });
    if (found == displayed_keys_.end()) {
        return std::unexpected{Error::denied};
    }
    return found->fingerprint;
}

auto RootPolicy::label_for_displayed_key(const HardwareKeyFingerprint &fingerprint) const
    -> Result<Bytes> {
    const auto found = std::ranges::find_if(
        displayed_keys_, [&fingerprint](const DisplayedHardwareKeyEnrollment &entry) {
            return entry.fingerprint.value == fingerprint.value;
        });
    if (found == displayed_keys_.end()) {
        return std::unexpected{Error::denied};
    }
    return found->label;
}

auto RootPolicy::public_key_for_selected(const HardwareKeyFingerprint &fingerprint) const
    -> Result<Bytes> {
    const auto found = std::ranges::find_if(
        displayed_keys_, [&fingerprint](const DisplayedHardwareKeyEnrollment &entry) {
            return entry.fingerprint.value == fingerprint.value;
        });
    return found != displayed_keys_.end() && valid_hardware_public_key(found->public_key) &&
                   public_key_matches_fingerprint(found->public_key, fingerprint)
               ? Result<Bytes>{found->public_key}
               : Result<Bytes>{std::unexpected{Error::denied}};
}

auto request_payload_matches_operation(const Request &request) noexcept -> bool {
    switch (request.operation) {
    case BrokerOperation::open:
        return std::holds_alternative<OpenRequest>(request.payload);
    case BrokerOperation::launch:
        return std::holds_alternative<LaunchRequest>(request.payload);
    case BrokerOperation::classify:
        return std::holds_alternative<ClassifyRequest>(request.payload);
    case BrokerOperation::prepare:
        return std::holds_alternative<PrepareRequest>(request.payload);
    case BrokerOperation::approve:
        return std::holds_alternative<ApproveRequest>(request.payload);
    case BrokerOperation::cancel:
        return std::holds_alternative<CancelRequest>(request.payload);
    case BrokerOperation::list:
        return std::holds_alternative<ListRequest>(request.payload);
    case BrokerOperation::status:
        return std::holds_alternative<StatusRequest>(request.payload);
    case BrokerOperation::close:
        return std::holds_alternative<CloseRequest>(request.payload);
    }
    return false;
}

auto route_enrollment_allows(const RouteEnrollment &route, const UserId caller_uid,
                             const HardwareKeyFingerprint &key) noexcept -> bool {
    return std::ranges::find(route.caller_uids, caller_uid) != route.caller_uids.end() &&
           std::ranges::any_of(route.allowed_keys, [&key](const HardwareKeyFingerprint &candidate) {
               return candidate.value == key.value;
           });
}

auto onward_key_choice(const RouteEnrollment &enrollment, const HardwareKeyFingerprint &lease_key,
                       const LeaseKeyScope scope, const ApprovalVerification mode)
    -> Result<OnwardKeyChoice> {
    if (lease_key.value.empty() ||
        std::ranges::none_of(enrollment.allowed_keys,
                             [&lease_key](const HardwareKeyFingerprint &candidate) {
                                 return candidate.value == lease_key.value;
                             })) {
        return std::unexpected{Error::denied};
    }
    if (!enrollment.seat_key_choice && mode != ApprovalVerification::touch) {
        return OnwardKeyChoice{.hint = lease_key, .allowed = {}};
    }
    // The whole set is checked even for a narrowed lease, so a route enrolled with more keys than
    // a challenge can list never issues a v4 challenge.
    if (enrollment.allowed_keys.size() > Limits::maximum_allowed_keys) {
        return std::unexpected{Error::denied};
    }
    std::vector<HardwareKeyFingerprint> allowed = enrollment.allowed_keys;
    std::ranges::sort(allowed, std::ranges::less{}, &HardwareKeyFingerprint::value);
    if (!valid_allowed_keys(allowed)) {
        return std::unexpected{Error::denied};
    }
    // A narrowed lease lists one key only when key choice is on. Touch mode with the flag off
    // names every enrolled key so both classes are on the challenge.
    if (enrollment.seat_key_choice && scope == LeaseKeyScope::selected_only) {
        allowed = {lease_key};
    }
    return OnwardKeyChoice{.hint = lease_key, .allowed = std::move(allowed)};
}

auto onward_challenge_matches_key_choice(const ChallengeV2 &challenge, const OnwardKeyChoice &keys)
    -> bool {
    const auto same_key = [](const HardwareKeyFingerprint &left,
                             const HardwareKeyFingerprint &right) {
        return left.value == right.value;
    };
    if (keys.hint.value.empty()) {
        return false;
    }
    if (keys.allowed.empty()) {
        return challenge.protocol_version == 2U &&
               challenge.purpose == SignedPurpose::challenge_v2 &&
               same_key(challenge.selected_key, keys.hint) && challenge.allowed_keys.empty() &&
               challenge.hint_key.value.empty();
    }
    return challenge.protocol_version == 4U && challenge.purpose == SignedPurpose::challenge_v4 &&
           challenge.selected_key.value.empty() && same_key(challenge.hint_key, keys.hint) &&
           std::ranges::equal(challenge.allowed_keys, keys.allowed, same_key);
}

auto onward_list_matches_route(const RouteEnrollment &enrollment, const ChallengeV2 &challenge)
    -> bool {
    const auto &listed = challenge.allowed_keys;
    const auto same_key = [](const HardwareKeyFingerprint &left,
                             const HardwareKeyFingerprint &right) {
        return left.value == right.value;
    };
    const auto in_route = [&enrollment, &same_key](const HardwareKeyFingerprint &key) {
        return std::ranges::any_of(enrollment.allowed_keys,
                                   [&key, &same_key](const HardwareKeyFingerprint &candidate) {
                                       return same_key(candidate, key);
                                   });
    };
    if (!valid_allowed_keys(listed) ||
        std::ranges::none_of(listed, [&challenge, &same_key](const HardwareKeyFingerprint &key) {
            return same_key(key, challenge.hint_key);
        })) {
        return false;
    }
    if (listed.size() == 1U) {
        return in_route(listed.front());
    }
    std::vector<HardwareKeyFingerprint> sorted = enrollment.allowed_keys;
    std::ranges::sort(sorted, std::ranges::less{}, &HardwareKeyFingerprint::value);
    return std::ranges::equal(listed, sorted, same_key);
}

auto parse_root_policy_document(const ByteView document) -> Result<RootPolicy> {
    if (document.empty() || document.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    auto parsed = JsonParser{document}.parse();
    const JsonObject *const root = parsed.has_value() ? as_object(*parsed) : nullptr;
    if (root == nullptr || !only_fields(*root, {
                                                   "version",
                                                   "boot_identity",
                                                   "profile",
                                                   "policy_generation",
                                                   "limits",
                                                   "routes",
                                                   "displayed_keys",
                                               })) {
        return std::unexpected{Error::invalid_input};
    }
    const auto version = required_number(*root, "version");
    const auto boot = required_hex_identity(*root, "boot_identity", 32U);
    const auto profile = required_hex_identity(*root, "profile", 64U);
    const auto generation = required_number(*root, "policy_generation");
    const JsonValue *const limits_value = member(*root, "limits");
    const JsonObject *const limits_object =
        limits_value == nullptr ? nullptr : as_object(*limits_value);
    const JsonValue *const routes_value = member(*root, "routes");
    const JsonArray *const routes_array =
        routes_value == nullptr ? nullptr : as_array(*routes_value);
    const JsonValue *const displayed_keys_value = member(*root, "displayed_keys");
    const JsonArray *const displayed_keys_array =
        displayed_keys_value == nullptr ? nullptr : as_array(*displayed_keys_value);
    if (!version.has_value() || *version != 1U || !boot.has_value() || !profile.has_value() ||
        !generation.has_value() || *generation == 0U || limits_object == nullptr ||
        routes_array == nullptr || routes_array->empty() || displayed_keys_array == nullptr ||
        !only_fields(*limits_object, {
                                         "maximum_route_seconds",
                                         "maximum_approval_seconds",
                                         "maximum_pending_jobs_per_uid",
                                         "maximum_active_routes_per_uid",
                                     })) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route_seconds = required_number(*limits_object, "maximum_route_seconds");
    const auto approval_seconds = required_number(*limits_object, "maximum_approval_seconds");
    const auto pending = required_number(*limits_object, "maximum_pending_jobs_per_uid");
    const auto active = required_number(*limits_object, "maximum_active_routes_per_uid");
    if (!route_seconds.has_value() || !approval_seconds.has_value() || !pending.has_value() ||
        !active.has_value() || *route_seconds > 86'400U || *approval_seconds > 600U ||
        *pending > std::numeric_limits<std::size_t>::max() ||
        *active > std::numeric_limits<std::size_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    auto displayed_keys = parse_displayed_keys(*displayed_keys_array);
    if (!displayed_keys.has_value()) {
        return std::unexpected{displayed_keys.error()};
    }
    RootPolicyConfiguration configuration{
        .boot_identity = {.value = *boot},
        .profile = {.value = *profile},
        .policy_generation = *generation,
        .limits =
            {
                .maximum_route_lifetime =
                    std::chrono::seconds{static_cast<long long>(*route_seconds)},
                .maximum_approval_lifetime =
                    std::chrono::seconds{static_cast<long long>(*approval_seconds)},
                .maximum_pending_jobs_per_uid = static_cast<std::size_t>(*pending),
                .maximum_active_routes_per_uid = static_cast<std::size_t>(*active),
            },
        .routes = {},
        .displayed_keys = std::move(*displayed_keys),
    };
    configuration.routes.reserve(routes_array->size());
    for (const JsonValue &route_value : *routes_array) {
        const JsonObject *const route_object = as_object(route_value);
        if (route_object == nullptr || !only_fields(*route_object, {
                                                                       "id",
                                                                       "requester",
                                                                       "target",
                                                                       "seat",
                                                                       "requester_broker",
                                                                       "target_broker",
                                                                       "seat_broker",
                                                                       "selected_key",
                                                                       "allowed_keys",
                                                                       "caller_uids",
                                                                       "administrator_uids",
                                                                       "route_seconds",
                                                                       "seat_key_choice",
                                                                   })) {
            return std::unexpected{Error::invalid_input};
        }
        const auto id_text = required_string(*route_object, "id");
        const auto requester = required_string(*route_object, "requester");
        const auto target = required_string(*route_object, "target");
        const auto seat = required_string(*route_object, "seat");
        const auto requester_broker = required_broker_public_key(*route_object, "requester_broker");
        const auto target_broker = required_broker_public_key(*route_object, "target_broker");
        const auto seat_broker = required_broker_public_key(*route_object, "seat_broker");
        const auto selected_key = required_string(*route_object, "selected_key");
        const auto duration = required_number(*route_object, "route_seconds");
        const auto choice = optional_bool(*route_object, "seat_key_choice");
        const auto keys = parse_keys(*route_object);
        const auto callers = parse_uids(*route_object, "caller_uids");
        const auto administrators = parse_uids(*route_object, "administrator_uids");
        if (!id_text.has_value() || !requester.has_value() || !target.has_value() ||
            !seat.has_value() || !requester_broker.has_value() || !target_broker.has_value() ||
            !seat_broker.has_value() || !selected_key.has_value() || !duration.has_value() ||
            *duration > *route_seconds || !keys.has_value() || !callers.has_value() ||
            !administrators.has_value() || !choice.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        const auto identifier = parse_route_id(*id_text);
        if (!identifier.has_value()) {
            return std::unexpected{identifier.error()};
        }
        configuration.routes.push_back({
            .route =
                {
                    .id = *identifier,
                    .profile = configuration.profile,
                    .requester = {.pinned_key = *requester},
                    .target = {.pinned_key = *target},
                    .seat = {.pinned_key = *seat},
                    .selected_key = {.value = *selected_key},
                    .policy_generation = configuration.policy_generation,
                    .remaining_lifetime = std::chrono::seconds{static_cast<long long>(*duration)},
                },
            .requester_broker = {.pinned_key = *requester_broker},
            .target_broker = {.pinned_key = *target_broker},
            .seat_broker = {.pinned_key = *seat_broker},
            .allowed_keys = *keys,
            .caller_uids = *callers,
            .administrator_uids = *administrators,
            .seat_key_choice = *choice,
        });
    }
    return RootPolicy::create(std::move(configuration));
}

auto RootPolicy::load_root_owned(const std::filesystem::path &path) -> Result<RootPolicy> {
    struct stat before{};
    if (::lstat(path.c_str(), &before) != 0 || !S_ISREG(before.st_mode) || before.st_uid != 0 ||
        !secure_root_ancestors(path) ||
        (static_cast<unsigned int>(before.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened{};
    const bool same_file = ::fstat(descriptor, &opened) == 0 && opened.st_dev == before.st_dev &&
                           opened.st_ino == before.st_ino && opened.st_uid == 0;
    Bytes document;
    document.reserve(4096U);
    std::array<std::byte, 4096> chunk{};
    while (same_file && document.size() <= Limits::maximum_frame_bytes) {
        const auto count = ::read(descriptor, chunk.data(), chunk.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            (void)::close(descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        document.insert(document.end(), chunk.begin(),
                        chunk.begin() + static_cast<std::ptrdiff_t>(count));
    }
    (void)::close(descriptor);
    if (!same_file || document.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::denied};
    }
    return parse_root_policy_document(document);
}

auto sign_target_challenge(const RootPolicy &policy, const TargetChallengeSigningRequest &request)
    -> Result<SignedChallenge> {
    const RouteEnrollment *const enrollment =
        challenge_matches_enrollment(policy, request.challenge);
    if (enrollment == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto frame = encode_challenge(request.challenge);
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    const auto signature =
        invoke_broker_signer(request.private_key, *frame, SignedPurpose::challenge);
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    const auto verified = verify_broker_signature(enrollment->target_broker.pinned_key, *frame,
                                                  *signature, SignedPurpose::challenge);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    return SignedChallenge{
        .challenge = request.challenge,
        .frame = *frame,
        .signature = *signature,
        .signer = enrollment->target_broker,
    };
}

auto sign_target_challenge_v2(const RootPolicy &policy,
                              const TargetChallengeV2SigningRequest &request)
    -> Result<SignedChallengeV2> {
    const RouteEnrollment *const enrollment =
        challenge_v2_matches_claim(policy, request.challenge, request.origin_preflight);
    if (enrollment == nullptr) {
        return target_prepare_failure<SignedChallengeV2>("claim_match", Error::denied);
    }
    // Acquiring this one-use guard atomically checks the retained claim's deadline and active
    // route lease. It remains alive through helper signing and verification, so close_route()
    // cannot race the authorization boundary. A helper failure deliberately burns the claim.
    const auto signing_lease =
        request.origin_state.acquire_signing_lease(policy, request.origin_preflight);
    if (!signing_lease.has_value()) {
        return target_prepare_failure<SignedChallengeV2>("acquire_lease", signing_lease.error());
    }
    const auto frame = encode_challenge_v2(request.challenge);
    if (!frame.has_value()) {
        return target_prepare_failure<SignedChallengeV2>("encode", frame.error());
    }
    // A v2 challenge keeps its v2 purpose; a v4 challenge is signed and re-verified under v4.
    const SignedPurpose purpose = onward_challenge_signed_purpose(request.challenge);
    const auto signature = invoke_broker_signer(request.private_key, *frame, purpose);
    if (!signature.has_value()) {
        return target_prepare_failure<SignedChallengeV2>("invoke_signer", signature.error());
    }
    const auto verified =
        verify_broker_signature(enrollment->target_broker.pinned_key, *frame, *signature, purpose);
    if (!verified.has_value()) {
        return target_prepare_failure<SignedChallengeV2>("verify", verified.error());
    }
    return SignedChallengeV2{
        .challenge = request.challenge,
        .frame = *frame,
        .signature = *signature,
        .signer = enrollment->target_broker,
        .origin_record = request.origin_preflight.origin_record(),
        .origin_signature = request.origin_preflight.attestation().signature,
        .origin_signer = request.origin_preflight.requester_broker(),
    };
}

auto sign_origin_attestation(const RootPolicy &policy,
                             const OriginAttestationSigningRequest &request)
    -> Result<OriginAttestation> {
    const RouteEnrollment *const enrollment = policy.find_route(request.attestation.route_id);
    if (enrollment == nullptr ||
        request.attestation.requester_broker.pinned_key !=
            enrollment->requester_broker.pinned_key ||
        request.attestation.requester_caller.uid == 0U ||
        request.attestation.requester_caller.pid <= 0 ||
        request.attestation.requester_caller.start_identity == 0U ||
        std::ranges::find(enrollment->caller_uids, request.attestation.requester_caller.uid) ==
            enrollment->caller_uids.end() ||
        request.attestation.invocation_digest.value.size() != 32U ||
        all_zero(request.attestation.request_id.value) ||
        all_zero(request.attestation.target_nonce.value) ||
        !request.attestation.signature.empty()) {
        return std::unexpected{Error::denied};
    }
    const auto record = encode_origin_attestation_record(request.attestation);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto signature =
        invoke_broker_signer(request.private_key, *record, SignedPurpose::origin);
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    const auto verified = verify_broker_signature(enrollment->requester_broker.pinned_key, *record,
                                                  *signature, SignedPurpose::origin);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    OriginAttestation signed_attestation = request.attestation;
    signed_attestation.signature = *signature;
    return signed_attestation;
}

auto encode_origin_attestation_record(const OriginAttestation &attestation) -> Result<Bytes> {
    if (attestation.requester_caller.uid == 0U || attestation.requester_caller.pid <= 0 ||
        attestation.requester_caller.start_identity == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes record{std::byte{'P'}, std::byte{'O'}, std::byte{'R'}, std::byte{1}};
    record.insert(record.end(), attestation.route_id.value.begin(),
                  attestation.route_id.value.end());
    record.insert(record.end(), attestation.request_id.value.begin(),
                  attestation.request_id.value.end());
    record.insert(record.end(), attestation.target_nonce.value.begin(),
                  attestation.target_nonce.value.end());
    append_identity(record, attestation.requester_caller);
    if (!append_origin_field(record, attestation.invocation_digest.value) ||
        !append_origin_field(record, attestation.requester_broker.pinned_key)) {
        return std::unexpected{Error::invalid_input};
    }
    return record;
}

auto decode_origin_attestation_record(const ByteView record, const ByteView signature)
    -> Result<OriginAttestation> {
    constexpr std::array origin_magic{
        std::byte{'P'},
        std::byte{'O'},
        std::byte{'R'},
        std::byte{1},
    };
    if (record.size() > Limits::maximum_frame_bytes || signature.empty() ||
        signature.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    OriginRecordReader reader{record};
    const auto magic = reader.take(origin_magic.size());
    const auto route_id = origin_identifier<16U>(reader);
    const auto request_id = origin_identifier<16U>(reader);
    const auto target_nonce = origin_identifier<32U>(reader);
    const auto caller_uid = reader.u64();
    const auto caller_pid = reader.u64();
    const auto caller_start = reader.u64();
    const auto invocation_digest = reader.field();
    const auto requester_broker = reader.field();
    if (!magic.has_value() || !std::ranges::equal(*magic, origin_magic) || !route_id.has_value() ||
        !request_id.has_value() || !target_nonce.has_value() || !caller_uid.has_value() ||
        !caller_pid.has_value() || !caller_start.has_value() || !invocation_digest.has_value() ||
        !requester_broker.has_value() || !reader.finished() || all_zero(*route_id) ||
        all_zero(*request_id) || all_zero(*target_nonce) || *caller_uid == 0U ||
        *caller_uid > std::numeric_limits<UserId>::max() || *caller_pid == 0U ||
        *caller_pid > static_cast<std::uint64_t>(std::numeric_limits<ProcessId>::max()) ||
        *caller_start == 0U || invocation_digest->size() != 32U || requester_broker->empty()) {
        return std::unexpected{Error::invalid_input};
    }
    OriginAttestation attestation{
        .route_id = {.value = *route_id},
        .request_id = {.value = *request_id},
        .target_nonce = {.value = *target_nonce},
        .requester_caller =
            {
                .uid = static_cast<UserId>(*caller_uid),
                .pid = static_cast<ProcessId>(*caller_pid),
                .start_identity = *caller_start,
            },
        .invocation_digest = {.value = *invocation_digest},
        .requester_broker = {.pinned_key = *requester_broker},
        .signature = Bytes{signature.begin(), signature.end()},
    };
    const auto canonical = encode_origin_attestation_record(attestation);
    if (!canonical.has_value() || !std::ranges::equal(*canonical, record)) {
        return std::unexpected{Error::invalid_input};
    }
    return attestation;
}

auto verify_origin_attestation(const OriginAttestation &attestation,
                               const RouteEnrollment &enrollment, const Nonce &target_nonce,
                               const ChallengeDigest &invocation_digest) -> Result<void> {
    if (attestation.route_id.value != enrollment.route.id.value ||
        attestation.target_nonce.value != target_nonce.value ||
        attestation.invocation_digest.value != invocation_digest.value ||
        attestation.requester_broker.pinned_key != enrollment.requester_broker.pinned_key ||
        attestation.requester_caller.uid == 0U ||
        std::ranges::find(enrollment.caller_uids, attestation.requester_caller.uid) ==
            enrollment.caller_uids.end() ||
        attestation.signature.empty()) {
        return std::unexpected{Error::denied};
    }
    const auto record = encode_origin_attestation_record(attestation);
    if (!record.has_value()) {
        return std::unexpected{Error::denied};
    }
    return verify_broker_signature(enrollment.requester_broker.pinned_key, *record,
                                   attestation.signature, SignedPurpose::origin);
}

auto CommitmentSequencer::prepare(const RequestId &id) -> Result<void> {
    std::scoped_lock const guard{mutex_};
    const auto [unused, inserted] = states_.emplace(id.value, State::pending);
    return inserted ? Result<void>{} : Result<void>{std::unexpected{Error::denied}};
}

auto CommitmentSequencer::observe(const RequestId &id, const TargetEvent event)
    -> Result<ExecutionResult> {
    std::scoped_lock const guard{mutex_};
    const auto found = states_.find(id.value);
    if (found == states_.end()) {
        return std::unexpected{Error::denied};
    }
    if (found->second == State::pending) {
        found->second = State::not_started;
    }
    (void)event;
    const ExecutionOutcome outcome = found->second == State::not_started
                                         ? ExecutionOutcome{NotStarted{}}
                                         : ExecutionOutcome{Committed{}};
    return ExecutionResult{.request_id = id, .outcome = outcome};
}

auto CommitmentSequencer::commit(const RequestId &id) -> Result<ExecutionResult> {
    std::scoped_lock const guard{mutex_};
    const auto found = states_.find(id.value);
    if (found == states_.end()) {
        return std::unexpected{Error::denied};
    }
    if (found->second == State::pending) {
        found->second = State::committed;
    }
    const ExecutionOutcome outcome = found->second == State::not_started
                                         ? ExecutionOutcome{NotStarted{}}
                                         : ExecutionOutcome{Committed{}};
    return ExecutionResult{.request_id = id, .outcome = outcome};
}

namespace {
[[nodiscard]] auto local_peer_is_admitted(const KernelPeer &peer) -> bool {
    const auto classification = classify_caller(peer);
    return classification.has_value() && classification->disposition == ScopeDisposition::local;
}

[[nodiscard]] auto unavailable_response() -> Result<Response> {
    return std::unexpected{Error::unavailable};
}

[[nodiscard]] auto find_launcher(const std::span<const BrokerLauncherBinding> launchers,
                                 const RouteId &route_id) noexcept -> Launcher * {
    Launcher *result{};
    for (const BrokerLauncherBinding &binding : launchers) {
        if (binding.route_id.value != route_id.value) {
            continue;
        }
        if (result != nullptr) {
            return nullptr;
        }
        result = &binding.launcher;
    }
    return result;
}

// Route lifecycle rights belong to the enrolled account, rather than the short-lived opener
// process. The lease retains the opener's exact identity only as immutable audit evidence.
[[nodiscard]] auto lease_is_managed_by(const RouteLease &lease, const RouteEnrollment &enrollment,
                                       const KernelPeer &peer) noexcept -> bool {
    return peer.process().uid == version_one_requester_uid &&
           lease.owner.uid == peer.process().uid &&
           route_enrollment_allows(enrollment, peer.process().uid, lease.route.selected_key);
}

[[nodiscard]] auto same_process_identity(const ProcessIdentity &left,
                                         const ProcessIdentity &right) noexcept -> bool {
    return left.uid == right.uid && left.pid == right.pid &&
           left.start_identity == right.start_identity;
}

[[nodiscard]] auto pidfd_is_live(const int pidfd) noexcept -> bool {
    if (pidfd < 0) {
        return false;
    }
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 0;
}
} // namespace

struct Broker::OriginPreflightRuntime final {
    SteadyOriginPreflightClock clock;
    NativeOriginAttestationVerifier verifier;
    NativeOriginPreflightPeerClassifier classifier;
    std::unique_ptr<OriginPreflightState> state;
    std::map<std::array<std::byte, 16>, OriginPreflightLease> active_routes;
};

namespace {
class DirectQueuedPrecommitBinder final : public OnwardPrecommitBinder {
  public:
    [[nodiscard]] auto bind(const OwnedJob &) -> Result<void> override {
        // Direct Task 3 has no controller/UI bridge yet. The held job exists for PIPB output
        // attachment, but cannot pass the later authentication/commit boundary without one.
        return {};
    }
};
} // namespace

Broker::Broker(RootPolicy policy) noexcept
    : policy_{std::move(policy)}, interactive_exits_{std::make_unique<InteractiveExitStore>()} {}

Broker::~Broker() {
    const std::scoped_lock guard{mutex_};
    for (auto &[unused, queued] : queued_commands_) {
        (void)unused;
        if (queued.origin_proof_guard != nullptr) {
            queued.origin_proof_guard->revoke();
        }
    }
}

auto Broker::bounded_interactive_deadline(
    const std::chrono::steady_clock::time_point parent_deadline,
    const std::chrono::steady_clock::time_point now) noexcept
    -> std::chrono::steady_clock::time_point {
    return std::min(parent_deadline, now + Limits::default_route_duration);
}

auto Broker::create(RootPolicy policy) -> Result<std::unique_ptr<Broker>> {
    if (policy.routes().empty()) {
        return std::unexpected{Error::denied};
    }
    auto broker = std::make_unique<Broker>(std::move(policy));
    auto runtime = std::make_unique<OriginPreflightRuntime>();
    auto state = OriginPreflightState::create(
        OriginPreflightPolicy{
            .target_boot_identity = broker->policy_.boot_identity(),
            .policy_generation = broker->policy_.policy_generation(),
            .lifetime = broker->policy_.limits().maximum_approval_lifetime,
            .maximum_pending = broker->policy_.limits().maximum_pending_jobs_per_uid,
        },
        runtime->clock, runtime->verifier, runtime->classifier);
    if (!state.has_value()) {
        return std::unexpected{state.error()};
    }
    runtime->state = std::move(*state);
    broker->origin_preflight_ = std::move(runtime);
    return broker;
}

auto Broker::discard_expired(const std::chrono::steady_clock::time_point now) -> void {
    std::erase_if(leases_, [now](const auto &entry) {
        return entry.second.deadline <= now &&
               (!entry.second.scope.has_value() || entry.second.scope->state == ScopeState::closed);
    });
    std::erase_if(interactive_controllers_, [this](const auto &entry) {
        const auto lease = leases_.find(entry.second.route_id.value);
        return lease == leases_.end() || !lease->second.scope.has_value() ||
               lease->second.scope->request_id.value != entry.second.scope_id.value;
    });
    std::erase_if(queued_commands_, [now](auto &entry) {
        const bool expired = entry.second.deadline <= now &&
                             (entry.second.state == QueuedInteractiveCommand::State::queued ||
                              entry.second.state == QueuedInteractiveCommand::State::prepared);
        if (expired && entry.second.origin_proof_guard != nullptr) {
            entry.second.origin_proof_guard->revoke();
        }
        return expired;
    });
    std::erase_if(queued_commands_, [](auto &entry) {
        // Unknown remains accounted for until a durable native ledger can settle it.
        const bool discard = entry.second.state == QueuedInteractiveCommand::State::terminal &&
                             !pidfd_is_live(entry.second.original_owner_pidfd.get());
        if (discard && entry.second.origin_proof_guard != nullptr) {
            entry.second.origin_proof_guard->revoke();
        }
        return discard;
    });
}

auto Broker::discard_queued_for_route(const RouteId &route_id) noexcept -> void {
    std::erase_if(queued_commands_, [&route_id](auto &entry) {
        const bool discard = entry.second.scope.route_id.value == route_id.value &&
                             (entry.second.state == QueuedInteractiveCommand::State::queued ||
                              entry.second.state == QueuedInteractiveCommand::State::prepared);
        if (discard && entry.second.origin_proof_guard != nullptr) {
            entry.second.origin_proof_guard->revoke();
        }
        return discard;
    });
}

auto Broker::queued_owner_is_at_capacity(const UserId owner) const -> bool {
    const auto queued_for_owner =
        std::ranges::count_if(queued_commands_, [owner](const auto &entry) {
            return entry.second.original_owner.uid == owner;
        });
    return std::cmp_greater_equal(queued_for_owner, Limits::maximum_pending_jobs_per_uid);
}

auto Broker::reap_relay_capabilities() -> Result<void> {
    for (auto pending = relay_capabilities_.begin(); pending != relay_capabilities_.end();) {
        if (!pending->second.scope_closed && pending->second.capability.verify_live().has_value()) {
            ++pending;
            continue;
        }
        const Scope scope = pending->second.capability.scope();
        if (!pending->second.scope_closed) {
            const auto closed = close_scope(scope.request_id);
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            pending->second.scope_closed = true;
        }
        pending->second.capability.close_streams();
        const auto lease = leases_.find(scope.route_id.value);
        if (lease != leases_.end()) {
            auto &lease_scope = lease->second.scope;
            if (lease_scope.has_value() &&
                lease_scope.value().request_id.value == scope.request_id.value) {
                lease_scope.value().state = ScopeState::closed;
            }
        }
        const auto reaped = terminate_and_reap_relay(pending->second.capability);
        if (!reaped.has_value()) {
            return std::unexpected{reaped.error()};
        }
        pending = relay_capabilities_.erase(pending);
    }
    return {};
}

auto Broker::retire_pending(const std::span<const BrokerLauncherBinding> launchers,
                            const std::chrono::steady_clock::time_point now) -> Result<void> {
    for (auto pending = pending_requests_.begin(); pending != pending_requests_.end();) {
        const RequestId request_id{.value = pending->first};
        const auto *const enrollment = policy_.find_route(pending->second.scope.route_id);
        Launcher *const launcher = find_launcher(launchers, pending->second.scope.route_id);
        if (enrollment == nullptr || launcher == nullptr) {
            return std::unexpected{Error::denied};
        }
        if (pending->second.rollback_only) {
            const auto cancelled = launcher->cancel_job(request_id);
            if (!cancelled.has_value()) {
                return std::unexpected{cancelled.error()};
            }
            if (!std::holds_alternative<NotStarted>(cancelled->outcome)) {
                return std::unexpected{Error::unavailable};
            }
            pending = pending_requests_.erase(pending);
            continue;
        }
        const auto deadline = launcher->target_deadline(request_id);
        if (!deadline.has_value()) {
            pending = pending_requests_.erase(pending);
            continue;
        }
        const auto outcome = launcher->query_outcome(request_id);
        const bool terminal =
            outcome.has_value() && (std::holds_alternative<NotStarted>(outcome->outcome) ||
                                    std::holds_alternative<Finished>(outcome->outcome));
        if (terminal) {
            pending = pending_requests_.erase(pending);
            continue;
        }
        if (now >= *deadline || !verify_scope(pending->second.scope).has_value()) {
            const auto cancelled = launcher->cancel_job(request_id);
            const bool cancelled_before_commit =
                cancelled.has_value() && std::holds_alternative<NotStarted>(cancelled->outcome);
            if (cancelled_before_commit) {
                pending = pending_requests_.erase(pending);
                continue;
            }
        }
        ++pending;
    }
    return {};
}

auto Broker::reap_terminal_pending_after_maintenance(
    const std::span<const BrokerLauncherBinding> launchers) -> Result<void> {
    for (auto pending = pending_requests_.begin(); pending != pending_requests_.end();) {
        const RequestId request_id{.value = pending->first};
        Launcher *const launcher = find_launcher(launchers, pending->second.scope.route_id);
        if (launcher == nullptr) {
            return std::unexpected{Error::denied};
        }
        const auto outcome = launcher->query_outcome(request_id);
        if (!outcome.has_value()) {
            return std::unexpected{outcome.error()};
        }
        if (std::holds_alternative<NotStarted>(outcome->outcome) ||
            std::holds_alternative<Finished>(outcome->outcome)) {
            pending = pending_requests_.erase(pending);
            continue;
        }
        ++pending;
    }
    return {};
}

auto Broker::cancel_tracked_job(Launcher &launcher, const RequestId &request_id) -> Result<void> {
    const auto cancelled = launcher.cancel_job(request_id);
    if (!cancelled.has_value()) {
        return std::unexpected{cancelled.error()};
    }
    if (!std::holds_alternative<NotStarted>(cancelled->outcome)) {
        return std::unexpected{Error::unavailable};
    }
    return pending_requests_.erase(request_id.value) == 1U
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

auto Broker::cancel_route_pending(const RouteId &route_id,
                                  const std::span<const BrokerLauncherBinding> launchers)
    -> Result<void> {
    const auto *const enrollment = policy_.find_route(route_id);
    Launcher *const launcher = find_launcher(launchers, route_id);
    if (enrollment == nullptr || launcher == nullptr) {
        return std::unexpected{Error::denied};
    }
    for (auto pending = pending_requests_.begin(); pending != pending_requests_.end();) {
        if (pending->second.scope.route_id.value != route_id.value) {
            ++pending;
            continue;
        }
        const RequestId request_id{.value = pending->first};
        const auto cancelled = launcher->cancel_job(request_id);
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        const bool terminal = std::holds_alternative<NotStarted>(cancelled->outcome) ||
                              std::holds_alternative<Finished>(cancelled->outcome);
        if (terminal) {
            pending = pending_requests_.erase(pending);
        } else {
            ++pending;
        }
    }
    return {};
}

auto Broker::close_origin_route_if_active(const RouteId &route_id) -> Result<void> {
    if (origin_preflight_ == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    const auto active = origin_preflight_->active_routes.find(route_id.value);
    if (active == origin_preflight_->active_routes.end()) {
        return {};
    }
    const auto closed = origin_preflight_->state->close_route(active->second);
    if (!closed.has_value()) {
        return std::unexpected{closed.error()};
    }
    origin_preflight_->active_routes.erase(active);
    return {};
}

auto Broker::activate_origin_route_internal(KernelPeer &peer, const RouteId &route_id)
    -> Result<OriginPreflightLease> {
    std::scoped_lock const guard{mutex_};
    if (::geteuid() != 0 || admission_closed_ || origin_preflight_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto lease = origin_preflight_->state->activate_route(peer, policy_, route_id);
    if (!lease.has_value()) {
        return std::unexpected{lease.error()};
    }
    origin_preflight_->active_routes.insert_or_assign(route_id.value, *lease);
    return *lease;
}

auto Broker::issue_origin_preflight_internal(KernelPeer &peer, const RequestId &request_id,
                                             const ChallengeDigest &invocation_digest)
    -> Result<OriginPreflight> {
    std::scoped_lock const guard{mutex_};
    if (::geteuid() != 0 || admission_closed_ || origin_preflight_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto classification = classify_caller(peer);
    if (!classification.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (classification->disposition == ScopeDisposition::remote &&
        classification->route_id.has_value()) {
        const auto active = origin_preflight_->active_routes.find(classification->route_id->value);
        if (active == origin_preflight_->active_routes.end()) {
            return std::unexpected{Error::denied};
        }
        return origin_preflight_->state->issue(peer, policy_, request_id, active->second,
                                               invocation_digest);
    }
    if (classification->disposition != ScopeDisposition::local ||
        classification->route_id.has_value() || peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    discard_expired(current);
    const auto queued = queued_commands_.find(request_id.value);
    if (queued == queued_commands_.end() || queued->second.mode != QueuedCommandMode::direct ||
        queued->second.state != QueuedInteractiveCommand::State::prepared ||
        queued->second.deadline <= current ||
        !std::ranges::equal(queued->second.invocation_digest.value, invocation_digest.value) ||
        !same_process_identity(queued->second.delivered_to, peer.process()) ||
        !pidfd_is_live(queued->second.original_owner_pidfd.get())) {
        return std::unexpected{Error::denied};
    }
    const auto lease = leases_.find(queued->second.scope.route_id.value);
    const auto controller = interactive_controllers_.find(queued->second.scope.request_id.value);
    if (lease == leases_.end() || !lease->second.scope.has_value() ||
        lease->second.deadline <= current || controller == interactive_controllers_.end() ||
        !same_process_identity(controller->second.peer, peer.process()) ||
        !pidfd_is_live(controller->second.peer_pidfd.get()) ||
        lease->second.scope->state != ScopeState::active ||
        lease->second.scope->request_id.value != queued->second.scope.request_id.value ||
        lease->second.scope->route_id.value != queued->second.scope.route_id.value ||
        lease->second.scope->cgroup_identity != queued->second.scope.cgroup_identity ||
        std::chrono::steady_clock::time_point{lease->second.scope->deadline} <= current) {
        return std::unexpected{Error::denied};
    }
    auto owner = queued->second.original_owner_peer.has_value()
                     ? queued->second.original_owner_peer->retain_without_descriptors()
                     : Result<KernelPeer>{std::unexpected{Error::denied}};
    if (!owner.has_value()) {
        return std::unexpected{owner.error()};
    }
    const auto owner_classification = classify_caller(*owner);
    if (!owner_classification.has_value() ||
        owner_classification->disposition != ScopeDisposition::remote ||
        !owner_classification->route_id.has_value() ||
        owner_classification->route_id->value != queued->second.scope.route_id.value ||
        !same_process_identity(owner->process(), queued->second.original_owner) ||
        owner->cgroup_identity() != queued->second.original_cgroup ||
        owner->cgroup_identity() != queued->second.scope.cgroup_identity) {
        return std::unexpected{Error::denied};
    }
    auto active = origin_preflight_->active_routes.find(queued->second.scope.route_id.value);
    if (active == origin_preflight_->active_routes.end()) {
        const auto activated = origin_preflight_->state->activate_route(
            *owner, policy_, queued->second.scope.route_id);
        if (!activated.has_value()) {
            return std::unexpected{activated.error()};
        }
        const auto [inserted, added] = origin_preflight_->active_routes.emplace(
            queued->second.scope.route_id.value, *activated);
        if (!added) {
            return std::unexpected{Error::unavailable};
        }
        active = inserted;
    }
    if (active->second.cgroup_identity != queued->second.scope.cgroup_identity) {
        return std::unexpected{Error::denied};
    }
    return origin_preflight_->state->issue(*owner, policy_, request_id, active->second,
                                           invocation_digest);
}

auto Broker::claim_origin_preflight_internal(KernelPeer &peer, const OriginAttestation &attestation)
    -> Result<VerifiedOriginPreflight> {
    std::scoped_lock const guard{mutex_};
    if (::geteuid() != 0 || admission_closed_ || origin_preflight_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    return origin_preflight_->state->claim(peer, policy_, attestation);
}

auto Broker::onward_lease_key_locked(const RouteEnrollment &enrollment, const UserId uid,
                                     const Scope &scope,
                                     const std::chrono::steady_clock::time_point now) const
    -> Result<OnwardLeaseKey> {
    const auto lease = leases_.find(scope.route_id.value);
    if (lease == leases_.end() || lease->second.deadline <= now ||
        !lease->second.scope.has_value() ||
        lease->second.scope->request_id.value != scope.request_id.value ||
        !route_enrollment_allows(enrollment, uid, lease->second.route.selected_key)) {
        return std::unexpected{Error::denied};
    }
    return OnwardLeaseKey{
        .key = lease->second.route.selected_key,
        .scope = lease->second.key_scope,
    };
}

auto Broker::prepare_and_sign_onward_internal(
    KernelPeer &peer, const OnwardPrepareAndSignRequest &request, const AuthorityInstance &instance,
    const std::span<const BrokerLauncherBinding> launchers,
    const VerifiedRuntimeEligibility *const eligibility, OnwardPrecommitBinder &binder)
    -> Result<PreparedOnwardChallenge> {
    const auto classification = classify_caller(peer);
    const auto *const enrollment = policy_.find_route(request.attestation.route_id);
    Launcher *const launcher =
        enrollment == nullptr ? nullptr : find_launcher(launchers, request.attestation.route_id);
    const bool authority_matches_policy =
        instance.profile.value == policy_.profile().value &&
        instance.broker_boot_identity.value == policy_.boot_identity().value &&
        instance.policy_generation == policy_.policy_generation();
    {
        const std::scoped_lock guard{mutex_};
        if (admission_closed_) {
            return std::unexpected{Error::denied};
        }
    }
    if (eligibility == nullptr || !eligibility->matches(instance) ||
        !eligibility->allows(request.invocation) || ::geteuid() != 0 || peer.pidfd() < 0 ||
        peer.transferred_descriptor_count() != 0U || origin_preflight_ == nullptr ||
        enrollment == nullptr || launcher == nullptr || !verify_instance(instance).has_value() ||
        !authority_matches_policy || !classification.has_value() ||
        classification->disposition != ScopeDisposition::remote ||
        !classification->route_id.has_value() ||
        classification->route_id->value != request.attestation.route_id.value ||
        request.scope.route_id.value != request.attestation.route_id.value ||
        request.scope.cgroup_identity != peer.cgroup_identity() ||
        request.scope.launcher.uid != peer.process().uid ||
        !verify_scope(request.scope).has_value() ||
        !launcher
             ->matches_admission_context(instance, enrollment->route, enrollment->requester_broker)
             .has_value()) {
        return std::unexpected{Error::denied};
    }

    // The job runs under the lease this route was opened with. Open checked that lease's key
    // against allowed_keys, and it may differ from the enrolled default key. Look the lease up
    // and choose the challenge's keys before the claim, so that a lease or key failure does not
    // consume the origin preflight. The keys come only from root policy and the lease.
    OnwardLeaseKey lease;
    {
        const std::scoped_lock lease_guard{mutex_};
        const auto found = onward_lease_key_locked(*enrollment, peer.process().uid, request.scope,
                                                   std::chrono::steady_clock::now());
        if (!found.has_value()) {
            return std::unexpected{found.error()};
        }
        lease = *found;
    }
    const auto verification =
        approval_verification_from_shell_toml(approval_verification_shell_path);
    const auto keys = onward_key_choice(*enrollment, lease.key, lease.scope, verification);
    if (!keys.has_value()) {
        return std::unexpected{keys.error()};
    }

    auto claimed = claim_origin_preflight_internal(peer, request.attestation);
    if (!claimed.has_value()) {
        return std::unexpected{claimed.error()};
    }
    const OriginPreflight &preflight = claimed->preflight();
    const ProcessIdentity &original_caller = claimed->original_caller();
    if (preflight.route_id.value != request.scope.route_id.value ||
        preflight.relay_cgroup != request.scope.cgroup_identity ||
        preflight.relay_peer.uid != peer.process().uid ||
        preflight.relay_peer.pid != peer.process().pid ||
        preflight.relay_peer.start_identity != peer.process().start_identity ||
        !route_enrollment_allows(*enrollment, original_caller.uid, lease.key)) {
        return std::unexpected{Error::denied};
    }

    std::scoped_lock const guard{mutex_};
    const auto now = std::chrono::steady_clock::now();
    // The lease may have changed while the mutex was released for the claim. The key choice is
    // still the lease's only while both its key and its key scope are unchanged.
    const auto current =
        onward_lease_key_locked(*enrollment, original_caller.uid, request.scope, now);
    if (!current.has_value() || current->key.value != lease.key.value ||
        current->scope != lease.scope) {
        return std::unexpected{Error::denied};
    }
    const auto retired = retire_pending(launchers, now);
    if (!retired.has_value()) {
        return std::unexpected{retired.error()};
    }
    const auto pending_for_uid =
        std::ranges::count_if(pending_requests_, [&original_caller](const auto &entry) {
            return entry.second.caller_uid == original_caller.uid;
        });
    if (pending_requests_.contains(preflight.request_id.value) ||
        std::cmp_greater_equal(pending_for_uid, policy_.limits().maximum_pending_jobs_per_uid)) {
        return std::unexpected{Error::denied};
    }

    const auto [recovery, tracked] =
        pending_requests_.emplace(preflight.request_id.value, PendingAdmission{
                                                                  .caller_uid = original_caller.uid,
                                                                  .scope = request.scope,
                                                                  .rollback_only = true,
                                                              });
    (void)recovery;
    if (!tracked) {
        return target_prepare_failure<PreparedOnwardChallenge>("pending_insert",
                                                               Error::unavailable);
    }
    auto job = launcher->prepare_onward_job(request.invocation, request.scope, *claimed,
                                            eligibility, *keys);
    if (!job.has_value()) {
        pending_requests_.erase(preflight.request_id.value);
        return target_prepare_failure<PreparedOnwardChallenge>("launcher_prepare", job.error());
    }
    // From here on a prepared job exists. A refusal cancels it, so no prepared job outlives an
    // error. If the cancellation cannot be published now, the rollback-only entry stays and the
    // next retire_pending retries it; the cancel error is returned in that case.
    const auto refuse_prepared = [this, launcher, &job](const std::string_view stage,
                                                        const Error error) {
        const auto cancelled = cancel_tracked_job(*launcher, job->request_id);
        return target_prepare_failure<PreparedOnwardChallenge>(
            stage, cancelled.has_value() ? error : cancelled.error());
    };
    const auto bound = binder.bind(*job);
    if (!bound.has_value()) {
        return refuse_prepared("binder_bind", bound.error());
    }
    const auto challenge = launcher->approval_challenge_v2(job->request_id);
    if (!challenge.has_value()) {
        return refuse_prepared("approval_challenge", challenge.error());
    }
    // The claim match accepts any single route member, so the target also requires the held
    // challenge to carry exactly the keys chosen from this lease before it signs.
    if (!onward_challenge_matches_key_choice(*challenge, *keys)) {
        return refuse_prepared("key_choice", Error::denied);
    }
    const auto signed_challenge =
        sign_target_challenge_v2(policy_, TargetChallengeV2SigningRequest{
                                              .challenge = *challenge,
                                              .origin_preflight = *claimed,
                                              .origin_state = *origin_preflight_->state,
                                              .private_key = request.private_key,
                                          });
    if (!signed_challenge.has_value()) {
        return refuse_prepared("target_challenge", signed_challenge.error());
    }
    const auto pending = pending_requests_.find(job->request_id.value);
    if (pending == pending_requests_.end()) {
        return target_prepare_failure<PreparedOnwardChallenge>("pending_lookup",
                                                               Error::unavailable);
    }
    pending->second.rollback_only = false;
    return PreparedOnwardChallenge{
        .job = *job,
        .challenge = *signed_challenge,
    };
}

auto Broker::active_scope_for_remote_peer_internal(const KernelPeer &peer) -> Result<Scope> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto classification = classify_caller(peer);
    if (!classification.has_value() || classification->disposition != ScopeDisposition::remote ||
        !classification->route_id.has_value()) {
        return std::unexpected{Error::denied};
    }
    const std::scoped_lock guard{mutex_};
    const auto lease = leases_.find(classification->route_id->value);
    if (lease == leases_.end() || !lease->second.scope.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (lease->second.deadline <= std::chrono::steady_clock::now()) {
        return std::unexpected{Error::expired};
    }
    const Scope scope = lease->second.scope.value_or(Scope{});
    if (scope.route_id.value != classification->route_id->value ||
        std::chrono::steady_clock::time_point{scope.deadline} <= std::chrono::steady_clock::now() ||
        scope.cgroup_identity != peer.cgroup_identity() || !verify_scope(scope).has_value()) {
        return std::unexpected{Error::denied};
    }
    return scope;
}

auto Broker::close_origin_route_internal(const RouteId &route_id,
                                         const std::span<const BrokerLauncherBinding> launchers)
    -> Result<void> {
    std::scoped_lock const guard{mutex_};
    if (::geteuid() != 0 || origin_preflight_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto pending = std::ranges::any_of(pending_requests_, [&route_id](const auto &entry) {
        return entry.second.scope.route_id.value == route_id.value;
    });
    if (pending) {
        const auto cancelled = cancel_route_pending(route_id, launchers);
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        const auto remaining =
            std::ranges::any_of(pending_requests_, [&route_id](const auto &entry) {
                return entry.second.scope.route_id.value == route_id.value;
            });
        if (remaining) {
            return std::unexpected{Error::unavailable};
        }
    }
    return close_origin_route_if_active(route_id);
}

auto Broker::open(KernelPeer &peer, const OpenRequest &request) -> Result<Response> {
    const auto *const enrollment = policy_.find_route(request.route_id);
    const auto now = std::chrono::steady_clock::now();
    if (enrollment == nullptr || peer.pidfd() < 0 ||
        peer.process().uid != version_one_requester_uid || !local_peer_is_admitted(peer) ||
        request.requested_lifetime <= std::chrono::nanoseconds{0} ||
        request.requested_lifetime > enrollment->route.remaining_lifetime ||
        request.requested_lifetime > policy_.limits().maximum_route_lifetime ||
        !route_enrollment_allows(*enrollment, peer.process().uid, request.selected_key)) {
        return std::unexpected{Error::denied};
    }

    std::scoped_lock const guard{mutex_};
    discard_expired(now);
    if (leases_.contains(request.route_id.value)) {
        return std::unexpected{Error::denied};
    }
    const auto owned_count = std::ranges::count_if(leases_, [&peer](const auto &entry) {
        return entry.second.owner.uid == peer.process().uid;
    });
    if (std::cmp_greater_equal(owned_count, policy_.limits().maximum_active_routes_per_uid)) {
        return std::unexpected{Error::denied};
    }
    Route route = enrollment->route;
    route.selected_key = request.selected_key;
    route.remaining_lifetime = request.requested_lifetime;
    RouteLease lease{
        .route = std::move(route),
        .owner = peer.process(),
        .deadline = now + request.requested_lifetime,
        .scope = std::nullopt,
        .key_scope = request.key_scope,
    };
    const auto [inserted, added] = leases_.emplace(request.route_id.value, std::move(lease));
    if (!added) {
        return std::unexpected{Error::unavailable};
    }
    return Response{inserted->second};
}

auto Broker::launch(KernelPeer &peer, const LaunchRequest &request) -> Result<Response> {
    if (!local_peer_is_admitted(peer)) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto found = leases_.find(request.route_id.value);
    const auto *const enrollment = policy_.find_route(request.route_id);
    if (found == leases_.end() || enrollment == nullptr || found->second.scope.has_value() ||
        !lease_is_managed_by(found->second, *enrollment, peer) ||
        found->second.deadline <= current) {
        return std::unexpected{Error::denied};
    }
    Route route = found->second.route;
    route.remaining_lifetime =
        std::chrono::duration_cast<std::chrono::nanoseconds>(found->second.deadline - current);
    if (route.remaining_lifetime <= std::chrono::nanoseconds{0}) {
        return std::unexpected{Error::denied};
    }
    const auto scope_deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
        found->second.deadline.time_since_epoch());
    auto scope = launch_scope(route, request.argv, scope_deadline);
    if (!scope.has_value()) {
        return std::unexpected{scope.error()};
    }
    found->second.scope = *scope;
    return Response{*scope};
}

auto Broker::launch_scoped_relay_internal(KernelPeer &peer, const RouteId &route_id)
    -> Result<PendingScopedRelayLaunch> {
    if (peer.transferred_descriptor_count() != 2U || !local_peer_is_admitted(peer)) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto found = leases_.find(route_id.value);
    const auto *const enrollment = policy_.find_route(route_id);
    if (admission_closed_ || found == leases_.end() || enrollment == nullptr ||
        found->second.scope.has_value() || !lease_is_managed_by(found->second, *enrollment, peer) ||
        found->second.deadline <= current) {
        return std::unexpected{Error::denied};
    }
    Route route = found->second.route;
    route.remaining_lifetime =
        std::chrono::duration_cast<std::chrono::nanoseconds>(found->second.deadline - current);
    if (route.remaining_lifetime <= std::chrono::nanoseconds{0}) {
        return std::unexpected{Error::denied};
    }
    const auto scope_deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
        found->second.deadline.time_since_epoch());
    auto relay = launch_scoped_relay(route, peer.take_transferred_descriptors(), scope_deadline);
    if (!relay.has_value()) {
        return std::unexpected{relay.error()};
    }
    auto capability = relay->take_capability();
    if (!capability.has_value()) {
        return std::unexpected{capability.error()};
    }
    const auto [stored, inserted] = relay_capabilities_.emplace(
        relay->scope().request_id.value, RetainedRelay{std::move(*capability), false});
    (void)stored;
    if (!inserted) {
        return std::unexpected{Error::denied};
    }
    found->second.scope = relay->scope();
    return relay;
}

auto Broker::launch_interactive_internal(KernelPeer &peer, const RouteId &route_id,
                                         const InteractiveLaunchRequest &request)
    -> Result<PendingInteractiveScopeLaunch> {
    const std::size_t expected_descriptors =
        request.topology == InteractiveStdioTopology::pty ? 1U : 3U;
    if (peer.transferred_descriptor_count() != expected_descriptors || peer.pidfd() < 0 ||
        !local_peer_is_admitted(peer)) {
        return std::unexpected{Error::denied};
    }
    const int controller_pidfd = ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (controller_pidfd < 0) {
        return std::unexpected{Error::unavailable};
    }
    ReceivedFd retained_controller_pidfd{controller_pidfd};
    const auto snapshot = RootInteractivePolicyWitness::current();
    const auto account = interactive_account();
    const auto instance = current_interactive_broker_instance();
    if (!snapshot.has_value() || !account.has_value() || !instance.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto environment = root_environment(*account, request.environment);
    if (!environment.has_value()) {
        return std::unexpected{environment.error()};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto found = leases_.find(route_id.value);
    const auto *const enrollment = policy_.find_route(route_id);
    if (admission_closed_ || found == leases_.end() || enrollment == nullptr ||
        found->second.scope.has_value() || !lease_is_managed_by(found->second, *enrollment, peer) ||
        found->second.deadline <= current ||
        found->second.route.profile.value != snapshot->profile.value ||
        found->second.route.policy_generation != snapshot->policy_generation) {
        return std::unexpected{Error::denied};
    }
    Route route = found->second.route;
    route.remaining_lifetime =
        std::chrono::duration_cast<std::chrono::nanoseconds>(found->second.deadline - current);
    if (route.remaining_lifetime <= std::chrono::nanoseconds{0}) {
        return std::unexpected{Error::denied};
    }
    RootValidatedInteractiveLaunch launch;
    launch.topology_ = request.topology;
    launch.stdio_ = peer.take_transferred_descriptors();
    launch.argv_ = request.argv.empty() ? shell_argv(account->shell) : request.argv;
    launch.working_directory_ = request.working_directory;
    launch.environment_ = std::move(*environment);
    launch.route_id_ = route_id;
    const auto child_deadline = bounded_interactive_deadline(found->second.deadline, current);
    launch.original_deadline_ =
        std::chrono::duration_cast<std::chrono::nanoseconds>(child_deadline.time_since_epoch());
    launch.broker_instance_ = *instance;
    launch.profile_ = snapshot->profile;
    launch.profile_epoch_ = snapshot->profile_epoch;
    launch.policy_generation_ = snapshot->policy_generation;
    auto pending = launch_interactive_scope(std::move(launch));
    if (!pending.has_value()) {
        return std::unexpected{pending.error()};
    }
    found->second.scope = pending->scope();
    const auto [unused, inserted] = interactive_controllers_.emplace(
        pending->scope().request_id.value, InteractiveControllerBinding{
                                               .route_id = route_id,
                                               .scope_id = pending->scope().request_id,
                                               .peer = peer.process(),
                                               .peer_pidfd = std::move(retained_controller_pidfd),
                                           });
    (void)unused;
    if (!inserted) {
        const auto cancelled = pending->cancel();
        found->second.scope.reset();
        return std::unexpected{cancelled.has_value() ? Error::denied : cancelled.error()};
    }
    return pending;
}

auto Broker::enqueue_interactive_command_internal(KernelPeer &peer, const RouteId &route_id,
                                                  const Invocation &invocation,
                                                  const QueuedCommandMode mode,
                                                  OutputWriterPair writers)
    -> Result<QueueInteractiveCommandReceipt> {
    if (::geteuid() != 0 || peer.pidfd() < 0 ||
        (mode != QueuedCommandMode::direct && mode != QueuedCommandMode::onward) ||
        !writers.verify_live().has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto scope = active_scope_for_remote_peer_internal(peer);
    const auto canonical_invocation = encode_invocation_record(invocation);
    const auto digest = invocation_digest(invocation);
    if (!scope || !canonical_invocation || !digest || scope->route_id.value != route_id.value ||
        digest->value.size() != InvocationDigest{}.value.size() ||
        !std::ranges::any_of(digest->value,
                             [](const std::byte value) { return value != std::byte{}; })) {
        return std::unexpected{Error::denied};
    }
    const int original_owner_pidfd = ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (original_owner_pidfd < 0) {
        return std::unexpected{Error::unavailable};
    }
    ReceivedFd owner_pidfd{original_owner_pidfd};
    auto original_owner_peer = peer.retain_without_descriptors();
    if (!original_owner_peer.has_value()) {
        return std::unexpected{original_owner_peer.error()};
    }
    RequestId request_id;
    QueueTicket ticket;
    if (!random_nonzero(request_id.value).has_value() ||
        !random_nonzero(ticket.value).has_value()) {
        return std::unexpected{Error::unavailable};
    }
    InvocationDigest queued_digest;
    std::ranges::copy(digest->value, queued_digest.value.begin());
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto found = leases_.find(route_id.value);
    if (admission_closed_ || found == leases_.end() || found->second.deadline <= current ||
        !found->second.scope.has_value() ||
        found->second.scope->request_id.value != scope->request_id.value ||
        found->second.scope->launcher.uid != scope->launcher.uid ||
        found->second.scope->launcher.pid != scope->launcher.pid ||
        found->second.scope->launcher.start_identity != scope->launcher.start_identity ||
        queued_commands_.contains(request_id.value)) {
        return std::unexpected{Error::denied};
    }
    if (queued_owner_is_at_capacity(peer.process().uid)) {
        return std::unexpected{Error::denied};
    }
    const auto [stored, inserted] = queued_commands_.emplace(
        request_id.value,
        QueuedInteractiveCommand{
            .scope = *scope,
            .original_owner = peer.process(),
            .original_cgroup = peer.cgroup_identity(),
            .original_owner_pidfd = std::move(owner_pidfd),
            .original_owner_peer = std::move(*original_owner_peer),
            .ticket = ticket,
            .invocation_digest = queued_digest,
            .canonical_invocation = *canonical_invocation,
            .mode = mode,
            .writers = std::move(writers),
            .deadline = std::min(found->second.deadline,
                                 std::chrono::steady_clock::time_point{scope->deadline}),
            .delivered_to = {.uid = 0U, .pid = 0, .start_identity = 0U},
            .delivered_cgroup = 0U,
            .delivered_role = std::nullopt,
            .origin_proof_guard = nullptr,
            .origin_notice = std::nullopt,
            .target_turn_attached = false,
            .original_owner_turn_confirmed = false,
            .state = QueuedInteractiveCommand::State::queued,
            .verified_result = std::nullopt,
        });
    (void)stored;
    if (!inserted) {
        return std::unexpected{Error::unavailable};
    }
    return QueueInteractiveCommandReceipt{
        .request_id = request_id,
        .ticket = ticket,
        .route_id = route_id,
        .invocation_digest = queued_digest,
        .mode = mode,
    };
}

auto Broker::read_queued_interactive_command_internal(KernelPeer &peer, const RouteId &route_id)
    -> Result<QueuedInteractiveCommandDispatch> {
    return read_queued_interactive_command_with_role_internal(peer, route_id, std::nullopt);
}

auto Broker::read_direct_queued_interactive_command_internal(KernelPeer &peer,
                                                             const RouteId &route_id,
                                                             DirectQueuedRoleBinding binding)
    -> Result<QueuedInteractiveCommandDispatch> {
    return read_queued_interactive_command_with_role_internal(peer, route_id, std::move(binding));
}

auto Broker::read_queued_interactive_command_with_role_internal(
    KernelPeer &peer, const RouteId &route_id, std::optional<DirectQueuedRoleBinding> binding)
    -> Result<QueuedInteractiveCommandDispatch> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto lease = leases_.find(route_id.value);
    const auto *const enrollment = policy_.find_route(route_id);
    if (lease == leases_.end() || lease->second.deadline <= current || enrollment == nullptr) {
        return std::unexpected{Error::denied};
    }
    const std::optional<Scope> &leased_scope = lease->second.scope;
    if (!leased_scope.has_value()) {
        return std::unexpected{Error::denied};
    }
    const Scope &scope = *leased_scope;
    const auto controller = interactive_controllers_.find(scope.request_id.value);
    const auto binding_matches = binding.has_value() ? binding->matches_peer(peer) : Result<void>{};
    if (scope.state != ScopeState::active ||
        std::chrono::steady_clock::time_point{scope.deadline} <= current ||
        scope.route_id.value != route_id.value || controller == interactive_controllers_.end() ||
        controller->second.route_id.value != route_id.value ||
        controller->second.scope_id.value != scope.request_id.value ||
        !same_process_identity(controller->second.peer, peer.process()) ||
        !pidfd_is_live(controller->second.peer_pidfd.get()) || !binding_matches.has_value() ||
        (binding.has_value() && (binding->route_id_.value != route_id.value ||
                                 binding->scope_id_.value != scope.request_id.value))) {
        return std::unexpected{Error::denied};
    }
    const auto queued =
        std::ranges::find_if(queued_commands_, [&route_id, &scope, current](const auto &entry) {
            return entry.second.scope.route_id.value == route_id.value &&
                   entry.second.scope.request_id.value == scope.request_id.value &&
                   entry.second.deadline > current &&
                   entry.second.state == QueuedInteractiveCommand::State::queued;
        });
    if (queued == queued_commands_.end()) {
        return std::unexpected{Error::unavailable};
    }
    const auto remaining =
        std::chrono::duration_cast<std::chrono::nanoseconds>(queued->second.deadline - current);
    if (remaining <= std::chrono::nanoseconds::zero()) {
        return std::unexpected{Error::denied};
    }
    queued->second.delivered_to = controller->second.peer;
    queued->second.delivered_cgroup = peer.cgroup_identity();
    if (binding.has_value()) {
        queued->second.delivered_role = std::move(binding);
    }
    queued->second.state = QueuedInteractiveCommand::State::prepared;
    return QueuedInteractiveCommandDispatch{
        .request_id = {.value = queued->first},
        .ticket = queued->second.ticket,
        .route_id = route_id,
        .canonical_invocation = queued->second.canonical_invocation,
        .invocation_digest = queued->second.invocation_digest,
        .target_broker = enrollment->target_broker,
        .recipient_broker = enrollment->requester_broker,
        .mode = queued->second.mode,
        .remaining_lifetime = remaining,
    };
}

auto Broker::claim_queued_original_owner_internal(KernelPeer &peer, const RequestId &request_id,
                                                  const QueueTicket &ticket,
                                                  const RouteId &route_id,
                                                  const OriginPreflightNotice &notice)
    -> Result<QueuedOriginalOwnerDelegate> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U || notice.request_id.value != request_id.value ||
        notice.route_id.value != route_id.value ||
        notice.target_policy_generation != policy_.policy_generation() ||
        notice.target_boot_identity.value.size() != 32U ||
        !std::ranges::any_of(notice.target_nonce.value,
                             [](const std::byte value) { return value != std::byte{}; }) ||
        notice.invocation_digest.value.size() != InvocationDigest{}.value.size()) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto lease = leases_.find(route_id.value);
    const auto queued = queued_commands_.find(request_id.value);
    if (lease == leases_.end() || lease->second.deadline <= current ||
        queued == queued_commands_.end()) {
        return std::unexpected{Error::denied};
    }
    const std::optional<Scope> &active_scope = lease->second.scope;
    if (!active_scope.has_value()) {
        return std::unexpected{Error::denied};
    }
    const Scope &scope = *active_scope;
    const auto controller = interactive_controllers_.find(scope.request_id.value);
    const DirectQueuedRoleBinding *const delivered_role =
        queued == queued_commands_.end()
            ? nullptr
            : queued->second.delivered_role
                  .transform([](const DirectQueuedRoleBinding &value) noexcept { return &value; })
                  .value_or(nullptr);
    if (scope.state != ScopeState::active ||
        std::chrono::steady_clock::time_point{scope.deadline} <= current ||
        controller == interactive_controllers_.end() ||
        !same_process_identity(controller->second.peer, peer.process()) ||
        !pidfd_is_live(controller->second.peer_pidfd.get())) {
        std::cerr << "broker queued-origin-claim stage=controller\n";
        return std::unexpected{Error::denied};
    }
    if (queued->second.ticket.value != ticket.value || queued->second.origin_proof_claimed ||
        queued->second.state != QueuedInteractiveCommand::State::prepared ||
        !same_process_identity(queued->second.delivered_to, peer.process())) {
        std::cerr << "broker queued-origin-claim stage=delivery\n";
        return std::unexpected{Error::denied};
    }
    if (delivered_role == nullptr || !delivered_role->matches_peer(peer).has_value()) {
        std::cerr << "broker queued-origin-claim stage=role\n";
        return std::unexpected{Error::denied};
    }
    if (delivered_role->route_id_.value != route_id.value ||
        delivered_role->scope_id_.value != scope.request_id.value ||
        queued->second.scope.request_id.value != scope.request_id.value ||
        queued->second.scope.route_id.value != route_id.value) {
        std::cerr << "broker queued-origin-claim stage=scope\n";
        return std::unexpected{Error::denied};
    }
    if (queued->second.deadline <= current) {
        std::cerr << "broker queued-origin-claim stage=expired\n";
        return std::unexpected{Error::denied};
    }
    if (!std::ranges::equal(queued->second.invocation_digest.value,
                            notice.invocation_digest.value)) {
        std::cerr << "broker queued-origin-claim stage=digest\n";
        return std::unexpected{Error::denied};
    }
    if (!pidfd_is_live(queued->second.original_owner_pidfd.get())) {
        std::cerr << "broker queued-origin-claim stage=owner-gone\n";
        return std::unexpected{Error::denied};
    }
    const auto invocation = decode_invocation_record(queued->second.canonical_invocation);
    auto controller_peer = peer.retain_without_descriptors();
    auto owner_peer = queued->second.original_owner_peer.has_value()
                          ? queued->second.original_owner_peer->retain_without_descriptors()
                          : Result<KernelPeer>{std::unexpected{Error::denied}};
    const RouteEnrollment *const enrollment = policy_.find_route(route_id);
    if (!invocation.has_value() || !controller_peer.has_value() || !owner_peer.has_value() ||
        enrollment == nullptr) {
        return std::unexpected{Error::denied};
    }
    auto origin_guard = std::make_shared<QueuedOriginalOwnerGuard>(
        QueuedOriginalOwnerGuard::ConstructionToken{}, request_id, route_id, ticket, scope,
        std::move(*controller_peer), std::move(*owner_peer), queued->second.invocation_digest,
        *invocation, lease->second.route.selected_key, policy_.profile(),
        policy_.policy_generation(), enrollment->requester_broker, enrollment->target_broker,
        std::make_shared<RootPolicy>(policy_), queued->second.deadline);
    const auto captured = origin_guard->capture_notice(notice);
    if (!captured.has_value()) {
        return std::unexpected{captured.error()};
    }
    queued->second.origin_proof_claimed = true;
    queued->second.origin_proof_guard = origin_guard;
    queued->second.origin_notice = QueuedTargetNotice{
        .request_id = notice.request_id,
        .route_id = notice.route_id,
        .target_nonce = notice.target_nonce,
        .target_boot_identity = notice.target_boot_identity,
        .target_policy_generation = notice.target_policy_generation,
        .invocation_digest = notice.invocation_digest,
    };
    return QueuedOriginalOwnerDelegate{std::move(origin_guard)};
}

auto Broker::verify_direct_queued_prepare_internal(KernelPeer &peer, const RequestId &request_id,
                                                   const QueueTicket &ticket,
                                                   const RouteId &route_id,
                                                   const SignedChallengeV2 &challenge,
                                                   Launcher &launcher)
    -> Result<VerifiedDirectQueuedPrepare> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto frontend = classify_caller(peer);
    const RouteEnrollment *const enrollment = policy_.find_route(route_id);
    const auto canonical_challenge = encode_challenge_v2(challenge.challenge);
    const auto decoded_origin =
        decode_origin_attestation_record(challenge.origin_record, challenge.origin_signature);
    const auto canonical_origin = decoded_origin.has_value()
                                      ? encode_origin_attestation_record(*decoded_origin)
                                      : Result<Bytes>{std::unexpected{decoded_origin.error()}};
    const auto origin_binding =
        decoded_origin.has_value()
            ? origin_proof_binding_digest(challenge.origin_record, challenge.origin_signature)
            : Result<OriginProofBindingDigest>{std::unexpected{decoded_origin.error()}};
    const auto target_verified =
        enrollment == nullptr
            ? Result<void>{std::unexpected{Error::denied}}
            : verify_target_challenge_record_root_owned(enrollment->target_broker, challenge.frame,
                                                        challenge.signature);
    if (!frontend.has_value() || frontend->disposition != ScopeDisposition::local ||
        frontend->route_id.has_value() || enrollment == nullptr ||
        !canonical_challenge.has_value() || *canonical_challenge != challenge.frame ||
        !decoded_origin.has_value() || !canonical_origin.has_value() ||
        *canonical_origin != challenge.origin_record || !origin_binding.has_value() ||
        !target_verified.has_value()) {
        return std::unexpected{Error::denied};
    }

    const auto verification =
        approval_verification_from_shell_toml(approval_verification_shell_path);
    std::shared_ptr<QueuedOriginalOwnerGuard> origin_guard;
    std::optional<DirectQueuedRoleBinding> delivered_role;
    OriginPreflightNotice notice{};
    Scope queued_scope{};
    {
        const auto current = std::chrono::steady_clock::now();
        std::scoped_lock const lock{mutex_};
        discard_expired(current);
        const auto lease = leases_.find(route_id.value);
        const auto queued = queued_commands_.find(request_id.value);
        if (lease == leases_.end() || queued == queued_commands_.end() ||
            lease->second.deadline <= current) {
            return std::unexpected{Error::denied};
        }
        const Scope *const scope =
            lease->second.scope.transform([](const Scope &value) noexcept { return &value; })
                .value_or(nullptr);
        if (scope == nullptr) {
            return std::unexpected{Error::denied};
        }
        const auto controller = interactive_controllers_.find(scope->request_id.value);
        const auto keys = onward_key_choice(*enrollment, lease->second.route.selected_key,
                                            lease->second.key_scope, verification);
        const auto &stored = queued->second;
        const DirectQueuedRoleBinding *const stored_role =
            stored.delivered_role
                .transform([](const DirectQueuedRoleBinding &value) noexcept { return &value; })
                .value_or(nullptr);
        const QueuedTargetNotice *const stored_notice =
            stored.origin_notice
                .transform([](const QueuedTargetNotice &value) noexcept { return &value; })
                .value_or(nullptr);
        if (scope->state != ScopeState::active ||
            std::chrono::steady_clock::time_point{scope->deadline} <= current ||
            controller == interactive_controllers_.end() ||
            !same_process_identity(controller->second.peer, peer.process()) ||
            !pidfd_is_live(controller->second.peer_pidfd.get()) || stored.direct_prepare_claimed ||
            stored.mode != QueuedCommandMode::direct || stored.ticket.value != ticket.value ||
            stored.state != QueuedInteractiveCommand::State::prepared ||
            !same_process_identity(stored.delivered_to, peer.process()) || stored_role == nullptr ||
            !stored_role->matches_peer(peer).has_value() ||
            stored_role->route_id_.value != route_id.value ||
            stored_role->scope_id_.value != scope->request_id.value ||
            stored.scope.request_id.value != scope->request_id.value ||
            stored.scope.route_id.value != route_id.value || stored.deadline <= current ||
            stored.origin_proof_guard == nullptr || stored_notice == nullptr ||
            challenge.signer.pinned_key != enrollment->target_broker.pinned_key ||
            challenge.origin_signer.pinned_key != enrollment->requester_broker.pinned_key ||
            challenge.challenge.request_id.value != request_id.value ||
            challenge.challenge.route_id.value != route_id.value ||
            challenge.challenge.broker_boot_identity.value != policy_.boot_identity().value ||
            challenge.challenge.policy_generation != policy_.policy_generation() ||
            !keys.has_value() || !onward_challenge_matches_key_choice(challenge.challenge, *keys) ||
            challenge.challenge.origin_proof_binding.value != origin_binding->value ||
            decoded_origin->request_id.value != request_id.value ||
            decoded_origin->route_id.value != route_id.value ||
            decoded_origin->requester_broker.pinned_key !=
                enrollment->requester_broker.pinned_key ||
            !pidfd_is_live(stored.original_owner_pidfd.get())) {
            return std::unexpected{Error::denied};
        }
        const auto queued_invocation = decode_invocation_record(stored.canonical_invocation);
        const auto challenge_digest = invocation_digest(challenge.challenge.invocation);
        notice = {
            .request_id = stored_notice->request_id,
            .route_id = stored_notice->route_id,
            .target_nonce = stored_notice->target_nonce,
            .target_boot_identity = stored_notice->target_boot_identity,
            .target_policy_generation = stored_notice->target_policy_generation,
            .invocation_digest = stored_notice->invocation_digest,
        };
        if (!queued_invocation.has_value() || !challenge_digest.has_value() ||
            !std::ranges::equal(challenge_digest->value, stored.invocation_digest.value) ||
            challenge.challenge.invocation.argv != queued_invocation->argv ||
            challenge.challenge.invocation.executable.path != queued_invocation->executable.path ||
            challenge.challenge.invocation.executable.file_identity !=
                queued_invocation->executable.file_identity ||
            challenge.challenge.invocation.working_directory !=
                queued_invocation->working_directory ||
            challenge.challenge.invocation.environment_policy.digest !=
                queued_invocation->environment_policy.digest ||
            challenge.challenge.invocation.stdin_policy != queued_invocation->stdin_policy ||
            challenge.challenge.invocation.output_recipient.machine.pinned_key !=
                queued_invocation->output_recipient.machine.pinned_key ||
            challenge.challenge.invocation.output_recipient.uid !=
                queued_invocation->output_recipient.uid ||
            decoded_origin->target_nonce.value != challenge.challenge.target_nonce.value ||
            decoded_origin->invocation_digest.value != challenge_digest->value ||
            notice.request_id.value != request_id.value ||
            notice.route_id.value != route_id.value ||
            notice.target_nonce.value != challenge.challenge.target_nonce.value ||
            notice.target_boot_identity.value != challenge.challenge.broker_boot_identity.value ||
            notice.target_policy_generation != challenge.challenge.policy_generation ||
            notice.invocation_digest.value != challenge_digest->value) {
            return std::unexpected{Error::denied};
        }
        origin_guard = stored.origin_proof_guard;
        delivered_role = *stored_role;
        queued_scope = stored.scope;
    }

    if (origin_guard == nullptr) {
        return std::unexpected{Error::denied};
    }
    if (!origin_guard->is_current(notice).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto job = launcher.direct_queued_prepared_job(challenge, queued_scope);
    if (!job.has_value()) {
        return std::unexpected{job.error()};
    }

    bool claimed{};
    {
        std::scoped_lock const lock{mutex_};
        const auto queued = queued_commands_.find(request_id.value);
        claimed = queued != queued_commands_.end() && !queued->second.direct_prepare_claimed &&
                  queued->second.state == QueuedInteractiveCommand::State::prepared &&
                  queued->second.ticket.value == ticket.value &&
                  queued->second.scope.request_id.value == queued_scope.request_id.value &&
                  queued->second.origin_proof_guard == origin_guard;
        if (claimed) {
            queued->second.direct_prepare_claimed = true;
        }
    }
    if (!claimed) {
        const auto cancelled = launcher.cancel_job(job->request_id);
        return std::unexpected{cancelled.has_value() ? Error::denied : cancelled.error()};
    }
    if (!delivered_role.has_value()) {
        const auto cancelled = launcher.cancel_job(job->request_id);
        return std::unexpected{cancelled.has_value() ? Error::denied : cancelled.error()};
    }
    return VerifiedDirectQueuedPrepare{request_id,
                                       ticket,
                                       route_id,
                                       std::move(origin_guard),
                                       challenge,
                                       *job,
                                       std::move(*delivered_role)};
}

VerifiedDirectQueuedPrecommitAuthority::VerifiedDirectQueuedPrecommitAuthority(
    const ConstructionToken, const RequestId request_id, QueueTicket ticket, const RouteId route_id,
    std::shared_ptr<QueuedOriginalOwnerGuard> guard, DirectQueuedPrecommitNotice notice,
    const Scope original_s2_scope, Invocation invocation, RequestOwner expected_owner,
    DirectQueuedRoleBinding delivered_role) noexcept
    : request_id_{request_id}, ticket_{ticket}, route_id_{route_id}, guard_{std::move(guard)},
      notice_{std::move(notice)}, original_s2_scope_{original_s2_scope},
      invocation_{std::move(invocation)}, expected_owner_{std::move(expected_owner)},
      delivered_role_{std::move(delivered_role)} {}

DirectQueuedPrecommitProtection::DirectQueuedPrecommitProtection(
    OwnedJob job, std::unique_ptr<PrecommitSources> sources, ReceivedFd seat_loss,
    ReceivedFd precommit_peer) noexcept
    : job_{job}, sources_{std::move(sources)}, seat_loss_{std::move(seat_loss)},
      precommit_peer_{std::move(precommit_peer)} {}

DirectQueuedPrecommitProtection::~DirectQueuedPrecommitProtection() = default;

auto DirectQueuedPrecommitProtection::create(OwnedJob job, DirectQueuedPrecommitWatch watch)
    -> Result<std::unique_ptr<DirectQueuedPrecommitProtection>> {
    const int seat_loss = ::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
    std::array<int, 2> sockets{-1, -1};
    if (seat_loss < 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        if (seat_loss >= 0) {
            (void)::close(seat_loss);
        }
        for (const int descriptor : sockets) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        return std::unexpected{Error::unavailable};
    }
    ReceivedFd retained_seat{seat_loss};
    const ReceivedFd source_socket{sockets[0]};
    ReceivedFd controller_peer{sockets[1]};
    auto sources =
        PrecommitSources::create(retained_seat.get(), source_socket.get(), std::move(watch));
    if (!sources.has_value()) {
        return std::unexpected{sources.error()};
    }
    // INVARIANT: allocation failure leaves the caller's Sources value intact until this owner is
    // established.
    auto owned_sources =
        std::unique_ptr<PrecommitSources>{new (std::nothrow) PrecommitSources{std::move(*sources)}};
    if (owned_sources == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    // INVARIANT: allocation failure cannot expose or duplicate the already-bound source FDs.
    auto protection = std::unique_ptr<DirectQueuedPrecommitProtection>{
        new (std::nothrow) DirectQueuedPrecommitProtection{
            job, std::move(owned_sources), std::move(retained_seat), std::move(controller_peer)}};
    return protection == nullptr
               ? Result<std::unique_ptr<DirectQueuedPrecommitProtection>>{std::unexpected{
                     Error::unavailable}}
               : Result<std::unique_ptr<DirectQueuedPrecommitProtection>>{std::move(protection)};
}

auto DirectQueuedPrecommitProtection::bind(Launcher &launcher) -> Result<void> {
    if (bound_ || sources_ == nullptr || !sources_->live()) {
        return std::unexpected{Error::denied};
    }
    const auto bound = launcher.bind_precommit_sources(job_, *sources_);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    bound_ = true;
    return {};
}

auto DirectQueuedPrecommitProtection::matches(const OwnedJob &job) const noexcept -> bool {
    return job_.request_id.value == job.request_id.value &&
           job_.route_id.value == job.route_id.value &&
           job_.scope.request_id.value == job.scope.request_id.value &&
           job_.scope.route_id.value == job.scope.route_id.value &&
           job_.scope.cgroup_identity == job.scope.cgroup_identity;
}

auto DirectQueuedPrecommitProtection::bound() const noexcept -> bool { return bound_; }

auto DirectQueuedPrecommitProtection::duplicate_sources() const -> Result<PrecommitSources> {
    if (!bound_ || sources_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    return sources_->duplicate();
}

auto DirectQueuedPrecommitProtection::duplicate_seat_loss() const -> Result<ReceivedFd> {
    if (!bound_ || seat_loss_.get() < 0) {
        return std::unexpected{Error::denied};
    }
    const int duplicate = ::fcntl(seat_loss_.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    return duplicate < 0 ? Result<ReceivedFd>{std::unexpected{Error::unavailable}}
                         : Result<ReceivedFd>{ReceivedFd{duplicate}};
}

auto DirectQueuedPrecommitProtection::duplicate_precommit_peer() const -> Result<ReceivedFd> {
    if (!bound_ || precommit_peer_.get() < 0) {
        return std::unexpected{Error::denied};
    }
    const int duplicate = ::fcntl(precommit_peer_.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    return duplicate < 0 ? Result<ReceivedFd>{std::unexpected{Error::unavailable}}
                         : Result<ReceivedFd>{ReceivedFd{duplicate}};
}

DirectQueuedNativeAssociation::DirectQueuedNativeAssociation(
    const ConstructionToken, const RequestId request_id, QueueTicket ticket, const RouteId route_id,
    DirectQueuedPrecommitNotice notice, Invocation invocation, ChallengeDigest invocation_digest,
    const Scope original_s2_scope, const OwnedJob job, RequestOwner expected_owner) noexcept
    : request_id_{request_id}, ticket_{ticket}, route_id_{route_id}, notice_{std::move(notice)},
      invocation_{std::move(invocation)}, invocation_digest_{std::move(invocation_digest)},
      original_s2_scope_{original_s2_scope}, job_{job}, expected_owner_{std::move(expected_owner)} {
}

DirectQueuedOutcomePublisher::DirectQueuedOutcomePublisher(
    const ConstructionToken, Broker &broker, DirectQueuedNativeAssociation association,
    OutcomeStore &outcomes) noexcept
    : broker_{broker}, association_{std::move(association)}, outcomes_{outcomes} {}

auto DirectQueuedOutcomePublisher::allows_projection(const std::optional<ExecutionResult> &previous,
                                                     const ExecutionResult &next) noexcept -> bool {
    const auto same_outcome = [](const ExecutionOutcome &left,
                                 const ExecutionOutcome &right) noexcept -> bool {
        if (left.index() != right.index()) {
            return false;
        }
        const auto *const left_finished = std::get_if<Finished>(&left);
        const auto *const right_finished = std::get_if<Finished>(&right);
        if (left_finished == nullptr || right_finished == nullptr) {
            return true;
        }
        const TerminalStatus &left_status = left_finished->termination();
        const TerminalStatus &right_status = right_finished->termination();
        if (left_status.index() != right_status.index()) {
            return false;
        }
        if (const auto *const left_exited = std::get_if<Exited>(&left_status);
            left_exited != nullptr) {
            const auto *const right_exited = std::get_if<Exited>(&right_status);
            return right_exited != nullptr && left_exited->status == right_exited->status;
        }
        const auto *const left_signalled = std::get_if<Signaled>(&left_status);
        const auto *const right_signalled = std::get_if<Signaled>(&right_status);
        return left_signalled != nullptr && right_signalled != nullptr &&
               left_signalled->signal == right_signalled->signal;
    };
    if (!previous.has_value()) {
        return true;
    }
    if (previous->request_id.value != next.request_id.value) {
        return false;
    }
    if (same_outcome(previous->outcome, next.outcome)) {
        return true;
    }
    return std::holds_alternative<Committed>(previous->outcome) &&
           (std::holds_alternative<Finished>(next.outcome) ||
            std::holds_alternative<Unknown>(next.outcome));
}

auto DirectQueuedOutcomePublisher::matches_capability(
    const RootValidatedDirectQueuedControllerCapability &capability) const noexcept -> bool {
    const Scope &scope = association_.original_s2_scope_;
    const Scope &capability_scope = capability.job_.scope;
    const SignedChallengeV2 &capability_challenge = capability.challenge_;
    return association_.request_id_.value == capability.request_id_.value &&
           association_.ticket_.value == capability.ticket_.value &&
           association_.route_id_.value == capability.route_id_.value &&
           association_.invocation_digest_.value == capability.invocation_digest_.value &&
           association_.job_.request_id.value == capability.job_.request_id.value &&
           association_.job_.route_id.value == capability.job_.route_id.value &&
           scope.request_id.value == capability_scope.request_id.value &&
           scope.route_id.value == capability_scope.route_id.value &&
           scope.cgroup_identity == capability_scope.cgroup_identity &&
           scope.launcher.uid == capability_scope.launcher.uid &&
           scope.launcher.pid == capability_scope.launcher.pid &&
           scope.launcher.start_identity == capability_scope.launcher.start_identity &&
           scope.deadline == capability_scope.deadline && scope.state == capability_scope.state &&
           capability_challenge.challenge.request_id.value == association_.request_id_.value &&
           capability_challenge.challenge.route_id.value == association_.route_id_.value &&
           capability_challenge.challenge.target_nonce.value ==
               association_.notice_.target_nonce.value &&
           capability_challenge.challenge.broker_boot_identity.value ==
               association_.notice_.target_boot_identity.value &&
           capability_challenge.challenge.policy_generation ==
               association_.notice_.target_policy_generation &&
           association_.expected_owner_.route_id.value == capability.route_id_.value &&
           association_.expected_owner_.scope_id.value == capability_scope.request_id.value &&
           association_.expected_owner_.scope_cgroup == capability_scope.cgroup_identity &&
           association_.expected_owner_.requester_broker.pinned_key ==
               capability_challenge.origin_signer.pinned_key &&
           association_.expected_owner_.caller_uid ==
               capability_challenge.challenge.attested_original_caller.uid &&
           association_.expected_owner_.original_caller.uid ==
               capability_challenge.challenge.attested_original_caller.uid &&
           association_.expected_owner_.original_caller.pid ==
               capability_challenge.challenge.attested_original_caller.pid &&
           association_.expected_owner_.original_caller.start_identity ==
               capability_challenge.challenge.attested_original_caller.start_identity;
}

auto DirectQueuedOutcomePublisher::publish_from_store(const OwnedJob &job,
                                                      const ExecutionResult &result)
    -> Result<void> {
    const auto stored = outcomes_.read_owner_and_outcome(association_.request_id_);
    if (!stored.has_value() || !stored->has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const DurableOwnedOutcome &durable = **stored;
    const RequestOwner &owner = durable.owner;
    const RequestOwner &expected = association_.expected_owner_;
    const bool owner_matches =
        owner.route_id.value == expected.route_id.value &&
        owner.scope_id.value == expected.scope_id.value &&
        owner.scope_cgroup == expected.scope_cgroup &&
        owner.requester_broker.pinned_key == expected.requester_broker.pinned_key &&
        owner.caller_uid == expected.caller_uid &&
        owner.original_caller.uid == expected.original_caller.uid &&
        owner.original_caller.pid == expected.original_caller.pid &&
        owner.original_caller.start_identity == expected.original_caller.start_identity;
    const bool job_matches =
        job.request_id.value == association_.job_.request_id.value &&
        job.route_id.value == association_.job_.route_id.value &&
        job.scope.request_id.value == association_.original_s2_scope_.request_id.value &&
        job.scope.route_id.value == association_.original_s2_scope_.route_id.value &&
        job.scope.cgroup_identity == association_.original_s2_scope_.cgroup_identity;
    const bool result_matches = durable.execution.request_id.value == result.request_id.value &&
                                durable.execution.outcome.index() == result.outcome.index() &&
                                allows_projection(durable.execution, result) &&
                                allows_projection(result, durable.execution);
    if (!owner_matches || !job_matches || !result_matches ||
        !allows_projection(published_, result)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const auto projected =
        broker_.project_direct_queued_historical_result_internal(association_, result);
    if (!projected.has_value()) {
        return std::unexpected{projected.error()};
    }
    published_ = result;
    return {};
}

RootValidatedDirectQueuedControllerCapability::RootValidatedDirectQueuedControllerCapability(
    const ConstructionToken, VerifiedDirectQueuedPrepare prepared,
    RootSelectedDirectQueuedRole role, Nonce target_nonce, BootIdentity target_boot_identity,
    const PolicyGeneration target_policy_generation, ChallengeDigest invocation_digest,
    std::unique_ptr<DirectQueuedPrecommitProtection> protection) noexcept
    : role_{std::move(role)}, request_id_{prepared.request_id_}, ticket_{prepared.ticket_},
      route_id_{prepared.route_id_}, guard_{std::move(prepared.guard_)},
      challenge_{std::move(prepared.challenge_)}, target_nonce_{target_nonce},
      target_boot_identity_{std::move(target_boot_identity)},
      target_policy_generation_{target_policy_generation},
      invocation_digest_{std::move(invocation_digest)}, job_{prepared.job_},
      protection_{std::move(protection)} {}

auto RootValidatedDirectQueuedControllerCapability::make_precommit_watch() const noexcept
    -> Result<DirectQueuedPrecommitWatch> {
    if (guard_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    try {
        const OriginPreflightNotice notice{
            .request_id = request_id_,
            .route_id = route_id_,
            .target_nonce = target_nonce_,
            .target_boot_identity = target_boot_identity_,
            .target_policy_generation = target_policy_generation_,
            .invocation_digest = invocation_digest_,
        };
        return DirectQueuedPrecommitWatch::capture(role_, guard_, notice);
    } catch (...) {
        return std::unexpected{Error::unavailable};
    }
}

auto RootValidatedDirectQueuedControllerCapability::verify_precommit() const -> Result<void> {
    const OriginPreflightNotice notice{
        .request_id = request_id_,
        .route_id = route_id_,
        .target_nonce = target_nonce_,
        .target_boot_identity = target_boot_identity_,
        .target_policy_generation = target_policy_generation_,
        .invocation_digest = invocation_digest_,
    };
    const auto role_live = role_.verify_live();
    const auto guard_current = guard_ == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                                 : guard_->is_current(notice);
    if (!role_live.has_value() || !guard_current.has_value() ||
        challenge_.challenge.request_id.value != request_id_.value ||
        challenge_.challenge.route_id.value != route_id_.value ||
        challenge_.challenge.target_nonce.value != target_nonce_.value ||
        challenge_.challenge.broker_boot_identity.value != target_boot_identity_.value ||
        challenge_.challenge.policy_generation != target_policy_generation_ ||
        job_.request_id.value != request_id_.value || job_.route_id.value != route_id_.value) {
        return std::unexpected{Error::denied};
    }
    const auto current_digest = invocation_digest(challenge_.challenge.invocation);
    if (!current_digest.has_value() || current_digest->value != invocation_digest_.value) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto RootValidatedDirectQueuedControllerCapability::verify_direct_role_live() const
    -> Result<void> {
    return role_.verify_live();
}

auto RootValidatedDirectQueuedControllerCapability::verify_precommit_sender(
    const KernelPeer &peer) const -> Result<void> {
    const auto precommit = verify_precommit();
    const auto frontend = role_.verify_current_frontend(peer);
    if (!precommit.has_value() || !frontend.has_value()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto RootValidatedDirectQueuedControllerCapability::verify_original_owner_turn(
    const KernelPeer &peer) const -> Result<void> {
    const auto precommit = verify_precommit();
    const OriginPreflightNotice notice{
        .request_id = request_id_,
        .route_id = route_id_,
        .target_nonce = target_nonce_,
        .target_boot_identity = target_boot_identity_,
        .target_policy_generation = target_policy_generation_,
        .invocation_digest = invocation_digest_,
    };
    const auto owner = guard_ == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                         : guard_->verify_original_owner_sender(peer, notice);
    if (!precommit.has_value() || !owner.has_value()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto RootValidatedDirectQueuedControllerCapability::verify_result_recipient(
    const KernelPeer &peer) const -> Result<void> {
    const auto frontend = role_.verify_current_frontend(peer);
    if (!frontend.has_value() || challenge_.challenge.request_id.value != request_id_.value ||
        challenge_.challenge.route_id.value != route_id_.value ||
        job_.request_id.value != request_id_.value || job_.route_id.value != route_id_.value) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto Broker::mint_direct_queued_native_association_internal(
    const VerifiedDirectQueuedPrecommitAuthority &authority, const OwnedJob &job)
    -> Result<DirectQueuedNativeAssociation> {
    // The guard was verified before the native launcher claimed this job. Recovery after that
    // claim reconstructs only immutable data, because the released frontend may be gone.
    if (authority.guard_ == nullptr || job.request_id.value != authority.request_id_.value ||
        job.route_id.value != authority.route_id_.value ||
        job.scope.request_id.value != authority.original_s2_scope_.request_id.value ||
        job.scope.route_id.value != authority.original_s2_scope_.route_id.value ||
        job.scope.cgroup_identity != authority.original_s2_scope_.cgroup_identity) {
        return std::unexpected{Error::denied};
    }
    auto digest = invocation_digest(authority.invocation_);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const ProcessIdentity original_caller = authority.expected_owner_.original_caller;
    if (original_caller.uid == 0U || original_caller.pid <= 0 ||
        original_caller.start_identity == 0U) {
        return std::unexpected{Error::denied};
    }
    return DirectQueuedNativeAssociation{DirectQueuedNativeAssociation::ConstructionToken{},
                                         authority.request_id_,
                                         authority.ticket_,
                                         authority.route_id_,
                                         authority.notice_,
                                         authority.invocation_,
                                         *digest,
                                         authority.original_s2_scope_,
                                         job,
                                         authority.expected_owner_};
}

auto Broker::direct_queued_precommit_authority_current_internal(
    const VerifiedDirectQueuedPrecommitAuthority &authority) const -> Result<void> {
    const OriginPreflightNotice notice{
        .request_id = authority.notice_.request_id,
        .route_id = authority.notice_.route_id,
        .target_nonce = authority.notice_.target_nonce,
        .target_boot_identity = authority.notice_.target_boot_identity,
        .target_policy_generation = authority.notice_.target_policy_generation,
        .invocation_digest = authority.notice_.invocation_digest,
    };
    return authority.guard_ == nullptr ? Result<void>{std::unexpected{Error::denied}}
                                       : authority.guard_->is_current(notice);
}

auto Broker::make_direct_queued_outcome_publisher_internal(
    DirectQueuedNativeAssociation association, OutcomeStore &outcomes)
    -> Result<std::unique_ptr<DirectQueuedOutcomePublisher>> {
    return std::make_unique<DirectQueuedOutcomePublisher>(
        DirectQueuedOutcomePublisher::ConstructionToken{}, *this, std::move(association), outcomes);
}

auto Broker::project_direct_queued_historical_result_internal(
    const DirectQueuedNativeAssociation &association, const ExecutionResult &result)
    -> Result<void> {
    const std::scoped_lock lock{mutex_};
    const auto queued = queued_commands_.find(association.request_id_.value);
    if (queued == queued_commands_.end()) {
        // Queue eviction cannot erase the durable OutcomeStore publication already validated.
        return {};
    }
    QueuedInteractiveCommand &stored = queued->second;
    const QueuedTargetNotice *const notice =
        stored.origin_notice
            .transform([](const QueuedTargetNotice &value) noexcept { return &value; })
            .value_or(nullptr);
    const auto invocation = decode_invocation_record(stored.canonical_invocation);
    const Scope &scope = association.original_s2_scope_;
    const bool association_matches =
        stored.ticket.value == association.ticket_.value &&
        stored.scope.request_id.value == scope.request_id.value &&
        stored.scope.route_id.value == scope.route_id.value &&
        stored.scope.cgroup_identity == scope.cgroup_identity &&
        stored.scope.launcher.uid == scope.launcher.uid &&
        stored.scope.launcher.pid == scope.launcher.pid &&
        stored.scope.launcher.start_identity == scope.launcher.start_identity &&
        stored.scope.deadline == scope.deadline && stored.scope.state == scope.state &&
        stored.original_owner.uid == association.expected_owner_.original_caller.uid &&
        stored.original_owner.pid == association.expected_owner_.original_caller.pid &&
        stored.original_owner.start_identity ==
            association.expected_owner_.original_caller.start_identity &&
        notice != nullptr && notice->request_id.value == association.request_id_.value &&
        notice->route_id.value == association.route_id_.value &&
        notice->target_nonce.value == association.notice_.target_nonce.value &&
        notice->target_boot_identity.value == association.notice_.target_boot_identity.value &&
        notice->target_policy_generation == association.notice_.target_policy_generation &&
        notice->invocation_digest.value == association.invocation_digest_.value &&
        invocation.has_value() && invocation->argv == association.invocation_.argv &&
        invocation->executable.path == association.invocation_.executable.path &&
        invocation->executable.file_identity == association.invocation_.executable.file_identity &&
        invocation->working_directory == association.invocation_.working_directory &&
        invocation->environment_policy.digest ==
            association.invocation_.environment_policy.digest &&
        invocation->stdin_policy == association.invocation_.stdin_policy &&
        invocation->output_recipient.machine.pinned_key ==
            association.invocation_.output_recipient.machine.pinned_key &&
        invocation->output_recipient.uid == association.invocation_.output_recipient.uid;
    if (!association_matches || result.request_id.value != association.request_id_.value ||
        !DirectQueuedOutcomePublisher::allows_projection(stored.verified_result, result) ||
        (stored.state == QueuedInteractiveCommand::State::committed &&
         std::holds_alternative<NotStarted>(result.outcome))) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    if (std::holds_alternative<Committed>(result.outcome)) {
        stored.state = QueuedInteractiveCommand::State::committed;
    } else if (std::holds_alternative<Unknown>(result.outcome)) {
        stored.state = QueuedInteractiveCommand::State::unknown;
    } else if (std::holds_alternative<Finished>(result.outcome) ||
               std::holds_alternative<NotStarted>(result.outcome)) {
        stored.state = QueuedInteractiveCommand::State::terminal;
    } else {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    stored.verified_result = result;
    return {};
}

auto Broker::mint_direct_queued_controller_capability_internal(
    VerifiedDirectQueuedPrepare &prepared, RootSelectedDirectQueuedRole role,
    std::unique_ptr<DirectQueuedPrecommitProtection> &protection)
    -> Result<RootValidatedDirectQueuedControllerCapability> {
    const auto role_live = role.verify_live();
    const auto role_matches = prepared.delivered_role_.matches_role(role);
    auto digest = invocation_digest(prepared.challenge_.challenge.invocation);
    if (prepared.consumed_ || !prepared.writers_bound_ || prepared.guard_ == nullptr ||
        protection == nullptr || !protection->bound() || !protection->matches(prepared.job_) ||
        !role_live.has_value() || !role_matches.has_value() || !digest.has_value() ||
        prepared.challenge_.challenge.request_id.value != prepared.request_id_.value ||
        prepared.challenge_.challenge.route_id.value != prepared.route_id_.value ||
        prepared.job_.request_id.value != prepared.request_id_.value ||
        prepared.job_.route_id.value != prepared.route_id_.value) {
        return std::unexpected{Error::denied};
    }
    const Nonce target_nonce = prepared.challenge_.challenge.target_nonce;
    BootIdentity target_boot_identity = prepared.challenge_.challenge.broker_boot_identity;
    const PolicyGeneration target_policy_generation =
        prepared.challenge_.challenge.policy_generation;
    prepared.consumed_ = true;
    return RootValidatedDirectQueuedControllerCapability{
        RootValidatedDirectQueuedControllerCapability::ConstructionToken{},
        std::move(prepared),
        std::move(role),
        target_nonce,
        std::move(target_boot_identity),
        target_policy_generation,
        std::move(*digest),
        std::move(protection)};
}

auto Broker::prepare_direct_queued_internal(
    KernelPeer &frontend, const Invocation &invocation, const OriginAttestation &attestation,
    const AuthorityInstance &instance, const std::span<const BrokerLauncherBinding> launchers,
    const VerifiedRuntimeEligibility *const eligibility, const std::filesystem::path &private_key,
    std::unique_ptr<VerifiedDirectQueuedPrecommitAuthority> &authority,
    OnwardPrecommitBinder &binder) -> Result<PreparedOnwardChallenge> {
    if (::geteuid() != 0 || frontend.pidfd() < 0 || !pidfd_is_live(frontend.pidfd()) ||
        frontend.transferred_descriptor_count() != 0U || origin_preflight_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto local = classify_caller(frontend);
    if (!local.has_value() || local->disposition != ScopeDisposition::local ||
        local->route_id.has_value()) {
        return std::unexpected{Error::denied};
    }

    std::shared_ptr<QueuedOriginalOwnerGuard> guard;
    OriginPreflightNotice notice{};
    Scope scope{};
    QueueTicket ticket{};
    std::optional<KernelPeer> owner;
    std::optional<DirectQueuedRoleBinding> delivered_role;
    {
        const auto current = std::chrono::steady_clock::now();
        std::scoped_lock const lock{mutex_};
        discard_expired(current);
        const auto queued = queued_commands_.find(attestation.request_id.value);
        const auto lease = leases_.find(attestation.route_id.value);
        if (queued == queued_commands_.end() || lease == leases_.end() ||
            queued->second.mode != QueuedCommandMode::direct ||
            queued->second.state != QueuedInteractiveCommand::State::prepared ||
            queued->second.deadline <= current || lease->second.deadline <= current ||
            !same_process_identity(queued->second.delivered_to, frontend.process()) ||
            queued->second.origin_proof_guard == nullptr ||
            !queued->second.delivered_role.has_value()) {
            return std::unexpected{Error::denied};
        }
        const Scope *const lease_scope =
            lease->second.scope.transform([](const Scope &value) noexcept { return &value; })
                .value_or(nullptr);
        const QueuedTargetNotice *const stored_notice =
            queued->second.origin_notice
                .transform([](const QueuedTargetNotice &value) noexcept { return &value; })
                .value_or(nullptr);
        const KernelPeer *const owner_peer =
            queued->second.original_owner_peer
                .transform([](const KernelPeer &value) noexcept { return &value; })
                .value_or(nullptr);
        if (lease_scope == nullptr || stored_notice == nullptr || owner_peer == nullptr) {
            return std::unexpected{Error::denied};
        }
        scope = queued->second.scope;
        if (scope.state != ScopeState::active ||
            scope.request_id.value != lease_scope->request_id.value ||
            scope.route_id.value != attestation.route_id.value ||
            !same_process_identity(lease_scope->launcher, scope.launcher)) {
            return std::unexpected{Error::denied};
        }
        const QueuedTargetNotice &stored = *stored_notice;
        notice = {
            .request_id = stored.request_id,
            .route_id = stored.route_id,
            .target_nonce = stored.target_nonce,
            .target_boot_identity = stored.target_boot_identity,
            .target_policy_generation = stored.target_policy_generation,
            .invocation_digest = stored.invocation_digest,
        };
        if (attestation.request_id.value != stored.request_id.value ||
            attestation.route_id.value != stored.route_id.value ||
            attestation.target_nonce.value != stored.target_nonce.value ||
            attestation.invocation_digest.value != stored.invocation_digest.value ||
            attestation.requester_caller.uid != queued->second.original_owner.uid ||
            attestation.requester_caller.pid != queued->second.original_owner.pid ||
            attestation.requester_caller.start_identity !=
                queued->second.original_owner.start_identity) {
            return std::unexpected{Error::denied};
        }
        auto retained = owner_peer->retain_without_descriptors();
        if (!retained.has_value()) {
            return std::unexpected{retained.error()};
        }
        owner.emplace(std::move(*retained));
        guard = queued->second.origin_proof_guard;
        delivered_role = queued->second.delivered_role;
        ticket = queued->second.ticket;
    }
    const RouteEnrollment *const enrollment = policy_.find_route(attestation.route_id);
    const auto digest = invocation_digest(invocation);
    KernelPeer *const prepared_owner =
        owner.transform([](KernelPeer &value) noexcept { return &value; }).value_or(nullptr);
    if (enrollment == nullptr || !digest.has_value() || guard == nullptr ||
        prepared_owner == nullptr || !delivered_role.has_value() ||
        digest->value != notice.invocation_digest.value ||
        !verify_origin_attestation(attestation, *enrollment, notice.target_nonce, *digest)
             .has_value() ||
        !guard->is_current(notice).has_value()) {
        return std::unexpected{Error::denied};
    }
    const ProcessIdentity original_caller = prepared_owner->process();
    RequestOwner expected_owner{
        .route_id = scope.route_id,
        .scope_id = scope.request_id,
        .scope_cgroup = scope.cgroup_identity,
        .requester_broker = guard->requester_broker_,
        .caller_uid = original_caller.uid,
        .original_caller = original_caller,
    };
    DirectQueuedPrecommitNotice sealed_notice{
        .request_id = notice.request_id,
        .route_id = notice.route_id,
        .target_nonce = notice.target_nonce,
        .target_boot_identity = notice.target_boot_identity,
        .target_policy_generation = notice.target_policy_generation,
        .invocation_digest = notice.invocation_digest,
    };
    // INVARIANT: allocation failure retains the verified input and mints no authority object.
    auto minted = std::unique_ptr<VerifiedDirectQueuedPrecommitAuthority>{
        new (std::nothrow) VerifiedDirectQueuedPrecommitAuthority{
            VerifiedDirectQueuedPrecommitAuthority::ConstructionToken{}, attestation.request_id,
            ticket, attestation.route_id, guard, std::move(sealed_notice), scope, invocation,
            std::move(expected_owner), std::move(*delivered_role)}};
    if (minted == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    authority = std::move(minted);
    return prepare_and_sign_onward_internal(*prepared_owner,
                                            {
                                                .scope = scope,
                                                .invocation = invocation,
                                                .attestation = attestation,
                                                .private_key = private_key,
                                            },
                                            instance, launchers, eligibility, binder);
}

auto Broker::make_direct_queued_precommit_protection_internal(
    const VerifiedDirectQueuedPrecommitAuthority &authority,
    const RootSelectedDirectQueuedRole &role, const OwnedJob &job, Launcher &launcher)
    -> Result<std::unique_ptr<DirectQueuedPrecommitProtection>> {
    const auto role_matches = authority.delivered_role_.matches_role(role);
    const OriginPreflightNotice notice{
        .request_id = authority.notice_.request_id,
        .route_id = authority.notice_.route_id,
        .target_nonce = authority.notice_.target_nonce,
        .target_boot_identity = authority.notice_.target_boot_identity,
        .target_policy_generation = authority.notice_.target_policy_generation,
        .invocation_digest = authority.notice_.invocation_digest,
    };
    if (!role_matches.has_value() || authority.guard_ == nullptr ||
        !authority.guard_->is_current(notice).has_value() ||
        job.request_id.value != authority.request_id_.value ||
        job.route_id.value != authority.route_id_.value) {
        return std::unexpected{Error::denied};
    }
    auto watch = DirectQueuedPrecommitWatch::capture(role, authority.guard_, notice);
    if (!watch.has_value()) {
        return std::unexpected{watch.error()};
    }
    auto protection = DirectQueuedPrecommitProtection::create(job, std::move(*watch));
    if (!protection.has_value()) {
        return std::unexpected{protection.error()};
    }
    const auto bound = (*protection)->bind(launcher);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    return protection;
}

auto Broker::bind_direct_queued_output_after_prepare(VerifiedDirectQueuedPrepare &prepared,
                                                     Launcher &launcher) -> Result<void> {
    OriginPreflightNotice notice{};
    Result<OutputWriterPair> writers{std::unexpected{Error::denied}};
    {
        std::scoped_lock const lock{mutex_};
        const auto queued = queued_commands_.find(prepared.request_id_.value);
        const QueuedTargetNotice *const stored_notice =
            queued == queued_commands_.end()
                ? nullptr
                : queued->second.origin_notice
                      .transform([](const QueuedTargetNotice &value) noexcept { return &value; })
                      .value_or(nullptr);
        if (prepared.consumed_ || queued == queued_commands_.end() ||
            queued->second.ticket.value != prepared.ticket_.value ||
            queued->second.scope.route_id.value != prepared.route_id_.value ||
            queued->second.state != QueuedInteractiveCommand::State::prepared ||
            queued->second.origin_proof_guard == nullptr ||
            queued->second.origin_proof_guard != prepared.guard_ || stored_notice == nullptr ||
            prepared.job_.request_id.value != prepared.request_id_.value ||
            prepared.job_.route_id.value != prepared.route_id_.value ||
            prepared.job_.scope.request_id.value != queued->second.scope.request_id.value ||
            prepared.job_.scope.cgroup_identity != queued->second.scope.cgroup_identity) {
            return std::unexpected{Error::denied};
        }
        const QueuedTargetNotice &stored = *stored_notice;
        notice = {
            .request_id = stored.request_id,
            .route_id = stored.route_id,
            .target_nonce = stored.target_nonce,
            .target_boot_identity = stored.target_boot_identity,
            .target_policy_generation = stored.target_policy_generation,
            .invocation_digest = stored.invocation_digest,
        };
        writers = queued->second.writers.duplicate_for_binding();
    }

    const bool challenge_matches =
        prepared.challenge_.challenge.request_id.value == prepared.request_id_.value &&
        prepared.challenge_.challenge.route_id.value == prepared.route_id_.value &&
        prepared.challenge_.challenge.target_nonce.value == notice.target_nonce.value &&
        prepared.challenge_.challenge.policy_generation == notice.target_policy_generation &&
        prepared.challenge_.challenge.broker_boot_identity.value ==
            notice.target_boot_identity.value;
    if (!challenge_matches || !writers.has_value() ||
        !prepared.guard_->is_current(notice).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto bound = launcher.bind_direct_output_writers(prepared.job_, *writers);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }

    bool finalized{};
    {
        std::scoped_lock const lock{mutex_};
        const auto queued = queued_commands_.find(prepared.request_id_.value);
        finalized = queued != queued_commands_.end() &&
                    queued->second.ticket.value == prepared.ticket_.value &&
                    queued->second.origin_proof_guard == prepared.guard_ &&
                    queued->second.state == QueuedInteractiveCommand::State::prepared &&
                    queued->second.direct_prepare_claimed;
        if (finalized) {
            // Launcher retained the copied writers. Releasing only the queue-owned originals
            // preserves ticket/status state while allowing the requester readers to reach EOF.
            release_queue_owned_writers_after_native_bind(queued->second);
            prepared.writers_bound_ = true;
        }
    }
    if (!finalized || !prepared.guard_->is_current(notice).has_value()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto Broker::release_queue_owned_writers_after_native_bind(QueuedInteractiveCommand &queued)
    -> void {
    queued.writers = OutputWriterPair{ReceivedFd{}, ReceivedFd{}};
}

auto Broker::cancel_queued_interactive_command_internal(KernelPeer &peer,
                                                        const RequestId &request_id,
                                                        const QueueTicket &ticket,
                                                        const RouteId &route_id) -> Result<void> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto lease = leases_.find(route_id.value);
    if (lease == leases_.end() || lease->second.deadline <= current) {
        return std::unexpected{Error::denied};
    }
    const std::optional<Scope> &leased_scope = lease->second.scope;
    if (!leased_scope.has_value()) {
        return std::unexpected{Error::denied};
    }
    const Scope &scope = *leased_scope;
    const auto controller = interactive_controllers_.find(scope.request_id.value);
    const auto queued = queued_commands_.find(request_id.value);
    const DirectQueuedRoleBinding *const delivered_role =
        queued == queued_commands_.end()
            ? nullptr
            : queued->second.delivered_role
                  .transform([](const DirectQueuedRoleBinding &value) noexcept { return &value; })
                  .value_or(nullptr);
    if (scope.state != ScopeState::active ||
        std::chrono::steady_clock::time_point{scope.deadline} <= current ||
        scope.route_id.value != route_id.value || controller == interactive_controllers_.end() ||
        controller->second.route_id.value != route_id.value ||
        controller->second.scope_id.value != scope.request_id.value ||
        !same_process_identity(controller->second.peer, peer.process()) ||
        !pidfd_is_live(controller->second.peer_pidfd.get()) || queued == queued_commands_.end() ||
        queued->second.ticket.value != ticket.value ||
        queued->second.scope.route_id.value != route_id.value ||
        queued->second.scope.request_id.value != scope.request_id.value ||
        queued->second.deadline <= current ||
        !same_process_identity(queued->second.delivered_to, controller->second.peer) ||
        delivered_role == nullptr || !delivered_role->matches_peer(peer).has_value() ||
        delivered_role->route_id_.value != route_id.value ||
        delivered_role->scope_id_.value != scope.request_id.value ||
        (queued->second.state != QueuedInteractiveCommand::State::queued &&
         queued->second.state != QueuedInteractiveCommand::State::prepared)) {
        return std::unexpected{Error::denied};
    }
    if (queued->second.origin_proof_guard != nullptr) {
        queued->second.origin_proof_guard->revoke();
    }
    queued_commands_.erase(queued);
    return {};
}

auto Broker::query_queued_interactive_terminal_internal(KernelPeer &peer,
                                                        const RequestId &request_id,
                                                        const QueueTicket &ticket,
                                                        const RouteId &route_id)
    -> Result<QueuedInteractiveCommandTerminal> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    std::scoped_lock const guard{mutex_};
    discard_expired(std::chrono::steady_clock::now());
    const auto queued = queued_commands_.find(request_id.value);
    if (queued == queued_commands_.end() || queued->second.ticket.value != ticket.value ||
        queued->second.scope.route_id.value != route_id.value ||
        !same_process_identity(queued->second.original_owner, peer.process()) ||
        queued->second.original_cgroup != peer.cgroup_identity() ||
        !pidfd_is_live(queued->second.original_owner_pidfd.get())) {
        return std::unexpected{Error::denied};
    }

    QueuedInteractiveCommandTerminal terminal{
        .request_id = request_id,
        .route_id = route_id,
        .status = QueuedCommandStatus::unknown,
        .code = std::nullopt,
    };
    if (queued->second.state == QueuedInteractiveCommand::State::queued ||
        queued->second.state == QueuedInteractiveCommand::State::prepared) {
        terminal.status = QueuedCommandStatus::pending;
        return terminal;
    }
    if (!queued->second.verified_result.has_value() ||
        queued->second.verified_result->request_id.value != request_id.value) {
        return terminal;
    }
    const ExecutionOutcome &outcome = queued->second.verified_result->outcome;
    if (std::holds_alternative<Committed>(outcome)) {
        terminal.status = QueuedCommandStatus::committed;
        return terminal;
    }
    if (std::holds_alternative<NotStarted>(outcome)) {
        terminal.status = QueuedCommandStatus::not_started;
        return terminal;
    }
    if (std::holds_alternative<Unknown>(outcome)) {
        return terminal;
    }
    const auto *const finished = std::get_if<Finished>(&outcome);
    if (finished == nullptr) {
        return terminal;
    }
    const TerminalStatus &termination = finished->termination();
    if (const auto *const exited = std::get_if<Exited>(&termination);
        exited != nullptr && exited->status >= 0 && exited->status <= 255) {
        terminal.status = QueuedCommandStatus::exited;
        terminal.code = static_cast<std::uint8_t>(exited->status);
        return terminal;
    }
    if (const auto *const signaled = std::get_if<Signaled>(&termination);
        signaled != nullptr && signaled->signal > 0 && signaled->signal <= 255) {
        terminal.status = QueuedCommandStatus::signaled;
        terminal.code = static_cast<std::uint8_t>(signaled->signal);
    }
    return terminal;
}

auto Broker::query_queued_interactive_readiness_internal(KernelPeer &peer,
                                                         const RequestId &request_id,
                                                         const QueueTicket &ticket,
                                                         const RouteId &route_id,
                                                         const bool target_prepared)
    -> Result<QueuedInteractiveCommandReadiness> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto queued = queued_commands_.find(request_id.value);
    if (queued == queued_commands_.end() || queued->second.ticket.value != ticket.value ||
        queued->second.scope.route_id.value != route_id.value ||
        queued->second.deadline <= current) {
        return std::unexpected{Error::denied};
    }
    const bool original_owner =
        same_process_identity(queued->second.original_owner, peer.process()) &&
        queued->second.original_cgroup == peer.cgroup_identity() &&
        pidfd_is_live(queued->second.original_owner_pidfd.get());
    const bool delivered_frontend =
        same_process_identity(queued->second.delivered_to, peer.process()) &&
        queued->second.delivered_cgroup == peer.cgroup_identity();
    if (!original_owner && !delivered_frontend) {
        return std::unexpected{Error::denied};
    }
    QueuedInteractiveReadinessPhase phase = QueuedInteractiveReadinessPhase::waiting;
    if (queued->second.state == QueuedInteractiveCommand::State::prepared && target_prepared) {
        phase = queued->second.target_turn_attached && queued->second.original_owner_turn_confirmed
                    ? QueuedInteractiveReadinessPhase::turn_confirmed
                    : QueuedInteractiveReadinessPhase::prepared;
    } else if (queued->second.state != QueuedInteractiveCommand::State::queued &&
               queued->second.state != QueuedInteractiveCommand::State::prepared) {
        return std::unexpected{Error::denied};
    }
    const auto remaining =
        std::chrono::duration_cast<std::chrono::nanoseconds>(queued->second.deadline - current);
    if (remaining <= std::chrono::nanoseconds::zero()) {
        return std::unexpected{Error::denied};
    }
    return QueuedInteractiveCommandReadiness{
        .request_id = request_id,
        .route_id = route_id,
        .phase = phase,
        .remaining_lifetime = remaining,
    };
}

auto Broker::confirm_queued_interactive_turn_internal(KernelPeer &peer, const RequestId &request_id,
                                                      const QueueTicket &ticket,
                                                      const RouteId &route_id) -> Result<void> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto queued = queued_commands_.find(request_id.value);
    if (queued == queued_commands_.end() || queued->second.ticket.value != ticket.value ||
        queued->second.scope.route_id.value != route_id.value ||
        queued->second.deadline <= current ||
        queued->second.state != QueuedInteractiveCommand::State::prepared ||
        !queued->second.target_turn_attached || queued->second.original_owner_turn_confirmed ||
        !same_process_identity(queued->second.original_owner, peer.process()) ||
        queued->second.original_cgroup != peer.cgroup_identity() ||
        !pidfd_is_live(queued->second.original_owner_pidfd.get())) {
        return std::unexpected{Error::denied};
    }
    queued->second.original_owner_turn_confirmed = true;
    return {};
}

auto Broker::mark_queued_interactive_turn_attached_internal(KernelPeer &peer,
                                                            const RequestId &request_id,
                                                            const RouteId &route_id)
    -> Result<void> {
    if (::geteuid() != 0 || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        peer.transferred_descriptor_count() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto queued = queued_commands_.find(request_id.value);
    if (queued == queued_commands_.end() || queued->second.scope.route_id.value != route_id.value ||
        queued->second.deadline <= current ||
        queued->second.state != QueuedInteractiveCommand::State::prepared ||
        queued->second.target_turn_attached ||
        !same_process_identity(queued->second.original_owner, peer.process()) ||
        queued->second.original_cgroup != peer.cgroup_identity() ||
        !pidfd_is_live(queued->second.original_owner_pidfd.get())) {
        return std::unexpected{Error::denied};
    }
    queued->second.target_turn_attached = true;
    return {};
}

auto Broker::queued_interactive_turn_confirmed_for_inbox_internal(const RequestId &request_id,
                                                                  const RouteId &route_id)
    -> Result<void> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto queued = queued_commands_.find(request_id.value);
    if (queued == queued_commands_.end() || queued->second.scope.route_id.value != route_id.value ||
        queued->second.deadline <= current ||
        queued->second.state != QueuedInteractiveCommand::State::prepared ||
        !queued->second.target_turn_attached || !queued->second.original_owner_turn_confirmed ||
        !pidfd_is_live(queued->second.original_owner_pidfd.get())) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto Broker::retain_interactive_exit_internal(const Scope &scope, const int launcher_pidfd)
    -> Result<void> {
    std::scoped_lock const guard{mutex_};
    const auto found = leases_.find(scope.route_id.value);
    if (found == leases_.end() || !found->second.scope.has_value() ||
        found->second.scope->request_id.value != scope.request_id.value ||
        found->second.scope->launcher.pid != scope.launcher.pid ||
        found->second.scope->launcher.start_identity != scope.launcher.start_identity) {
        return std::unexpected{Error::denied};
    }
    return interactive_exits_->retain(scope.route_id, scope.request_id, scope.launcher,
                                      launcher_pidfd);
}

auto Broker::interactive_scope_is_current_internal(const RouteId &route_id,
                                                   const RequestId &scope_id,
                                                   const ProcessIdentity &launcher)
    -> Result<void> {
    const auto key = interactive_scope_selected_key_internal(route_id, scope_id, launcher);
    if (!key.has_value()) {
        return std::unexpected{key.error()};
    }
    return {};
}

auto Broker::interactive_scope_selected_key_internal(const RouteId &route_id,
                                                     const RequestId &scope_id,
                                                     const ProcessIdentity &launcher)
    -> Result<HardwareKeyFingerprint> {
    const auto current = std::chrono::steady_clock::now();
    std::scoped_lock const guard{mutex_};
    discard_expired(current);
    const auto found = leases_.find(route_id.value);
    if (found == leases_.end() || found->second.deadline <= current) {
        return std::unexpected{Error::denied};
    }
    const std::optional<Scope> &active_scope = found->second.scope;
    if (!active_scope.has_value()) {
        return std::unexpected{Error::denied};
    }
    const Scope &scope = *active_scope;
    if (scope.state != ScopeState::active ||
        std::chrono::steady_clock::time_point{scope.deadline} <= current ||
        scope.route_id.value != route_id.value || scope.request_id.value != scope_id.value ||
        scope.launcher.uid != launcher.uid || scope.launcher.pid != launcher.pid ||
        scope.launcher.start_identity != launcher.start_identity) {
        return std::unexpected{Error::denied};
    }
    return found->second.route.selected_key;
}

auto Broker::query_interactive_exit_internal(KernelPeer &peer, const RouteId &route_id,
                                             const RequestId &scope_id)
    -> Result<InteractiveExitRecord> {
    if (!local_peer_is_admitted(peer)) {
        return std::unexpected{Error::denied};
    }
    std::scoped_lock const guard{mutex_};
    const auto found = leases_.find(route_id.value);
    const auto *const enrollment = policy_.find_route(route_id);
    if (found == leases_.end() || enrollment == nullptr) {
        return std::unexpected{Error::denied};
    }
    const std::optional<Scope> &active_scope = found->second.scope;
    if (!active_scope.has_value() || active_scope->request_id.value != scope_id.value ||
        !lease_is_managed_by(found->second, *enrollment, peer)) {
        return std::unexpected{Error::denied};
    }
    const Scope &scope = active_scope.value();
    return interactive_exits_->query(route_id, scope_id, scope.launcher);
}

auto Broker::revoke_interactive_internal(const RouteId &route_id, const RequestId &scope_id)
    -> Result<void> {
    std::scoped_lock const guard{mutex_};
    const auto found = leases_.find(route_id.value);
    if (found == leases_.end() || !found->second.scope.has_value() ||
        found->second.scope->request_id.value != scope_id.value) {
        return close_scope(scope_id, route_id);
    }
    const auto closed = close_scope(scope_id, route_id);
    if (!closed.has_value()) {
        return std::unexpected{closed.error()};
    }
    const auto origin_closed = close_origin_route_if_active(route_id);
    if (!origin_closed.has_value()) {
        return std::unexpected{origin_closed.error()};
    }
    found->second.scope.reset();
    interactive_controllers_.erase(scope_id.value);
    discard_queued_for_route(route_id);
    return {};
}

auto Broker::claim_relay_capability_internal(const KernelPeer &peer)
    -> Result<RootValidatedRelayCapability> {
    const auto active = active_scope_for_remote_peer_internal(peer);
    if (!active.has_value() || peer.process().uid != active->launcher.uid ||
        peer.process().pid != active->launcher.pid ||
        peer.process().start_identity != active->launcher.start_identity) {
        return std::unexpected{Error::denied};
    }
    std::scoped_lock const guard{mutex_};
    const auto found = relay_capabilities_.find(active->request_id.value);
    if (found == relay_capabilities_.end() || found->second.scope_closed ||
        !found->second.capability.verify_live().has_value()) {
        return std::unexpected{Error::denied};
    }
    RootValidatedRelayCapability claimed{std::move(found->second.capability)};
    relay_capabilities_.erase(found);
    return claimed;
}

auto Broker::revoke_scoped_relay_internal(const RouteId &route_id, const RequestId &scope_id)
    -> Result<void> {
    std::scoped_lock const guard{mutex_};
    const auto found = leases_.find(route_id.value);
    if (found == leases_.end() || !found->second.scope.has_value() ||
        found->second.scope->request_id.value != scope_id.value) {
        return std::unexpected{Error::denied};
    }
    const auto closed = close_scope(scope_id);
    if (!closed.has_value()) {
        return std::unexpected{closed.error()};
    }
    if (const auto capability = relay_capabilities_.find(scope_id.value);
        capability != relay_capabilities_.end()) {
        capability->second.scope_closed = true;
        capability->second.capability.close_streams();
    }
    discard_queued_for_route(route_id);
    leases_.erase(found);
    const auto reaped = reap_relay_capabilities();
    if (!reaped.has_value()) {
        return std::unexpected{reaped.error()};
    }
    return {};
}

auto Broker::enter_maintenance_internal() -> Result<void> {
    std::scoped_lock const guard{mutex_};
    admission_closed_ = true;
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    std::erase_if(queued_commands_, [](auto &entry) {
        const bool discard = entry.second.state == QueuedInteractiveCommand::State::queued ||
                             entry.second.state == QueuedInteractiveCommand::State::prepared;
        if (discard && entry.second.origin_proof_guard != nullptr) {
            entry.second.origin_proof_guard->revoke();
        }
        return discard;
    });
    interactive_controllers_.clear();
    if (origin_preflight_ != nullptr) {
        for (auto active = origin_preflight_->active_routes.begin();
             active != origin_preflight_->active_routes.end();) {
            const auto closed = origin_preflight_->state->close_route(active->second);
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            active = origin_preflight_->active_routes.erase(active);
        }
    }
    for (auto &[unused, lease] : leases_) {
        (void)unused;
        if (!lease.scope.has_value() || lease.scope->state == ScopeState::closed) {
            continue;
        }
        const auto closed = close_scope(lease.scope->request_id);
        if (!closed.has_value()) {
            return std::unexpected{closed.error()};
        }
        lease.scope->state = ScopeState::closed;
    }
    for (auto &[unused, relay] : relay_capabilities_) {
        (void)unused;
        if (!relay.scope_closed) {
            const auto closed = close_scope(relay.capability.scope().request_id);
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            relay.scope_closed = true;
        }
        relay.capability.close_streams();
    }
    return reap_relay_capabilities();
}

auto Broker::close(KernelPeer &peer, const CloseRequest &request) -> Result<Response> {
    if (!local_peer_is_admitted(peer)) {
        return std::unexpected{Error::denied};
    }
    std::scoped_lock const guard{mutex_};
    discard_expired(std::chrono::steady_clock::now());
    const auto found = leases_.find(request.route_id.value);
    const auto *const enrollment = policy_.find_route(request.route_id);
    if (found == leases_.end() || enrollment == nullptr ||
        !lease_is_managed_by(found->second, *enrollment, peer)) {
        return std::unexpected{Error::denied};
    }
    if (found->second.scope.has_value() && found->second.scope->state != ScopeState::closed) {
        const auto closed = close_scope(found->second.scope->request_id);
        if (!closed.has_value()) {
            return std::unexpected{closed.error()};
        }
        if (const auto capability = relay_capabilities_.find(found->second.scope->request_id.value);
            capability != relay_capabilities_.end()) {
            capability->second.scope_closed = true;
            capability->second.capability.close_streams();
        }
    }
    const auto origin_closed = close_origin_route_if_active(request.route_id);
    if (!origin_closed.has_value()) {
        return std::unexpected{origin_closed.error()};
    }
    RouteLease closed = std::move(found->second);
    if (closed.scope.has_value()) {
        interactive_controllers_.erase(closed.scope->request_id.value);
    }
    discard_queued_for_route(request.route_id);
    leases_.erase(found);
    const auto reaped = reap_relay_capabilities();
    if (!reaped.has_value()) {
        return std::unexpected{reaped.error()};
    }
    return Response{std::move(closed)};
}

auto Broker::close_internal(KernelPeer &peer, const CloseRequest &request,
                            const std::span<const BrokerLauncherBinding> launchers,
                            const BrokerRouteCloseCleanup &cleanup) -> Result<Response> {
    if (!local_peer_is_admitted(peer) || !cleanup) {
        return std::unexpected{Error::denied};
    }
    std::unique_lock guard{mutex_};
    discard_expired(std::chrono::steady_clock::now());
    auto found = leases_.find(request.route_id.value);
    const auto *const enrollment = policy_.find_route(request.route_id);
    if (found == leases_.end() || enrollment == nullptr ||
        !lease_is_managed_by(found->second, *enrollment, peer)) {
        return std::unexpected{Error::denied};
    }
    const bool pending = std::ranges::any_of(pending_requests_, [&request](const auto &entry) {
        return entry.second.scope.route_id.value == request.route_id.value;
    });
    if (pending) {
        const auto cancelled = cancel_route_pending(request.route_id, launchers);
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
    }
    // Controller cleanup publishes native outcomes back into this broker. Authenticate first,
    // release the mutex for that callback, then recheck the lease before removing it.
    const auto original_deadline = found->second.deadline;
    const auto original_owner = found->second.owner;
    const auto original_key = found->second.route.selected_key;
    const auto original_scope =
        found->second.scope.transform([](const Scope &scope) { return scope.request_id.value; });
    guard.unlock();
    const auto cleaned = cleanup(request.route_id);
    if (!cleaned.has_value()) {
        return std::unexpected{cleaned.error()};
    }
    guard.lock();
    found = leases_.find(request.route_id.value);
    if (found == leases_.end() || found->second.deadline != original_deadline ||
        !same_process_identity(found->second.owner, original_owner) ||
        found->second.route.selected_key.value != original_key.value ||
        found->second.scope.transform([](const Scope &scope) { return scope.request_id.value; }) !=
            original_scope ||
        !lease_is_managed_by(found->second, *enrollment, peer)) {
        return std::unexpected{Error::denied};
    }
    if (found->second.scope.has_value() && found->second.scope->state != ScopeState::closed) {
        const auto closed = close_scope(found->second.scope->request_id);
        if (!closed.has_value()) {
            return std::unexpected{closed.error()};
        }
        if (const auto capability = relay_capabilities_.find(found->second.scope->request_id.value);
            capability != relay_capabilities_.end()) {
            capability->second.scope_closed = true;
            capability->second.capability.close_streams();
        }
    }
    const auto origin_closed = close_origin_route_if_active(request.route_id);
    if (!origin_closed.has_value()) {
        return std::unexpected{origin_closed.error()};
    }
    RouteLease closed = std::move(found->second);
    if (closed.scope.has_value()) {
        interactive_controllers_.erase(closed.scope->request_id.value);
    }
    discard_queued_for_route(request.route_id);
    leases_.erase(found);
    const auto reaped = reap_relay_capabilities();
    if (!reaped.has_value()) {
        return std::unexpected{reaped.error()};
    }
    return Response{std::move(closed)};
}

auto Broker::retire_internal(const std::span<const BrokerLauncherBinding> launchers)
    -> Result<void> {
    std::scoped_lock const guard{mutex_};
    const auto current = std::chrono::steady_clock::now();
    discard_expired(current);
    const auto reaped = reap_relay_capabilities();
    if (!reaped.has_value()) {
        return std::unexpected{reaped.error()};
    }
    return admission_closed_ ? reap_terminal_pending_after_maintenance(launchers)
                             : retire_pending(launchers, current);
}

auto Broker::list(const KernelPeer &peer) -> Result<Response> {
    if (!local_peer_is_admitted(peer)) {
        return std::unexpected{Error::denied};
    }
    std::scoped_lock const guard{mutex_};
    discard_expired(std::chrono::steady_clock::now());
    RouteList result;
    result.leases.reserve(leases_.size());
    for (const auto &[unused, lease] : leases_) {
        (void)unused;
        const auto *const enrollment = policy_.find_route(lease.route.id);
        if (enrollment != nullptr && lease_is_managed_by(lease, *enrollment, peer)) {
            result.leases.push_back(lease);
        }
    }
    return Response{std::move(result)};
}

auto Broker::prepare_internal(KernelPeer &, const PrepareRequest &, const AuthorityInstance &,
                              const std::span<const BrokerLauncherBinding>) -> Result<OwnedJob> {
    // The former implementation made an owner from the relay's credentials. A target must first
    // consume a verified POR through claim_origin_preflight_internal(). The version 2 launcher
    // has not yet accepted that sealed claim, so this legacy entry point remains closed.
    return std::unexpected{Error::denied};
}

auto Broker::handle(KernelPeer &peer, const Request &request) -> Result<Response> {
    if (!request_payload_matches_operation(request) || peer.pidfd() < 0) {
        return std::unexpected{Error::denied};
    }
    {
        const std::scoped_lock guard{mutex_};
        if (admission_closed_ && (request.operation == BrokerOperation::open ||
                                  request.operation == BrokerOperation::launch ||
                                  request.operation == BrokerOperation::classify)) {
            return std::unexpected{Error::denied};
        }
    }
    switch (request.operation) {
    case BrokerOperation::open:
        return open(peer, std::get<OpenRequest>(request.payload));
    case BrokerOperation::close:
        return close(peer, std::get<CloseRequest>(request.payload));
    case BrokerOperation::list:
        return list(peer);
    case BrokerOperation::classify: {
        const auto classification = classify_caller(peer);
        if (!classification.has_value()) {
            return std::unexpected{classification.error()};
        }
        return Response{*classification};
    }
    case BrokerOperation::status:
        // No request-to-scope ownership has been established in this checkpoint. Returning an
        // unavailable result prevents an arbitrary local caller from observing another job.
        return unavailable_response();
    case BrokerOperation::launch:
        return launch(peer, std::get<LaunchRequest>(request.payload));
    case BrokerOperation::prepare:
    case BrokerOperation::approve:
    case BrokerOperation::cancel:
        // These require a verified Scope, origin, target turn and receipt; never infer them from
        // an RPC payload or from an in-memory route lease.
        return unavailable_response();
    }
    return std::unexpected{Error::unsupported_operation};
}

} // namespace omarchy::privilege
