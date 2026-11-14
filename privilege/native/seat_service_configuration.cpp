#include "seat_service_configuration.hpp"
#include "broker.hpp"
#include "root_seat_admission_controller.hpp"
#include "root_seat_signing_controller.hpp"
#include "seat_challenge_verifier.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_configuration_bytes{1'024U};
constexpr std::string_view admission_name{"admission_open_milliseconds"};
constexpr std::string_view reply_name{"maximum_reply_milliseconds"};
constexpr auto maximum_admission = std::chrono::seconds{2};
constexpr UserId managed_uid{1000U};
constexpr char seat_private_key_path[]{"/var/lib/omarchy-privilege/identity/seat-broker-ed25519"};
constexpr char omarchy_path[]{"/usr/share/omarchy"};
constexpr char seat_name[]{"seat0"};

[[nodiscard]] auto is_secure_root_configuration(const struct stat &metadata) -> bool {
    return S_ISREG(metadata.st_mode) && metadata.st_uid == 0 &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
           metadata.st_size > 0 &&
           std::cmp_less_equal(metadata.st_size, maximum_configuration_bytes);
}

[[nodiscard]] auto equal_timespec(const struct timespec &left, const struct timespec &right)
    -> bool {
    return left.tv_sec == right.tv_sec && left.tv_nsec == right.tv_nsec;
}

[[nodiscard]] auto unchanged_configuration_metadata(const struct stat &opened,
                                                    const struct stat &after_read) -> bool {
    return after_read.st_dev == opened.st_dev && after_read.st_ino == opened.st_ino &&
           after_read.st_uid == opened.st_uid && after_read.st_mode == opened.st_mode &&
           after_read.st_size == opened.st_size &&
           equal_timespec(after_read.st_mtim, opened.st_mtim) &&
           equal_timespec(after_read.st_ctim, opened.st_ctim);
}

[[nodiscard]] auto enrolled_seat_identity(const std::vector<RouteEnrollment> &routes)
    -> std::optional<MachineIdentity> {
    std::optional<MachineIdentity> identity;
    for (const RouteEnrollment &route : routes) {
        const bool relevant =
            std::ranges::find(route.caller_uids, managed_uid) != route.caller_uids.end() ||
            std::ranges::find(route.administrator_uids, managed_uid) !=
                route.administrator_uids.end();
        if (!relevant || route.seat_broker.pinned_key.empty()) {
            continue;
        }
        if (identity.has_value() && identity->pinned_key != route.seat_broker.pinned_key) {
            return std::nullopt;
        }
        identity = route.seat_broker;
    }
    return identity;
}

[[nodiscard]] auto valid_expiry(const SeatServiceExpiryConfiguration &expiry) -> bool {
    return expiry.admission_open_lifetime > std::chrono::nanoseconds{0} &&
           expiry.admission_open_lifetime <= maximum_admission &&
           expiry.maximum_reply_lifetime >= expiry.admission_open_lifetime &&
           expiry.maximum_reply_lifetime <= Limits::maximum_approval_duration;
}

[[nodiscard]] auto milliseconds(std::string_view value) -> std::optional<std::chrono::nanoseconds> {
    unsigned long long parsed{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (error != std::errc{} || end != value.data() + value.size() || parsed == 0U ||
        parsed >
            static_cast<unsigned long long>(std::numeric_limits<long long>::max() / 1'000'000LL)) {
        return std::nullopt;
    }
    return std::chrono::milliseconds{static_cast<long long>(parsed)};
}

constexpr std::size_t maximum_inbox_configuration_bytes{65'536U};
constexpr std::string_view fixed_runtime_base{
    "/run/user/1000/omarchy-auth-prompts/privilege-connection"};

class InboxJsonReader final {
  public:
    explicit InboxJsonReader(const std::string_view input) noexcept : input_{input} {}

    [[nodiscard]] auto literal(const std::string_view expected) -> bool {
        if (!input_.starts_with(expected)) {
            return false;
        }
        input_.remove_prefix(expected.size());
        return true;
    }
    [[nodiscard]] auto string() -> std::optional<std::string> {
        if (!literal("\"")) {
            return std::nullopt;
        }
        const std::size_t closing = input_.find('"');
        if (closing == std::string_view::npos) {
            return std::nullopt;
        }
        const std::string_view value = input_.substr(0U, closing);
        if (value.empty() || std::ranges::any_of(value, [](const char character) {
                return character < 0x20 || character > 0x7E || character == '\\';
            })) {
            return std::nullopt;
        }
        input_.remove_prefix(closing + 1U);
        return std::string{value};
    }
    [[nodiscard]] auto field(const std::string_view name) -> bool {
        return literal("\"") && literal(name) && literal("\":");
    }
    [[nodiscard]] auto number() -> std::optional<std::uint64_t> {
        if (input_.empty() || input_.front() < '0' || input_.front() > '9') {
            return std::nullopt;
        }
        const std::size_t length = input_.find_first_not_of("0123456789");
        const std::string_view value = input_.substr(0U, length);
        std::uint64_t parsed{};
        const auto [end, error] =
            std::from_chars(value.data(), value.data() + value.size(), parsed);
        if (error != std::errc{} || end != value.data() + value.size()) {
            return std::nullopt;
        }
        input_.remove_prefix(value.size());
        return parsed;
    }
    [[nodiscard]] auto at_end() const noexcept -> bool { return input_.empty(); }

  private:
    std::string_view input_;
};

[[nodiscard]] auto hex(const std::string_view input, const std::size_t bytes)
    -> std::optional<Bytes> {
    if (input.size() != bytes * 2U) {
        return std::nullopt;
    }
    const auto nibble = [](const char value) -> std::optional<std::byte> {
        if (value >= '0' && value <= '9') {
            return static_cast<std::byte>(value - '0');
        }
        if (value >= 'a' && value <= 'f') {
            return static_cast<std::byte>(value - 'a' + 10);
        }
        return std::nullopt;
    };
    Bytes result;
    result.reserve(bytes);
    for (std::size_t index{}; index < input.size(); index += 2U) {
        const auto upper = nibble(input[index]);
        const auto lower = nibble(input[index + 1U]);
        if (!upper.has_value() || !lower.has_value()) {
            return std::nullopt;
        }
        result.push_back(static_cast<std::byte>((std::to_integer<unsigned>(*upper) << 4U) |
                                                std::to_integer<unsigned>(*lower)));
    }
    return result;
}

[[nodiscard]] auto base64(const std::string_view input) -> std::optional<Bytes> {
    if (input.empty() || input.size() % 4U != 0U || input.contains('=')) {
        return std::nullopt;
    }
    const auto value = [](const char character) -> std::optional<unsigned int> {
        if (character >= 'A' && character <= 'Z') {
            return static_cast<unsigned int>(character - 'A');
        }
        if (character >= 'a' && character <= 'z') {
            return static_cast<unsigned int>(character - 'a' + 26);
        }
        if (character >= '0' && character <= '9') {
            return static_cast<unsigned int>(character - '0' + 52);
        }
        if (character == '+') {
            return 62U;
        }
        if (character == '/') {
            return 63U;
        }
        return std::nullopt;
    };
    Bytes result;
    result.reserve(input.size() / 4U * 3U);
    for (std::size_t index{}; index < input.size(); index += 4U) {
        const auto first = value(input[index]);
        const auto second = value(input[index + 1U]);
        const auto third = value(input[index + 2U]);
        const auto fourth = value(input[index + 3U]);
        if (!first || !second || !third || !fourth) {
            return std::nullopt;
        }
        result.push_back(static_cast<std::byte>((*first << 2U) | (*second >> 4U)));
        result.push_back(static_cast<std::byte>((*second << 4U) | (*third >> 2U)));
        result.push_back(static_cast<std::byte>((*third << 6U) | *fourth));
    }
    return result;
}

[[nodiscard]] auto valid_broker_pin(const Bytes &pin) noexcept -> bool {
    constexpr std::array<std::byte, 15U> prefix{
        std::byte{0},   std::byte{0},   std::byte{0},   std::byte{11},  std::byte{'s'},
        std::byte{'s'}, std::byte{'h'}, std::byte{'-'}, std::byte{'e'}, std::byte{'d'},
        std::byte{'2'}, std::byte{'5'}, std::byte{'5'}, std::byte{'1'}, std::byte{'9'},
    };
    return pin.size() == 51U &&
           std::ranges::equal(prefix.begin(), prefix.end(), pin.begin(),
                              std::next(pin.begin(), static_cast<std::ptrdiff_t>(prefix.size()))) &&
           pin[15] == std::byte{0} && pin[16] == std::byte{0} && pin[17] == std::byte{0} &&
           pin[18] == std::byte{32};
}

[[nodiscard]] auto named_text(InboxJsonReader &reader, const std::string_view name,
                              const bool comma = true) -> Result<std::string> {
    if ((comma && !reader.literal(",")) || !reader.field(name)) {
        return std::unexpected{Error::invalid_input};
    }
    auto value = reader.string();
    return value ? Result<std::string>{std::move(*value)}
                 : Result<std::string>{std::unexpected{Error::invalid_input}};
}
[[nodiscard]] auto named_number(InboxJsonReader &reader, const std::string_view name)
    -> Result<std::uint64_t> {
    if (!reader.literal(",") || !reader.field(name)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto value = reader.number();
    return value ? Result<std::uint64_t>{*value}
                 : Result<std::uint64_t>{std::unexpected{Error::invalid_input}};
}
[[nodiscard]] auto read_mapped_host(InboxJsonReader &reader) -> Result<SeatInboxMappedHost> {
    if (!reader.literal(",") || !reader.field("host") || !reader.literal("{")) {
        return std::unexpected{Error::invalid_input};
    }
    auto id = named_text(reader, "id", false);
    auto address = named_text(reader, "address");
    const auto port = named_number(reader, "port");
    auto public_key = named_text(reader, "public_key");
    auto identity_file = named_text(reader, "identity_file");
    auto security_key = named_text(reader, "security_key_public");
    if (!id || !address || !port || !public_key || !identity_file || !security_key ||
        !reader.literal("}")) {
        return std::unexpected{Error::invalid_input};
    }
    const std::filesystem::path identity{*identity_file};
    if (*port == 0U || *port > 65'535U || id->size() > 253U || address->size() > 253U ||
        public_key->size() > 1'024U || security_key->size() > 1'024U || !identity.is_absolute() ||
        std::ranges::find(identity, "..") != identity.end()) {
        return std::unexpected{Error::denied};
    }
    // INVARIANT: port was checked to be a positive uint16 value above.
    return SeatInboxMappedHost{
        .id = std::move(*id),
        .address = std::move(*address),
        .port = static_cast<std::uint16_t>(*port),
        .public_key = std::move(*public_key),
        .identity_file = identity,
        .security_key_public = std::move(*security_key),
    };
}
[[nodiscard]] auto valid_fingerprint(const std::string_view key) -> bool {
    return key.size() == 50U && key.starts_with("SHA256:") &&
           std::ranges::all_of(key.substr(7U), [](const char character) {
               return (character >= 'A' && character <= 'Z') ||
                      (character >= 'a' && character <= 'z') ||
                      (character >= '0' && character <= '9') || character == '+' ||
                      character == '/';
           });
}
[[nodiscard]] auto read_mapped_route(InboxJsonReader &reader) -> Result<SeatInboxMappedRoute> {
    if (!reader.literal("{")) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route_text = named_text(reader, "route_id", false);
    const auto key = named_text(reader, "selected_key");
    const auto generation = named_number(reader, "generation");
    const auto requester = named_text(reader, "requester_broker");
    const auto target = named_text(reader, "target_broker");
    const auto seat = named_text(reader, "seat_broker");
    auto host = read_mapped_host(reader);
    const auto record_text = named_text(reader, "record_key");
    if (!route_text || !key || !generation || !requester || !target || !seat || !host ||
        !record_text || !reader.literal("}")) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route_bytes = hex(*route_text, 16U);
    const auto record_bytes = hex(*record_text, 32U);
    auto requester_pin = base64(*requester);
    auto target_pin = base64(*target);
    auto seat_pin = base64(*seat);
    if (!route_bytes || !record_bytes || !requester_pin || !target_pin || !seat_pin ||
        !valid_broker_pin(*requester_pin) || !valid_broker_pin(*target_pin) ||
        !valid_broker_pin(*seat_pin) || !valid_fingerprint(*key) || *generation == 0U) {
        return std::unexpected{Error::denied};
    }
    SeatInboxMappedRoute mapped{};
    std::ranges::copy(*route_bytes, mapped.route_id.value.begin());
    std::ranges::copy(*record_bytes, mapped.record_key.begin());
    for (const char character : *key) {
        // INVARIANT: valid_fingerprint accepts only nonnegative ASCII characters.
        mapped.selected_key.value.push_back(static_cast<std::byte>(character));
    }
    mapped.generation = *generation;
    mapped.requester_broker = {.pinned_key = std::move(*requester_pin)};
    mapped.target_broker = {.pinned_key = std::move(*target_pin)};
    mapped.seat_broker = {.pinned_key = std::move(*seat_pin)};
    mapped.host = std::move(*host);
    return mapped;
}
} // namespace

auto detail::validate_root_owned_seat_service_configuration_snapshot(
    const SeatServiceConfigurationSnapshot &snapshot) -> Result<SeatServiceExpiryConfiguration> {
    if (!is_secure_root_configuration(snapshot.opened) ||
        !unchanged_configuration_metadata(snapshot.opened, snapshot.after_read) ||
        snapshot.bytes_read <= 0 || !std::cmp_equal(snapshot.bytes_read, snapshot.opened.st_size) ||
        std::cmp_greater(snapshot.bytes_read, maximum_configuration_bytes) ||
        snapshot.contents.size() != static_cast<std::size_t>(snapshot.bytes_read)) {
        return std::unexpected{Error::denied};
    }
    return parse_seat_service_expiry_configuration(snapshot.contents);
}

auto parse_seat_service_expiry_configuration(const ByteView document)
    -> Result<SeatServiceExpiryConfiguration> {
    if (document.empty() || document.size() > maximum_configuration_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    // INVARIANT: byte storage is contiguous and is viewed only for ASCII configuration parsing.
    std::string_view input{reinterpret_cast<const char *>(document.data()), document.size()};
    std::optional<std::chrono::nanoseconds> admission;
    std::optional<std::chrono::nanoseconds> reply;
    while (!input.empty()) {
        const std::size_t end = input.find('\n');
        const std::string_view line = input.substr(0U, end);
        input = end == std::string_view::npos ? std::string_view{} : input.substr(end + 1U);
        const std::size_t separator = line.find('=');
        if (line.empty() || separator == std::string_view::npos ||
            line.find('=', separator + 1U) != std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        const auto value = milliseconds(line.substr(separator + 1U));
        if (!value.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        if (line.substr(0U, separator) == admission_name && !admission.has_value()) {
            admission = *value;
        } else if (line.substr(0U, separator) == reply_name && !reply.has_value()) {
            reply = *value;
        } else {
            return std::unexpected{Error::invalid_input};
        }
    }
    if (!admission.has_value() || !reply.has_value() || *admission > maximum_admission ||
        *reply < *admission || *reply > Limits::maximum_approval_duration) {
        return std::unexpected{Error::denied};
    }
    return SeatServiceExpiryConfiguration{
        .admission_open_lifetime = *admission,
        .maximum_reply_lifetime = *reply,
    };
}

auto load_root_owned_seat_service_expiry_configuration(const std::filesystem::path &path)
    -> Result<SeatServiceExpiryConfiguration> {
    if (::geteuid() != 0 || !path.is_absolute()) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::denied};
    }
    struct stat metadata{};
    const bool secure =
        ::fstat(descriptor, &metadata) == 0 && is_secure_root_configuration(metadata);
    std::array<std::byte, maximum_configuration_bytes + 1U> contents{};
    const ssize_t count = secure ? ::read(descriptor, contents.data(), contents.size()) : -1;
    struct stat current{};
    const bool current_read = ::fstat(descriptor, &current) == 0;
    static_cast<void>(::close(descriptor));
    if (!current_read) {
        return std::unexpected{Error::denied};
    }
    const std::size_t contents_size =
        count > 0 && std::cmp_less_equal(count, maximum_configuration_bytes)
            ? static_cast<std::size_t>(count)
            : 0U;
    return detail::validate_root_owned_seat_service_configuration_snapshot({
        .contents = ByteView{contents.data(), contents_size},
        .opened = metadata,
        .after_read = current,
        .bytes_read = count,
    });
}

auto parse_seat_inbox_configuration(const ByteView document) -> Result<SeatInboxConfiguration> {
    if (document.empty() || document.size() > maximum_inbox_configuration_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    InboxJsonReader reader{
        // INVARIANT: the input owns these ASCII bytes for the parser's lifetime.
        std::string_view{reinterpret_cast<const char *>(document.data()), document.size()}};
    if (!reader.literal("{") || !reader.field("version")) {
        return std::unexpected{Error::invalid_input};
    }
    const auto version = reader.number();
    if (!version.has_value() || *version != 1U || !reader.literal(",") ||
        !reader.field("runtime_base")) {
        return std::unexpected{Error::invalid_input};
    }
    const auto runtime = reader.string();
    if (!runtime.has_value() || *runtime != fixed_runtime_base || !reader.literal(",") ||
        !reader.field("routes") || !reader.literal("[")) {
        return std::unexpected{Error::denied};
    }
    SeatInboxConfiguration result{.runtime_base = std::filesystem::path{*runtime}, .routes = {}};
    for (bool first = true;; first = false) {
        if (reader.literal("]")) {
            break;
        }
        if (!first && !reader.literal(",")) {
            return std::unexpected{Error::invalid_input};
        }
        auto parsed = read_mapped_route(reader);
        if (!parsed) {
            return std::unexpected{parsed.error()};
        }
        SeatInboxMappedRoute mapped = std::move(*parsed);
        const bool duplicate = std::ranges::any_of(result.routes, [&mapped](const auto &existing) {
            return existing.route_id.value == mapped.route_id.value &&
                   existing.selected_key.value == mapped.selected_key.value;
        });
        if (duplicate ||
            !std::ranges::any_of(mapped.route_id.value,
                                 [](const std::byte byte) { return byte != std::byte{}; }) ||
            !std::ranges::any_of(mapped.record_key,
                                 [](const std::byte byte) { return byte != std::byte{}; })) {
            return std::unexpected{Error::denied};
        }
        result.routes.push_back(std::move(mapped));
    }
    if (!reader.literal("}") || !reader.at_end() || result.routes.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

auto detail::validate_root_owned_seat_inbox_configuration_snapshot(
    const SeatInboxConfigurationSnapshot &snapshot) -> Result<SeatInboxConfiguration> {
    const bool secure =
        S_ISREG(snapshot.opened.st_mode) && snapshot.opened.st_uid == 0 &&
        (static_cast<unsigned int>(snapshot.opened.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
        snapshot.opened.st_size > 0 &&
        std::cmp_less_equal(snapshot.opened.st_size, maximum_inbox_configuration_bytes);
    if (!secure || !unchanged_configuration_metadata(snapshot.opened, snapshot.after_read) ||
        snapshot.bytes_read <= 0 || !std::cmp_equal(snapshot.bytes_read, snapshot.opened.st_size) ||
        std::cmp_greater(snapshot.bytes_read, maximum_inbox_configuration_bytes) ||
        snapshot.contents.size() != static_cast<std::size_t>(snapshot.bytes_read)) {
        return std::unexpected{Error::denied};
    }
    return parse_seat_inbox_configuration(snapshot.contents);
}

auto load_root_owned_seat_inbox_configuration(const std::filesystem::path &path)
    -> Result<SeatInboxConfiguration> {
    if (::geteuid() != 0 || !path.is_absolute()) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::denied};
    }
    struct stat opened{};
    const bool readable =
        ::fstat(descriptor, &opened) == 0 && S_ISREG(opened.st_mode) && opened.st_uid == 0 &&
        (static_cast<unsigned int>(opened.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
        opened.st_size > 0 &&
        std::cmp_less_equal(opened.st_size, maximum_inbox_configuration_bytes);
    std::array<std::byte, maximum_inbox_configuration_bytes + 1U> contents{};
    const ssize_t count = readable ? ::read(descriptor, contents.data(), contents.size()) : -1;
    struct stat after{};
    const bool current_read = ::fstat(descriptor, &after) == 0;
    static_cast<void>(::close(descriptor));
    if (!current_read) {
        return std::unexpected{Error::denied};
    }
    const std::size_t size =
        count > 0 && std::cmp_less_equal(count, maximum_inbox_configuration_bytes)
            ? static_cast<std::size_t>(count)
            : 0U;
    return detail::validate_root_owned_seat_inbox_configuration_snapshot({
        .contents = ByteView{contents.data(), size},
        .opened = opened,
        .after_read = after,
        .bytes_read = count,
    });
}

auto bind_seat_inbox_target_generations(const std::vector<RouteEnrollment> &routes,
                                        const SeatInboxConfiguration &configuration)
    -> Result<std::vector<RouteEnrollment>> {
    std::vector<RouteEnrollment> bound = routes;
    for (RouteEnrollment &route : bound) {
        // A route has one policy generation but one mapping per allowed key. Every mapping of
        // an allowed key must carry the route's pins and the same generation, so that any
        // allowed key later resolves to its own mapping under the bound generation.
        PolicyGeneration generation{};
        bool configured{};
        const auto permitted = [&route](const HardwareKeyFingerprint &key) {
            return key.value == route.route.selected_key.value ||
                   std::ranges::any_of(route.allowed_keys,
                                       [&key](const HardwareKeyFingerprint &allowed) {
                                           return allowed.value == key.value;
                                       });
        };
        for (auto mapping = configuration.routes.begin(); mapping != configuration.routes.end();
             ++mapping) {
            // An unmapped key retains the route value; the master verifier refuses it. A mapping
            // for a key the route does not allow is never selected, so it cannot bind anything.
            if (mapping->route_id.value != route.route.id.value ||
                !permitted(mapping->selected_key)) {
                continue;
            }
            const auto same_selector = [&mapping](const SeatInboxMappedRoute &other) {
                return other.route_id.value == mapping->route_id.value &&
                       other.selected_key.value == mapping->selected_key.value;
            };
            if (mapping->generation == 0U ||
                mapping->requester_broker.pinned_key != route.requester_broker.pinned_key ||
                mapping->target_broker.pinned_key != route.target_broker.pinned_key ||
                mapping->seat_broker.pinned_key != route.seat_broker.pinned_key ||
                std::ranges::find_if(std::next(mapping), configuration.routes.end(),
                                     same_selector) != configuration.routes.end() ||
                (configured && mapping->generation != generation)) {
                return std::unexpected{Error::denied};
            }
            generation = mapping->generation;
            configured = true;
        }
        if (configured) {
            route.route.policy_generation = generation;
        }
    }
    return bound;
}

auto filter_routes_for_local_seat(const std::vector<RouteEnrollment> &routes,
                                  const MachineIdentity &local_seat_broker)
    -> Result<std::vector<RouteEnrollment>> {
    if (local_seat_broker.pinned_key.empty()) {
        return std::unexpected{Error::denied};
    }
    std::vector<RouteEnrollment> local_routes;
    local_routes.reserve(routes.size());
    for (const RouteEnrollment &route : routes) {
        if (route.seat_broker.pinned_key == local_seat_broker.pinned_key) {
            local_routes.push_back(route);
        }
    }
    if (local_routes.empty()) {
        return std::unexpected{Error::denied};
    }
    return local_routes;
}

auto build_seat_service_startup_configuration(const std::vector<RouteEnrollment> &routes,
                                              const UserId popup_uid,
                                              const SeatServiceExpiryConfiguration &expiry)
    -> Result<RootSeatAdmissionControllerConfiguration> {
    const auto identity = enrolled_seat_identity(routes);
    if (popup_uid == 0U || !valid_expiry(expiry) || !identity.has_value()) {
        return std::unexpected{Error::denied};
    }
    return RootSeatAdmissionControllerConfiguration{
        .admission_policy =
            {
                .maximum_active = 1U,
                .maximum_tracked_requests = 64U,
                .admission_open_lifetime = expiry.admission_open_lifetime,
                .maximum_reply_lifetime = expiry.maximum_reply_lifetime,
            },
        .lock_source =
            {
                .uid = popup_uid,
                .seat = seat_name,
                .omarchy_path = omarchy_path,
            },
        .popup_uid = popup_uid,
        .issuer =
            {
                .private_key = std::filesystem::path{seat_private_key_path},
                .issuer = *identity,
            },
    };
}

auto build_seat_signing_startup_configuration(
    const std::vector<RouteEnrollment> &routes,
    const RootSeatAdmissionControllerConfiguration &admission,
    const SeatServiceExpiryConfiguration &expiry)
    -> Result<RootSeatSigningControllerConfiguration> {
    const auto enrolled = enrolled_seat_identity(routes);
    if (!valid_expiry(expiry) || !enrolled.has_value() || admission.popup_uid != managed_uid ||
        admission.lock_source.uid != managed_uid || admission.lock_source.seat != seat_name ||
        admission.lock_source.omarchy_path != omarchy_path ||
        admission.issuer.issuer.pinned_key != enrolled->pinned_key ||
        admission.issuer.private_key != seat_private_key_path) {
        return std::unexpected{Error::denied};
    }
    return RootSeatSigningControllerConfiguration{
        .routes = routes,
        .lock_source = admission.lock_source,
        .issuer =
            {
                .private_key = admission.issuer.private_key,
                .issuer = admission.issuer.issuer,
            },
        .policy =
            {
                .maximum_active = Limits::maximum_pending_jobs_per_uid,
                .retention_lifetime = expiry.maximum_reply_lifetime,
            },
    };
}

auto build_seat_observation_route_configuration(const RouteEnrollment &enrolled,
                                                const ChallengeV2 &challenge,
                                                const MachineIdentity &local_seat_broker,
                                                const BootIdentity &local_seat_boot)
    -> Result<SeatChallengeVerifierConfiguration> {
    const auto nonzero_boot = [](const BootIdentity &boot) {
        return boot.value.size() == 32U &&
               std::ranges::any_of(boot.value,
                                   [](const std::byte value) { return value != std::byte{}; });
    };
    if (enrolled.route.id.value != challenge.route_id.value ||
        !std::ranges::any_of(enrolled.route.id.value,
                             [](const std::byte value) { return value != std::byte{}; }) ||
        enrolled.route.target.pinned_key.empty() || enrolled.route.seat.pinned_key.empty() ||
        enrolled.target_broker.pinned_key.empty() || enrolled.seat_broker.pinned_key.empty() ||
        enrolled.seat_broker.pinned_key != local_seat_broker.pinned_key ||
        enrolled.route.target.pinned_key != challenge.target.pinned_key ||
        enrolled.route.seat.pinned_key != challenge.seat.pinned_key ||
        !nonzero_boot(challenge.broker_boot_identity) || !nonzero_boot(local_seat_boot)) {
        return std::unexpected{Error::denied};
    }
    return SeatChallengeVerifierConfiguration{
        .target_broker = enrolled.target_broker,
        .target_boot_identity = challenge.broker_boot_identity,
        .seat_broker = enrolled.seat_broker,
        .route_target = enrolled.route.target,
        .route_seat = enrolled.route.seat,
        .route_id = enrolled.route.id,
        .seat_boot_identity = local_seat_boot,
    };
}

} // namespace omarchy::privilege
