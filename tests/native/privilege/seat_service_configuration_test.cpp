#include "broker.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"

#include <cstddef>
#include <iostream>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool value, const std::string_view name) -> bool {
    if (!value) {
        std::cerr << "failed: " << name << '\n';
    }
    return value;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto explicit_bounded_expiry_is_accepted() -> bool {
    const auto parsed = privilege::parse_seat_service_expiry_configuration(
        bytes("admission_open_milliseconds=2000\nmaximum_reply_milliseconds=120000\n"));
    return check(parsed.has_value(), "complete explicit expiry parses") &&
           check(parsed->admission_open_lifetime == std::chrono::seconds{2},
                 "two second admission bound is retained") &&
           check(parsed->maximum_reply_lifetime == std::chrono::seconds{120},
                 "configured reply bound is retained");
}

[[nodiscard]] auto missing_or_out_of_bound_expiry_is_refused() -> bool {
    return check(!privilege::parse_seat_service_expiry_configuration(
                      bytes("admission_open_milliseconds=2\n"))
                      .has_value(),
                 "missing reply expiry is refused") &&
           check(!privilege::parse_seat_service_expiry_configuration(
                      bytes("admission_open_milliseconds=2001\nmaximum_reply_"
                            "milliseconds=3000\n"))
                      .has_value(),
                 "admission longer than two seconds is refused") &&
           check(!privilege::parse_seat_service_expiry_configuration(
                      bytes("admission_open_milliseconds=100\nmaximum_reply_"
                            "milliseconds=99\n"))
                      .has_value(),
                 "reply shorter than admission is refused");
}

[[nodiscard]] auto secure_metadata(const std::size_t size, const ino_t inode) -> struct stat {
    struct stat metadata{};
    metadata.st_mode = S_IFREG | S_IRUSR | S_IWUSR;
    metadata.st_uid = 0U;
    metadata.st_size = static_cast<off_t>(size);
    metadata.st_dev = 17;
    metadata.st_ino = inode;
    metadata.st_mtim = {.tv_sec = 3, .tv_nsec = 4};
    metadata.st_ctim = {.tv_sec = 5, .tv_nsec = 6};
    return metadata;
}

[[nodiscard]] auto
short_read_and_post_read_mutation_are_refused() -> bool {
    const privilege::Bytes document =
        bytes("admission_open_milliseconds=100\nmaximum_reply_milliseconds=200\n");
    const struct stat opened = secure_metadata(document.size(), 19);
    const privilege::detail::SeatServiceConfigurationSnapshot complete_read{
        .contents = privilege::ByteView{document.data(), document.size()},
        .opened = opened,
        .after_read = opened,
        .bytes_read = static_cast<ssize_t>(document.size()),
    };
    const privilege::detail::SeatServiceConfigurationSnapshot short_read{
        .contents = privilege::ByteView{document.data(), document.size() - 1U},
        .opened = opened,
        .after_read = opened,
        .bytes_read = static_cast<ssize_t>(document.size() - 1U),
    };
    struct stat mutated = opened;
    ++mutated.st_ctim.tv_nsec;
    const privilege::detail::SeatServiceConfigurationSnapshot post_read_mutation{
        .contents = privilege::ByteView{document.data(), document.size()},
        .opened = opened,
        .after_read = mutated,
        .bytes_read = static_cast<ssize_t>(document.size()),
    };
    return check(privilege::detail::validate_root_owned_seat_service_configuration_snapshot(
                     complete_read)
                     .has_value(),
                 "complete unchanged root-owned snapshot is accepted") &&
           check(!privilege::detail::validate_root_owned_seat_service_configuration_snapshot(
                      short_read)
                      .has_value(),
                 "short read is refused") &&
           check(!privilege::detail::validate_root_owned_seat_service_configuration_snapshot(
                      post_read_mutation)
                      .has_value(),
                 "post-read configuration mutation is refused");
}

[[nodiscard]] auto route(const std::string_view seat_key, const privilege::UserId caller_uid)
    -> privilege::RouteEnrollment {
    privilege::RouteEnrollment result{};
    result.seat_broker.pinned_key = bytes(seat_key);
    result.caller_uids = {caller_uid};
    return result;
}

[[nodiscard]] auto local_seat_routes_exclude_foreign_seats() -> bool {
    const privilege::MachineIdentity main_seat{.pinned_key = bytes("seat-main")};
    const std::vector<privilege::RouteEnrollment> routes{
        route("seat-main", 1000U),
        route("seat-laptop", 1000U),
        route("seat-main", 1000U),
    };
    const auto local_routes = privilege::filter_routes_for_local_seat(routes, main_seat);
    const auto unknown_routes = privilege::filter_routes_for_local_seat(
        routes, privilege::MachineIdentity{.pinned_key = bytes("seat-asus")});
    const auto single_route = privilege::filter_routes_for_local_seat(
        std::vector<privilege::RouteEnrollment>{route("seat-main", 1000U)}, main_seat);
    return check(local_routes.has_value() && local_routes->size() == 2U &&
                     local_routes->front().seat_broker.pinned_key == main_seat.pinned_key &&
                     local_routes->back().seat_broker.pinned_key == main_seat.pinned_key,
                 "local seat filtering excludes foreign seats") &&
           check(!unknown_routes.has_value(), "unknown seat is refused") &&
           check(single_route.has_value() && single_route->size() == 1U,
                 "single seat enrollment remains accepted");
}

[[nodiscard]] auto startup_configuration_is_built_from_enrolled_seat() -> bool {
    const privilege::SeatServiceExpiryConfiguration expiry{
        .admission_open_lifetime = std::chrono::milliseconds{100},
        .maximum_reply_lifetime = std::chrono::seconds{10},
    };
    const auto configuration = privilege::build_seat_service_startup_configuration(
        std::vector<privilege::RouteEnrollment>{route("seat-key", 1000U)}, 1000U, expiry);
    return check(configuration.has_value(), "enrolled startup configuration builds") &&
           check(configuration->admission_policy.maximum_active == 1U,
                 "startup fixes one active admission") &&
           check(configuration->admission_policy.maximum_tracked_requests == 64U,
                 "startup fixes bounded retained requests") &&
           check(configuration->admission_policy.admission_open_lifetime ==
                         expiry.admission_open_lifetime &&
                     configuration->admission_policy.maximum_reply_lifetime ==
                         expiry.maximum_reply_lifetime,
                 "startup retains checked expiry") &&
           check(configuration->lock_source.uid == 1000U &&
                     configuration->lock_source.seat == "seat0" &&
                     configuration->lock_source.omarchy_path == "/usr/share/omarchy",
                 "startup fixes the local approval seat") &&
           check(configuration->issuer.private_key == "/var/lib/omarchy-privilege/identity/"
                                                      "seat-broker-ed25519" &&
                     configuration->issuer.issuer.pinned_key == bytes("seat-key"),
                 "startup fixes the enrolled issuer and key path");
}

[[nodiscard]] auto startup_configuration_refuses_untrusted_inputs() -> bool {
    const privilege::SeatServiceExpiryConfiguration valid_expiry{
        .admission_open_lifetime = std::chrono::milliseconds{100},
        .maximum_reply_lifetime = std::chrono::seconds{10},
    };
    const privilege::SeatServiceExpiryConfiguration invalid_expiry{
        .admission_open_lifetime = std::chrono::seconds{3},
        .maximum_reply_lifetime = std::chrono::seconds{10},
    };
    return check(!privilege::build_seat_service_startup_configuration(
                      std::vector<privilege::RouteEnrollment>{route("seat-key", 1001U)}, 1000U,
                      valid_expiry)
                      .has_value(),
                 "startup refuses an unenrolled approval seat") &&
           check(!privilege::build_seat_service_startup_configuration(
                      std::vector<privilege::RouteEnrollment>{
                          route("seat-one", 1000U),
                          route("seat-two", 1000U),
                      },
                      1000U, valid_expiry)
                      .has_value(),
                 "startup refuses conflicting enrolled seats") &&
           check(!privilege::build_seat_service_startup_configuration(
                      std::vector<privilege::RouteEnrollment>{route("seat-key", 1000U)}, 0U,
                      valid_expiry)
                      .has_value(),
                 "startup refuses a root popup user") &&
           check(!privilege::build_seat_service_startup_configuration(
                      std::vector<privilege::RouteEnrollment>{route("seat-key", 1000U)}, 1000U,
                      invalid_expiry)
                      .has_value(),
                 "startup refuses an unchecked expiry");
}

[[nodiscard]] auto observation_route_uses_enrollment_and_rejects_other_seats() -> bool {
    privilege::RouteEnrollment enrolled{};
    enrolled.route.id.value[0] = std::byte{1};
    enrolled.route.target.pinned_key = bytes("target-route");
    enrolled.route.seat.pinned_key = bytes("seat-route");
    enrolled.target_broker.pinned_key = bytes("target-broker");
    enrolled.seat_broker.pinned_key = bytes("seat-broker");
    privilege::ChallengeV2 challenge{};
    challenge.route_id = enrolled.route.id;
    challenge.target = enrolled.route.target;
    challenge.seat = enrolled.route.seat;
    challenge.broker_boot_identity.value = privilege::Bytes(32U, std::byte{2});
    const privilege::BootIdentity local_boot{.value = privilege::Bytes(32U, std::byte{3})};
    const auto configuration = privilege::build_seat_observation_route_configuration(
        enrolled, challenge, enrolled.seat_broker, local_boot);
    if (!check(configuration.has_value(), "enrolled observation route builds")) {
        return false;
    }
    const privilege::MachineIdentity other_seat{.pinned_key = bytes("other-seat")};
    challenge.target.pinned_key = bytes("different-target");
    const bool wrong_target_refused = !privilege::build_seat_observation_route_configuration(
                                           enrolled, challenge, enrolled.seat_broker, local_boot)
                                           .has_value();
    challenge.target = enrolled.route.target;
    return check(configuration->target_broker.pinned_key == enrolled.target_broker.pinned_key &&
                     configuration->seat_broker.pinned_key == enrolled.seat_broker.pinned_key &&
                     configuration->target_boot_identity.value ==
                         privilege::Bytes(32U, std::byte{2}) &&
                     configuration->seat_boot_identity.value == local_boot.value,
                 "configuration binds enrolled brokers and both boots") &&
           check(wrong_target_refused, "mismatched target route refuses") &&
           check(!privilege::build_seat_observation_route_configuration(enrolled, challenge,
                                                                        other_seat, local_boot)
                      .has_value(),
                 "another local seat refuses");
}

[[nodiscard]] auto signing_startup_uses_same_enrolled_seat_and_expiry() -> bool {
    const privilege::SeatServiceExpiryConfiguration expiry{
        .admission_open_lifetime = std::chrono::milliseconds{100},
        .maximum_reply_lifetime = std::chrono::seconds{600},
    };
    const std::vector routes{route("seat-key", 1000U)};
    const auto admission =
        privilege::build_seat_service_startup_configuration(routes, 1000U, expiry);
    if (!check(admission.has_value(), "admission startup for signing builds")) {
        return false;
    }
    const auto signing =
        privilege::build_seat_signing_startup_configuration(routes, *admission, expiry);
    auto wrong_admission = *admission;
    wrong_admission.issuer.issuer.pinned_key = bytes("wrong-seat");
    const auto wrong =
        privilege::build_seat_signing_startup_configuration(routes, wrong_admission, expiry);
    auto wrong_lock_seat = *admission;
    wrong_lock_seat.lock_source.seat = "seat1";
    auto wrong_lock_path = *admission;
    wrong_lock_path.lock_source.omarchy_path = "/tmp/omarchy";
    return check(signing.has_value() && signing->routes.size() == 1U,
                 "signing retains the enrolled routes") &&
           check(signing->issuer.issuer.pinned_key == admission->issuer.issuer.pinned_key &&
                     signing->issuer.private_key == admission->issuer.private_key &&
                     signing->lock_source.uid == admission->lock_source.uid,
                 "signing uses the same seat key and lock source") &&
           check(signing->policy.maximum_active == 16U &&
                     signing->policy.retention_lifetime == std::chrono::seconds{600},
                 "signing retains the configured bounded reply lifetime") &&
           check(!wrong.has_value(), "different signing seat is refused") &&
           check(
               !privilege::build_seat_signing_startup_configuration(routes, wrong_lock_seat, expiry)
                    .has_value(),
               "different lock seat is refused") &&
           check(
               !privilege::build_seat_signing_startup_configuration(routes, wrong_lock_path, expiry)
                    .has_value(),
               "different Omarchy path is refused");
}

[[nodiscard]] auto canonical_inbox_mapping_binds_only_root_rendered_fields() -> bool {
    constexpr std::string_view document{
        R"json({"version":1,"runtime_base":"/run/user/1000/omarchy-auth-prompts/privilege-connection","routes":[{"route_id":"01000000000000000000000000000000","selected_key":"SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0","generation":9,"requester_broker":"AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","target_broker":"AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","seat_broker":"AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","host":{"id":"target-host","address":"10.0.0.8","port":22,"public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","identity_file":"/home/ntw/.ssh/privilege","security_key_public":"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAAB3NzaDpudHc="},"record_key":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}]})json"};
    const auto parsed = privilege::parse_seat_inbox_configuration(bytes(document));
    const auto reordered = privilege::parse_seat_inbox_configuration(bytes(
        R"json({"runtime_base":"/run/user/1000/omarchy-auth-prompts/privilege-connection","version":1,"routes":[]})json"));
    return check(parsed.has_value(), "canonical inbox mapping parses") &&
           check(parsed->routes.size() == 1U && parsed->routes.front().generation == 9U &&
                     parsed->routes.front().host.port == 22U &&
                     parsed->routes.front().record_key[31] == std::byte{0x1F},
                 "mapping retains route selector and fixed master profile") &&
           check(!reordered.has_value(), "reordered mapping fields refuse");
}

[[nodiscard]] auto inbox_target_generation_does_not_replace_the_local_policy() -> bool {
    auto enrolled = route("seat-key", 1000U);
    enrolled.route.id.value[0] = std::byte{1};
    enrolled.route.selected_key.value = bytes("key");
    enrolled.route.policy_generation = 3U;
    enrolled.requester_broker.pinned_key = bytes("requester");
    enrolled.target_broker.pinned_key = bytes("target");
    privilege::SeatInboxMappedRoute mapping;
    mapping.route_id = enrolled.route.id;
    mapping.selected_key = enrolled.route.selected_key;
    mapping.generation = 2U;
    mapping.requester_broker = enrolled.requester_broker;
    mapping.target_broker = enrolled.target_broker;
    mapping.seat_broker = enrolled.seat_broker;
    const std::vector routes{enrolled};
    const privilege::SeatInboxConfiguration configuration{.runtime_base = {}, .routes = {mapping}};
    const auto bound = privilege::bind_seat_inbox_target_generations(routes, configuration);
    return check(bound.has_value() && bound->size() == 1U &&
                     bound->front().route.policy_generation == 2U &&
                     routes.front().route.policy_generation == 3U &&
                     bound->front().route.id.value == enrolled.route.id.value &&
                     bound->front().caller_uids == enrolled.caller_uids,
                 "inbox uses target generation two while seat policy remains three");
}

[[nodiscard]] auto inbox_target_generation_rejects_changed_identity() -> bool {
    auto enrolled = route("seat-key", 1000U);
    enrolled.route.id.value[0] = std::byte{1};
    enrolled.route.selected_key.value = bytes("key");
    enrolled.route.policy_generation = 3U;
    enrolled.requester_broker.pinned_key = bytes("requester");
    enrolled.target_broker.pinned_key = bytes("target");
    privilege::SeatInboxMappedRoute mapping;
    mapping.route_id = enrolled.route.id;
    mapping.selected_key = enrolled.route.selected_key;
    mapping.generation = 2U;
    mapping.requester_broker = enrolled.requester_broker;
    mapping.target_broker.pinned_key = bytes("other-target");
    mapping.seat_broker = enrolled.seat_broker;
    const privilege::SeatInboxConfiguration configuration{.runtime_base = {}, .routes = {mapping}};
    return check(
        !privilege::bind_seat_inbox_target_generations({enrolled}, configuration).has_value(),
        "root mapping cannot replace the enrolled target broker");
}

[[nodiscard]] auto inbox_target_generation_binds_every_allowed_key_mapping() -> bool {
    auto enrolled = route("seat-key", 1000U);
    enrolled.route.id.value[0] = std::byte{1};
    enrolled.route.selected_key.value = bytes("key-0407");
    enrolled.allowed_keys = {{.value = bytes("key-0406")}, {.value = bytes("key-0407")}};
    enrolled.route.policy_generation = 3U;
    enrolled.requester_broker.pinned_key = bytes("requester");
    enrolled.target_broker.pinned_key = bytes("target");
    const auto mapping_for = [&enrolled](const std::string_view key,
                                         const privilege::PolicyGeneration generation) {
        privilege::SeatInboxMappedRoute mapping;
        mapping.route_id = enrolled.route.id;
        mapping.selected_key.value = bytes(key);
        mapping.generation = generation;
        mapping.requester_broker = enrolled.requester_broker;
        mapping.target_broker = enrolled.target_broker;
        mapping.seat_broker = enrolled.seat_broker;
        return mapping;
    };
    // Only the non-default key is mapped: the generation still binds from its own mapping.
    const auto non_default_only = privilege::bind_seat_inbox_target_generations(
        {enrolled}, {.runtime_base = {}, .routes = {mapping_for("key-0406", 2U)}});
    const auto both = privilege::bind_seat_inbox_target_generations(
        {enrolled},
        {.runtime_base = {}, .routes = {mapping_for("key-0406", 2U), mapping_for("key-0407", 2U)}});
    const auto disagreeing = privilege::bind_seat_inbox_target_generations(
        {enrolled},
        {.runtime_base = {}, .routes = {mapping_for("key-0406", 2U), mapping_for("key-0407", 4U)}});
    const auto duplicate = privilege::bind_seat_inbox_target_generations(
        {enrolled},
        {.runtime_base = {}, .routes = {mapping_for("key-0406", 2U), mapping_for("key-0406", 2U)}});
    auto foreign_pins = mapping_for("key-0406", 2U);
    foreign_pins.target_broker.pinned_key = bytes("other-target");
    const auto changed_pins = privilege::bind_seat_inbox_target_generations(
        {enrolled}, {.runtime_base = {}, .routes = {foreign_pins}});
    // A mapping for a key outside allowed_keys is ignored and never binds a generation.
    const auto unallowed = privilege::bind_seat_inbox_target_generations(
        {enrolled}, {.runtime_base = {}, .routes = {mapping_for("key-other", 8U)}});
    // The renderer gives every key's mapping the profile generation, so these never disagree on
    // an installed config. A mismatch on the non-default key must still refuse, in either order.
    const auto non_default_disagrees = privilege::bind_seat_inbox_target_generations(
        {enrolled},
        {.runtime_base = {}, .routes = {mapping_for("key-0407", 2U), mapping_for("key-0406", 5U)}});
    const auto non_default_zero = privilege::bind_seat_inbox_target_generations(
        {enrolled}, {.runtime_base = {}, .routes = {mapping_for("key-0406", 0U)}});
    return check(!non_default_disagrees.has_value(),
                 "non-default mapping with another generation refuses") &&
           check(!non_default_zero.has_value(),
                 "non-default mapping with zero generation refuses") &&
           check(non_default_only.has_value() &&
                     non_default_only->front().route.policy_generation == 2U,
                 "non-default key mapping binds the generation") &&
           check(both.has_value() && both->front().route.policy_generation == 2U,
                 "both key mappings bind one generation") &&
           check(!disagreeing.has_value(), "mappings of one route must agree on generation") &&
           check(!duplicate.has_value(), "duplicate mapping for one key refuses") &&
           check(!changed_pins.has_value(), "non-default mapping with other pins refuses") &&
           check(unallowed.has_value() && unallowed->front().route.policy_generation == 3U,
                 "mapping for an unallowed key binds nothing");
}

} // namespace

auto main() -> int {
    return inbox_target_generation_does_not_replace_the_local_policy() &&
                   inbox_target_generation_binds_every_allowed_key_mapping() &&
                   inbox_target_generation_rejects_changed_identity() &&
                   explicit_bounded_expiry_is_accepted() &&
                   missing_or_out_of_bound_expiry_is_refused() &&
                   short_read_and_post_read_mutation_are_refused() &&
                   local_seat_routes_exclude_foreign_seats() &&
                   startup_configuration_is_built_from_enrolled_seat() &&
                   startup_configuration_refuses_untrusted_inputs() &&
                   observation_route_uses_enrollment_and_rejects_other_seats() &&
                   signing_startup_uses_same_enrolled_seat_and_expiry() &&
                   canonical_inbox_mapping_binds_only_root_rendered_fields()
               ? 0
               : 1;
}
