#include "interactive_launch_wire.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto hex_bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size() / 2U);
    for (std::size_t index{}; index < value.size(); index += 2U) {
        const auto nibble = [](const char character) -> std::uint32_t {
            return static_cast<std::uint32_t>(character >= 'a' ? character - 'a' + 10
                                                               : character - '0');
        };
        result.push_back(
            static_cast<std::byte>((nibble(value[index]) << 4U) | nibble(value[index + 1U])));
    }
    return result;
}

[[nodiscard]] auto route_id() -> privilege::RouteId {
    privilege::RouteId route;
    for (std::size_t index{}; index < route.value.size(); ++index) {
        route.value[index] = static_cast<std::byte>(index);
    }
    return route;
}

[[nodiscard]] auto scope_id() -> privilege::RequestId {
    privilege::RequestId scope;
    for (std::size_t index{}; index < scope.value.size(); ++index) {
        scope.value[index] = static_cast<std::byte>(index + 0x10U);
    }
    return scope;
}

[[nodiscard]] auto acknowledgement_nonce() -> privilege::Nonce {
    privilege::Nonce nonce;
    for (std::size_t index{}; index < nonce.value.size(); ++index) {
        nonce.value[index] = static_cast<std::byte>(index + 0x20U);
    }
    return nonce;
}

[[nodiscard]] auto launcher() -> privilege::ProcessIdentity {
    return {.uid = 1'000U, .pid = 1'001, .start_identity = 2U};
}

[[nodiscard]] auto pty_request() -> privilege::InteractiveLaunchRequest {
    return {
        .topology = privilege::InteractiveStdioTopology::pty,
        .argv = {hex_bytes("2f62696e2f7368")},
        .working_directory = "/",
        .environment = {"TERM=xterm"},
    };
}

[[nodiscard]] auto exact_canonical_vectors() -> bool {
    const auto route = route_id();
    const auto scope = scope_id();
    const auto nonce = acknowledgement_nonce();
    const auto prepared = privilege::InteractiveLaunchPrepared{
        .route_id = route,
        .scope_id = scope,
        .acknowledgement_nonce = nonce,
        .uid = 1'000U,
        .launcher = launcher(),
        .remaining_lifetime = std::chrono::nanoseconds{120'000'000'000LL},
    };
    const auto acknowledgement = privilege::InteractiveLaunchAcknowledgement{
        .scope_id = scope,
        .route_id = route,
        .acknowledgement_nonce = nonce,
        .launcher = launcher(),
    };
    const auto confirmed = privilege::InteractiveReleaseConfirmed{
        .route_id = route,
        .scope_id = scope,
        .acknowledgement_nonce = nonce,
        .launcher = launcher(),
    };
    const auto record = privilege::InteractiveExitRecord{
        .route_id = route,
        .scope_id = scope,
        .launcher = launcher(),
        .state = privilege::InteractiveExitRunning{},
    };

    const std::array vectors{
        std::pair{privilege::encode_interactive_launch_request(route, pty_request()),
                  hex_bytes("50494c5301000102030405060708090a0b0c0d0e0f000100072f62696e"
                            "2f736800012f"
                            "01000a5445524d3d787465726d")},
        std::pair{privilege::encode_interactive_launch_reply(prepared),
                  hex_bytes("50494c410100000102030405060708090a0b0c0d0e0f10111213"
                            "1415161718191a1b1c"
                            "1d1e1f202122232425262728292a2b2c2d2e2f30313233343536"
                            "3738393a3b3c3d3e3f"
                            "000003e8000003e900000000000000020000001bf08eb000")},
        std::pair{privilege::encode_interactive_launch_acknowledgement(acknowledgement),
                  hex_bytes("50494c4b01101112131415161718191a1b1c1d1e1f0001020304050607"
                            "08090a0b0c0d"
                            "0e0f202122232425262728292a2b2c2d2e2f303132333435363738393a"
                            "3b3c3d3e3f00"
                            "0003e90000000000000002")},
        std::pair{privilege::encode_interactive_release_reply(confirmed),
                  hex_bytes("50494c520100000102030405060708090a0b0c0d0e0f10111213"
                            "1415161718191a1b1c"
                            "1d1e1f202122232425262728292a2b2c2d2e2f30313233343536"
                            "3738393a3b3c3d3e3f"
                            "000003e90000000000000002")},
        std::pair{privilege::encode_interactive_release_reply(
                      privilege::InteractiveWireRefusal{.error = privilege::Error::denied}),
                  hex_bytes("50494c52010102")},
        std::pair{privilege::encode_interactive_exit_query({.route_id = route, .scope_id = scope}),
                  hex_bytes("50494c5101000102030405060708090a0b0c0d0e0f1011121314"
                            "15161718191a1b1c1d1e1f")},
        std::pair{privilege::encode_interactive_exit_reply(record),
                  hex_bytes("50494c580100000102030405060708090a0b0c0d0e0f10111213"
                            "1415161718191a1b1c"
                            "1d1e1f000003e9000000000000000200")},
        std::pair{privilege::encode_interactive_exit_reply(privilege::InteractiveExitRecord{
                      .route_id = route,
                      .scope_id = scope,
                      .launcher = launcher(),
                      .state = privilege::InteractiveExitExited{.exit_code = 42U},
                  }),
                  hex_bytes("50494c580100000102030405060708090a0b0c0d0e0f10111213141516"
                            "1718191a1b1c"
                            "1d1e1f000003e90000000000000002012a")},
        std::pair{privilege::encode_interactive_exit_reply(privilege::InteractiveExitRecord{
                      .route_id = route,
                      .scope_id = scope,
                      .launcher = launcher(),
                      .state = privilege::InteractiveExitSignaled{.signal = 15U},
                  }),
                  hex_bytes("50494c580100000102030405060708090a0b0c0d0e0f10111213141516"
                            "1718191a1b1c"
                            "1d1e1f000003e90000000000000002020f")},
        std::pair{privilege::encode_interactive_exit_reply(privilege::InteractiveExitRecord{
                      .route_id = route,
                      .scope_id = scope,
                      .launcher = launcher(),
                      .state = privilege::InteractiveExitUnknown{},
                  }),
                  hex_bytes("50494c580100000102030405060708090a0b0c0d0e0f10111213"
                            "1415161718191a1b1c"
                            "1d1e1f000003e9000000000000000203")},
        std::pair{privilege::encode_interactive_exit_reply(
                      privilege::InteractiveWireRefusal{.error = privilege::Error::expired}),
                  hex_bytes("50494c58010103")},
    };
    return std::ranges::all_of(vectors, [](const auto &vector) {
        const auto &[actual, expected] = vector;
        return check(actual.has_value(), "canonical vector encodes") &&
               check(*actual == expected, "canonical vector bytes match");
    });
}

[[nodiscard]] auto round_trips_and_descriptor_counts() -> bool {
    const auto route = route_id();
    const auto pty = privilege::encode_interactive_launch_request(route, pty_request());
    const auto decoded_pty =
        pty.has_value()
            ? privilege::decode_interactive_launch_request(*pty, {.received_file_descriptors = 1U})
            : privilege::Result<std::pair<privilege::RouteId, privilege::InteractiveLaunchRequest>>{
                  std::unexpected{privilege::Error::invalid_input}};
    privilege::InteractiveLaunchRequest pipes = pty_request();
    pipes.topology = privilege::InteractiveStdioTopology::pipes;
    const auto encoded_pipes = privilege::encode_interactive_launch_request(route, pipes);
    const auto decoded_pipes =
        encoded_pipes.has_value()
            ? privilege::decode_interactive_launch_request(*encoded_pipes,
                                                           {.received_file_descriptors = 3U})
            : privilege::Result<std::pair<privilege::RouteId, privilege::InteractiveLaunchRequest>>{
                  std::unexpected{privilege::Error::invalid_input}};
    const auto prepared =
        privilege::encode_interactive_launch_reply(privilege::InteractiveLaunchPrepared{
            .route_id = route,
            .scope_id = scope_id(),
            .acknowledgement_nonce = acknowledgement_nonce(),
            .uid = 1'000U,
            .launcher = launcher(),
            .remaining_lifetime = std::chrono::nanoseconds{1},
        });
    const auto decoded_prepared = prepared.has_value()
                                      ? privilege::decode_interactive_launch_reply(
                                            *prepared, {.received_file_descriptors = 1U})
                                      : privilege::Result<privilege::InteractiveLaunchReply>{
                                            std::unexpected{privilege::Error::invalid_input}};
    return check(decoded_pty.has_value(), "PTY launch decodes with one descriptor") &&
           check(decoded_pipes.has_value(), "pipe launch decodes with ordered three descriptors") &&
           check(decoded_pty->second.topology == privilege::InteractiveStdioTopology::pty,
                 "PTY topology round-trips") &&
           check(decoded_pipes->second.topology == privilege::InteractiveStdioTopology::pipes,
                 "pipe topology round-trips") &&
           check(
               decoded_prepared.has_value() &&
                   std::holds_alternative<privilege::InteractiveLaunchPrepared>(*decoded_prepared),
               "prepared reply requires one pidfd");
}

[[nodiscard]] auto maximum_boundaries_encode() -> bool {
    const auto route = route_id();
    auto maximum_cwd = std::string{"/"};
    maximum_cwd.append(4'095U, 'a');
    const privilege::InteractiveLaunchRequest maximum_argv{
        .topology = privilege::InteractiveStdioTopology::pty,
        .argv = privilege::Argv(64U, hex_bytes("61")),
        .working_directory = maximum_cwd,
        .environment = {"TERM=x"},
    };
    privilege::InteractiveLaunchRequest maximum_argument = maximum_argv;
    maximum_argument.argv = {privilege::Bytes(4'096U, std::byte{'a'})};
    privilege::InteractiveLaunchRequest maximum_argv_total = maximum_argv;
    maximum_argv_total.argv = privilege::Argv(4U, privilege::Bytes(4'096U, std::byte{'a'}));
    privilege::InteractiveLaunchRequest maximum_environment = maximum_argv;
    maximum_environment.argv = {hex_bytes("61")};
    maximum_environment.environment = std::vector<std::string>(32U, "TERM=x");
    privilege::InteractiveLaunchRequest maximum_environment_item = maximum_environment;
    maximum_environment_item.environment = {"TERM=" + std::string(4'091U, 'x')};
    privilege::InteractiveLaunchRequest maximum_environment_total = maximum_environment;
    maximum_environment_total.environment =
        std::vector<std::string>(4U, "TERM=" + std::string(4'091U, 'x'));
    return check(privilege::encode_interactive_launch_request(route, maximum_argv).has_value(),
                 "maximum argv count and cwd encode") &&
           check(privilege::encode_interactive_launch_request(route, maximum_argument).has_value(),
                 "maximum argv item encodes") &&
           check(
               privilege::encode_interactive_launch_request(route, maximum_argv_total).has_value(),
               "maximum argv total encodes") &&
           check(
               privilege::encode_interactive_launch_request(route, maximum_environment).has_value(),
               "maximum environment count encodes") &&
           check(privilege::encode_interactive_launch_request(route, maximum_environment_item)
                     .has_value(),
                 "maximum environment item encodes") &&
           check(privilege::encode_interactive_launch_request(route, maximum_environment_total)
                     .has_value(),
                 "maximum environment total encodes");
}

[[nodiscard]] auto malformed_or_unsafe_packets_refuse() -> bool {
    const auto route = route_id();
    const auto encoded = privilege::encode_interactive_launch_request(route, pty_request());
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    privilege::Bytes invalid_topology = *encoded;
    invalid_topology[21U] = std::byte{2};
    privilege::Bytes zero_route = *encoded;
    for (std::size_t index{5U}; index < 21U; ++index) {
        zero_route[index] = std::byte{};
    }
    privilege::Bytes shortened = *encoded;
    shortened.pop_back();
    return check(!privilege::decode_interactive_launch_request(*encoded,
                                                               {.received_file_descriptors = 0U})
                      .has_value(),
                 "PTY descriptor omission refused") &&
           check(!privilege::decode_interactive_launch_request(*encoded,
                                                               {.received_file_descriptors = 2U})
                      .has_value(),
                 "PTY descriptor excess refused") &&
           check(!privilege::decode_interactive_launch_request(trailing,
                                                               {.received_file_descriptors = 1U})
                      .has_value(),
                 "trailing launch bytes refused") &&
           check(!privilege::decode_interactive_launch_request(invalid_topology,
                                                               {.received_file_descriptors = 1U})
                      .has_value(),
                 "unknown topology refused") &&
           check(!privilege::decode_interactive_launch_request(zero_route,
                                                               {.received_file_descriptors = 1U})
                      .has_value(),
                 "zero route refused") &&
           check(!privilege::decode_interactive_launch_request(shortened,
                                                               {.received_file_descriptors = 1U})
                      .has_value(),
                 "truncated launch refused") &&
           check(!privilege::decode_interactive_launch_request(
                      *encoded, {.received_file_descriptors = 1U, .packet_truncated = true})
                      .has_value(),
                 "packet truncation refused") &&
           check(!privilege::decode_interactive_launch_request(
                      *encoded, {.received_file_descriptors = 1U, .control_truncated = true})
                      .has_value(),
                 "control truncation refused");
}

} // namespace

auto main() -> int {
    return exact_canonical_vectors() && round_trips_and_descriptor_counts() &&
                   maximum_boundaries_encode() && malformed_or_unsafe_packets_refuse()
               ? 0
               : 1;
}
