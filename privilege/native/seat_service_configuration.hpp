#pragma once

#include "broker.hpp"
#include "root_seat_admission_controller.hpp"
#include "root_seat_signing_controller.hpp"
#include "seat_challenge_verifier.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <vector>

namespace omarchy::privilege {

struct SeatServiceExpiryConfiguration final {
    std::chrono::nanoseconds admission_open_lifetime{};
    std::chrono::nanoseconds maximum_reply_lifetime{};
};

struct SeatInboxMappedHost final {
    std::string id;
    std::string address;
    std::uint16_t port{};
    std::string public_key;
    std::filesystem::path identity_file;
    std::string security_key_public;
};

// Every record is rendered by root from the same enrollment that opens the user master. The
// management request cannot name these values; the UID1000 runtime record is only a locator.
struct SeatInboxMappedRoute final {
    RouteId route_id;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration generation{};
    MachineIdentity requester_broker;
    MachineIdentity target_broker;
    MachineIdentity seat_broker;
    SeatInboxMappedHost host;
    std::array<std::byte, 32U> record_key{};
};

struct SeatInboxConfiguration final {
    std::filesystem::path runtime_base;
    std::vector<SeatInboxMappedRoute> routes;
};

namespace detail {

// The loader validates this immutable before/after view after closing the file. Keeping the
// validation separate gives syscall fixtures a deterministic way to cover interrupted reads and
// metadata changes without racing a real filesystem.
struct SeatServiceConfigurationSnapshot final {
    ByteView contents;
    struct stat opened{};
    struct stat after_read{};
    ssize_t bytes_read{};
};

struct SeatInboxConfigurationSnapshot final {
    ByteView contents;
    struct stat opened{};
    struct stat after_read{};
    ssize_t bytes_read{};
};

[[nodiscard]] auto validate_root_owned_seat_service_configuration_snapshot(
    const SeatServiceConfigurationSnapshot &snapshot) -> Result<SeatServiceExpiryConfiguration>;
[[nodiscard]] auto validate_root_owned_seat_inbox_configuration_snapshot(
    const SeatInboxConfigurationSnapshot &snapshot) -> Result<SeatInboxConfiguration>;

} // namespace detail

// Strict syntax-only parser for the root-owned file. Each nonempty line is `name=milliseconds`;
// both names are required exactly once and all lifetime bounds are enforced here.
[[nodiscard]] auto parse_seat_service_expiry_configuration(ByteView document)
    -> Result<SeatServiceExpiryConfiguration>;

// Opens only a root-owned, non-symlinked regular file that group and other cannot modify.
[[nodiscard]] auto
load_root_owned_seat_service_expiry_configuration(const std::filesystem::path &path)
    -> Result<SeatServiceExpiryConfiguration>;

// Accepts one canonical no-whitespace JSON rendering with fixed field order. The renderer is
// root-owned; rejecting JSON escapes and reordered fields removes alternate configuration forms.
[[nodiscard]] auto parse_seat_inbox_configuration(ByteView document)
    -> Result<SeatInboxConfiguration>;
[[nodiscard]] auto load_root_owned_seat_inbox_configuration(const std::filesystem::path &path)
    -> Result<SeatInboxConfiguration>;

// Inbox leases bind the target's root-rendered generation, independently of the seat's epoch.
// This returns an inbox-only copy; it never changes the local authorization policy.
[[nodiscard]] auto bind_seat_inbox_target_generations(const std::vector<RouteEnrollment> &routes,
                                                      const SeatInboxConfiguration &configuration)
    -> Result<std::vector<RouteEnrollment>>;

// Reduces the global root policy to the routes owned by the already verified local seat. An
// unknown or empty seat identity is refused so a service cannot start for another machine.
[[nodiscard]] auto filter_routes_for_local_seat(const std::vector<RouteEnrollment> &routes,
                                                const MachineIdentity &local_seat_broker)
    -> Result<std::vector<RouteEnrollment>>;

// Builds only the fixed root-controller configuration from already authenticated startup
// inputs. It performs no account, filesystem, or root operation, so its invariants have a
// deterministic test seam.
[[nodiscard]] auto
build_seat_service_startup_configuration(const std::vector<RouteEnrollment> &routes,
                                         UserId popup_uid,
                                         const SeatServiceExpiryConfiguration &expiry)
    -> Result<RootSeatAdmissionControllerConfiguration>;

// The signing listener shares the checked seat, key, and lock configuration with admission.
[[nodiscard]] auto
build_seat_signing_startup_configuration(const std::vector<RouteEnrollment> &routes,
                                         const RootSeatAdmissionControllerConfiguration &admission,
                                         const SeatServiceExpiryConfiguration &expiry)
    -> Result<RootSeatSigningControllerConfiguration>;

// Build the exact enrolled route binding for the existing root-owned challenge verifier.
// The target boot is taken from the unsigned decoded challenge only as a value to verify;
// callers must then verify the target's signature before issuing any proof or observation.
[[nodiscard]] auto build_seat_observation_route_configuration(
    const RouteEnrollment &enrolled, const ChallengeV2 &challenge,
    const MachineIdentity &local_seat_broker, const BootIdentity &local_seat_boot)
    -> Result<SeatChallengeVerifierConfiguration>;

} // namespace omarchy::privilege
