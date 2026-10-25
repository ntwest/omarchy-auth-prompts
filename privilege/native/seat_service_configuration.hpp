#pragma once

#include "broker.hpp"
#include "root_seat_admission_controller.hpp"
#include "root_seat_signing_controller.hpp"
#include "seat_challenge_verifier.hpp"
#include "types.hpp"

#include <chrono>
#include <filesystem>
#include <optional>
#include <sys/stat.h>
#include <sys/types.h>

namespace omarchy::privilege {

struct SeatServiceExpiryConfiguration final {
    std::chrono::nanoseconds admission_open_lifetime{};
    std::chrono::nanoseconds maximum_reply_lifetime{};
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

[[nodiscard]] auto validate_root_owned_seat_service_configuration_snapshot(
    const SeatServiceConfigurationSnapshot &snapshot) -> Result<SeatServiceExpiryConfiguration>;

} // namespace detail

// Strict syntax-only parser for the root-owned file. Each nonempty line is `name=milliseconds`;
// both names are required exactly once and all lifetime bounds are enforced here.
[[nodiscard]] auto parse_seat_service_expiry_configuration(ByteView document)
    -> Result<SeatServiceExpiryConfiguration>;

// Opens only a root-owned, non-symlinked regular file that group and other cannot modify.
[[nodiscard]] auto
load_root_owned_seat_service_expiry_configuration(const std::filesystem::path &path)
    -> Result<SeatServiceExpiryConfiguration>;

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
