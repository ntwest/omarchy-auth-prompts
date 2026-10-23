#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <expected>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

namespace privilege = omarchy::privilege;

auto main() -> int {
    static_assert(std::is_same_v<privilege::Bytes, std::vector<std::byte>>);
    static_assert(std::is_same_v<privilege::ByteView, std::span<const std::byte>>);
    static_assert(std::is_same_v<privilege::Argv, std::vector<privilege::Bytes>>);
    static_assert(sizeof(privilege::RequestId) == 16U);
    static_assert(sizeof(privilege::RouteId) == 16U);
    static_assert(sizeof(privilege::Nonce) == 32U);

    const privilege::MachineIdentity requester{{std::byte{0x01}}};
    const privilege::MachineIdentity target{{std::byte{0x02}}};
    const privilege::MachineIdentity seat{{std::byte{0x03}}};
    const privilege::HardwareKeyFingerprint selected_key{{std::byte{0x04}}};
    const privilege::ProfileId profile{{std::byte{0x05}}};
    const privilege::RequestId request_id{};
    const privilege::RouteId route_id{};
    const privilege::Nonce nonce{};
    const privilege::ProcessIdentity caller{
        .uid = 1'000U,
        .pid = 100,
        .start_identity = 101U,
    };
    const privilege::Invocation invocation{
        .argv = {privilege::Bytes{std::byte{0x06}}},
        .executable =
            {
                .path = privilege::Bytes{std::byte{0x07}},
                .file_identity = privilege::Bytes{std::byte{0x08}},
            },
        .working_directory = privilege::Bytes{std::byte{0x09}},
        .environment_policy = {{std::byte{0x0A}}},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = requester,
                .uid = 1'000U,
            },
    };
    const privilege::Challenge challenge{
        .protocol_version = 1U,
        .purpose = privilege::SignedPurpose::challenge,
        .request_id = request_id,
        .nonce = nonce,
        .broker_boot_identity = {{std::byte{0x0B}}},
        .policy_generation = 2U,
        .route_id = route_id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = requester,
        .target = target,
        .seat = seat,
        .caller = caller,
        .execution_uid = 0U,
        .selected_key = selected_key,
        .administrator_policy = {{std::byte{0x0C}}},
        .invocation = invocation,
    };
    const privilege::Approval approval{
        .protocol_version = 1U,
        .purpose = privilege::SignedPurpose::approval,
        .request_id = request_id,
        .route_id = route_id,
        .nonce = nonce,
        .challenge_digest = {{std::byte{0x0D}}},
        .selected_key = selected_key,
        .signature = {std::byte{0x0E}},
        .user_present = true,
        .user_verified = true,
    };
    const privilege::Route route{
        .id = route_id,
        .profile = profile,
        .requester = requester,
        .target = target,
        .seat = seat,
        .selected_key = selected_key,
        .policy_generation = 2U,
        .remaining_lifetime = std::chrono::seconds{600},
    };
    const privilege::AuthorityInstance authority{
        .profile = profile,
        .broker_boot_identity = {{std::byte{0x0F}}},
        .policy_generation = 2U,
        .authority_process = caller,
        .mount_namespace = 3U,
        .system_bus_owner = {std::byte{0x10}},
        .policy_snapshot_digest = {std::byte{0x11}},
    };
    const privilege::Scope scope{
        .route_id = route_id,
        .request_id = request_id,
        .launcher = caller,
        .cgroup_identity = 4U,
        .deadline = std::chrono::seconds{600},
        .state = privilege::ScopeState::active,
    };
    const privilege::OwnedJob job{
        .request_id = request_id,
        .route_id = route_id,
        .scope = scope,
        .parent = caller,
        .child = caller,
        .state = privilege::ExecutionState::committed,
    };
    const privilege::ExecutionResult result{
        .request_id = request_id,
        .state = privilege::ExecutionState::finished,
        .exit_status = 0,
        .terminating_signal = std::nullopt,
    };
    const privilege::ExecutionResult unavailable{
        .request_id = request_id,
        .state = privilege::ExecutionState::unknown,
        .exit_status = std::nullopt,
        .terminating_signal = std::nullopt,
    };

    const privilege::Result<int> accepted{42};
    const bool accepted_value = accepted.has_value() && *accepted == 42;

    const privilege::Result<int> denied{
        std::unexpected{privilege::Error::denied},
    };
    const bool denied_value = !denied.has_value() && denied.error() == privilege::Error::denied;

    const bool limits_match =
        privilege::Limits::maximum_frame_bytes == 65'536U &&
        privilege::Limits::maximum_arguments == 64U &&
        privilege::Limits::maximum_argument_bytes == 4'096U &&
        privilege::Limits::maximum_aggregate_argument_bytes == 16'384U &&
        privilege::Limits::maximum_rendered_command_bytes == 16'384U &&
        privilege::Limits::maximum_route_duration == std::chrono::hours{24} &&
        privilege::Limits::default_route_duration == std::chrono::minutes{10} &&
        privilege::Limits::default_approval_deadline == std::chrono::minutes{2} &&
        privilege::Limits::maximum_approval_duration == std::chrono::minutes{10} &&
        privilege::Limits::maximum_pending_jobs_per_uid == 16U &&
        privilege::Limits::maximum_active_routes_per_uid == 8U;

    const bool records_match =
        challenge.invocation.argv == invocation.argv && approval.user_present &&
        approval.user_verified && route.id.value == route_id.value &&
        authority.profile.value == profile.value && scope.state == privilege::ScopeState::active &&
        job.state == privilege::ExecutionState::committed &&
        result.exit_status == std::optional{0} && !result.terminating_signal.has_value();
    const bool unknown_outcome = unavailable.state == privilege::ExecutionState::unknown &&
                                 !unavailable.exit_status.has_value() &&
                                 !unavailable.terminating_signal.has_value();

    return accepted_value && denied_value && limits_match && records_match && unknown_outcome ? 0
                                                                                              : 1;
}
