#include "admission_handoff_wire.hpp"
#include "approval_verification.hpp"
#include "broker.hpp"
#include "broker_server.hpp"
#include "broker_wire.hpp"
#include "closed_status_wire.hpp"
#include "current_policy_witness.hpp"
#include "inbox_freshness_wire.hpp"
#include "interactive_command_wire.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "maintenance_wire.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "requester_proof_wire.hpp"
#include "requester_status_proof_wire.hpp"
#include "scope.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "status_protocol.hpp"
#include "status_runtime.hpp"
#include "status_session.hpp"
#include "status_wire.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <openssl/evp.h>
#include <optional>
#include <sched.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace privilege = omarchy::privilege;

namespace omarchy::privilege {

class BrokerStatusServerTestAccess final {
  public:
    [[nodiscard]] static auto cancel_retained_inbox(BrokerStatusServer &server) -> Result<void> {
        return server.cancel_retained_inbox_for_test();
    }
    [[nodiscard]] static auto create_with_status_runtime(const BrokerSocketEndpoint &endpoint,
                                                         std::unique_ptr<StatusWireRuntime> runtime)
        -> Result<std::unique_ptr<BrokerStatusServer>> {
        return BrokerStatusServer::create_with_status_runtime_for_test(endpoint,
                                                                       std::move(runtime));
    }

    [[nodiscard]] static auto reviewed_invocation_is_eligible(const ProfileManifest &manifest,
                                                              const AuthorityInstance &authority,
                                                              const Invocation &invocation)
        -> Result<bool> {
        return BrokerStatusServer::reviewed_invocation_is_eligible_for_test(manifest, authority,
                                                                            invocation);
    }

    [[nodiscard]] static auto held_pila_requires_acknowledgement(const ByteView input) -> bool {
        return BrokerStatusServer::held_pila_requires_acknowledgement_for_test(input);
    }

    [[nodiscard]] static auto
    held_pila_expired(const std::chrono::steady_clock::time_point prepared,
                      const std::chrono::steady_clock::time_point now) -> bool {
        return BrokerStatusServer::held_pila_expired_for_test(prepared, now);
    }

    [[nodiscard]] static auto
    closed_runtime_binding_matches(const ClosedRuntimeTestBinding &binding,
                                   const CurrentPolicyWitness &witness) -> bool {
        return BrokerStatusServer::closed_runtime_binding_matches_for_test(binding, witness);
    }

    [[nodiscard]] static auto
    closed_runtime_factory_evidence_matches(const RootPolicy &retained, const RootPolicy &current,
                                            const ClosedRuntimeTestBinding &binding,
                                            const CurrentPolicyWitness &witness) -> bool {
        return BrokerStatusServer::closed_runtime_factory_evidence_matches_for_test(
            retained, current, binding, witness);
    }

    [[nodiscard]] static auto create_prepared(AuthorityInstance instance, Bytes digest)
        -> PreparedAuthorityInstance {
        return PreparedAuthorityInstance{std::move(instance), std::move(digest)};
    }

    static auto install_closed_evidence(ClosedRuntimeTestEvidence evidence) -> void {
        BrokerStatusServer::install_closed_runtime_evidence_for_test(std::move(evidence));
    }

    [[nodiscard]] static auto quiesce_after_admission_handoff_failure(BrokerStatusServer &server)
        -> Result<BrokerMaintenanceStatus> {
        return server.quiesce_after_admission_handoff_failure_for_test();
    }

    [[nodiscard]] static auto released_interactive_controller_socket(
        KernelPeer &peer, const RouteId &route_id,
        const std::span<const ReleasedInteractiveControllerLookupTestCandidate> candidates)
        -> Result<int> {
        return BrokerStatusServer::released_interactive_controller_socket_for_test(peer, route_id,
                                                                                   candidates);
    }
};

} // namespace omarchy::privilege

namespace {

using PrepareInternal = privilege::Result<privilege::OwnedJob> (privilege::BrokerStatusServer::*)(
    privilege::KernelPeer &, const privilege::PrepareRequest &);
static_assert(
    std::is_same_v<decltype(&privilege::BrokerStatusServer::prepare_internal), PrepareInternal>);
using CloseInternal = privilege::Result<privilege::Response> (privilege::BrokerStatusServer::*)(
    privilege::KernelPeer &, const privilege::CloseRequest &);
static_assert(
    std::is_same_v<decltype(&privilege::BrokerStatusServer::close_internal), CloseInternal>);
using PrepareOnwardInternal = privilege::Result<privilege::PreparedOnwardChallenge> (
    privilege::BrokerStatusServer::*)(privilege::KernelPeer &, const privilege::Invocation &,
                                      const privilege::OriginAttestation &);
static_assert(std::is_same_v<decltype(&privilege::BrokerStatusServer::prepare_onward_internal),
                             PrepareOnwardInternal>);
using QuiesceForMaintenance =
    privilege::Result<privilege::BrokerMaintenanceStatus> (privilege::BrokerStatusServer::*)();
static_assert(
    std::is_same_v<decltype(&privilege::BrokerStatusServer::quiesce_for_maintenance_internal),
                   QuiesceForMaintenance>);
using MaintenanceStatus =
    privilege::BrokerMaintenanceStatus (privilege::BrokerStatusServer::*)() const noexcept;
static_assert(std::is_same_v<decltype(&privilege::BrokerStatusServer::maintenance_status_internal),
                             MaintenanceStatus>);

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset();
            descriptor_ = std::exchange(other.descriptor_, -1);
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    auto reset() noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = -1;
    }

  private:
    int descriptor_;
};

class TemporaryDirectory final {
  public:
    TemporaryDirectory() {
        const auto base = std::filesystem::temp_directory_path();
        const std::string prefix = "omarchy-broker-test." + std::to_string(::getpid()) + ".";
        for (unsigned int attempt{}; attempt != 64U; ++attempt) {
            std::error_code error;
            const auto candidate = base / (prefix + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate, error)) {
                std::filesystem::permissions(candidate, std::filesystem::perms::owner_all,
                                             std::filesystem::perm_options::replace, error);
                if (!error) {
                    path_ = candidate;
                }
                return;
            }
        }
    }
    TemporaryDirectory(const TemporaryDirectory &) = delete;
    auto operator=(const TemporaryDirectory &) -> TemporaryDirectory & = delete;
    ~TemporaryDirectory() {
        if (!path_.empty()) {
            std::error_code error;
            std::filesystem::remove_all(path_, error);
        }
    }

    [[nodiscard]] auto path() const -> const std::filesystem::path & { return path_; }
    [[nodiscard]] auto valid() const -> bool { return !path_.empty(); }

  private:
    std::filesystem::path path_;
};

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto request_id(const std::byte first) -> privilege::RequestId {
    privilege::RequestId result;
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const unsigned char first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto array_bytes(const std::array<std::byte, Size> &source) -> privilege::Bytes {
    return {source.begin(), source.end()};
}

[[nodiscard]] auto broker_identity(const std::uint8_t first) -> privilege::MachineIdentity {
    constexpr std::array<unsigned char, 19U> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    privilege::MachineIdentity result;
    result.pinned_key.reserve(header.size() + 32U);
    for (const unsigned char byte : header) {
        result.pinned_key.push_back(static_cast<std::byte>(byte));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first + offset));
    }
    return result;
}

[[nodiscard]] auto closed_factory_policy(const std::chrono::seconds route_lifetime,
                                         const std::size_t maximum_pending,
                                         const bool seat_key_choice = false)
    -> privilege::Result<privilege::RootPolicy> {
    const privilege::HardwareKeyFingerprint selected{.value = bytes("closed-key")};
    privilege::Route route{
        .id = {.value = filled<16U>(1U)},
        .profile = {.value = bytes("closed-profile")},
        .requester = {.pinned_key = bytes("closed-requester")},
        .target = {.pinned_key = bytes("closed-target")},
        .seat = {.pinned_key = bytes("closed-seat")},
        .selected_key = selected,
        .policy_generation = 7U,
        .remaining_lifetime = route_lifetime,
    };
    privilege::BrokerLimits limits;
    limits.maximum_pending_jobs_per_uid = maximum_pending;
    return privilege::RootPolicy::create({
        .boot_identity = {.value = bytes("closed-boot")},
        .profile = {.value = bytes("closed-profile")},
        .policy_generation = 7U,
        .limits = limits,
        .routes =
            {
                {
                    .route = std::move(route),
                    .requester_broker = broker_identity(1U),
                    .target_broker = broker_identity(33U),
                    .seat_broker = broker_identity(65U),
                    .allowed_keys = {selected},
                    .caller_uids = {1'000U},
                    .administrator_uids = {1'000U},
                    .seat_key_choice = seat_key_choice,
                },
            },
        .displayed_keys = {},
    });
}

[[nodiscard]] auto closed_factory_binding() -> privilege::ClosedRuntimeTestBinding {
    return {
        .profile = {.value = bytes("closed-profile")},
        .generation = 7U,
        .boot = {.value = bytes("closed-boot")},
        .authority_record_digest = privilege::Bytes(32U, std::byte{0x66}),
    };
}

[[nodiscard]] auto closed_factory_witness(const privilege::ClosedRuntimeTestBinding &binding)
    -> privilege::CurrentPolicyWitness {
    return {
        .profile = binding.profile,
        .profile_epoch = binding.generation,
        .authority_instance_generation = binding.generation,
        .root_policy_generation = binding.generation,
        .boot = binding.boot,
        .root_policy_digest = privilege::Bytes(32U, std::byte{0x77}),
        .public_enrollment_digest = privilege::Bytes(32U, std::byte{0x88}),
        .authority_record_digest = binding.authority_record_digest,
    };
}

[[nodiscard]] auto closed_factory_authority(const privilege::ClosedRuntimeTestBinding &binding)
    -> privilege::AuthorityInstance {
    return {
        .profile = binding.profile,
        .broker_boot_identity = binding.boot,
        .policy_generation = binding.generation,
        .authority_process = {.uid = 0U, .pid = 1, .start_identity = 1U},
        .mount_namespace = 1U,
        .system_bus_owner = privilege::Bytes{std::byte{1}},
        .policy_snapshot_digest = privilege::Bytes{std::byte{2}},
        .policy_snapshot_verity_digest = privilege::Bytes{std::byte{3}},
        .policy_snapshot_device = 1U,
        .policy_snapshot_inode = 1U,
    };
}

[[nodiscard]] auto create_closed_runtime_fixture(const privilege::BrokerSocketEndpoint &endpoint)
    -> privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>> {
    auto retained = closed_factory_policy(std::chrono::seconds{60}, 1U);
    auto current = closed_factory_policy(std::chrono::seconds{60}, 1U);
    if (!retained.has_value() || !current.has_value()) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto binding = closed_factory_binding();
    privilege::BrokerStatusServerTestAccess::install_closed_evidence({
        .prepared_verified = true,
        .current_policy = std::move(*current),
        .witness = closed_factory_witness(binding),
        .witness_published = true,
    });
    return privilege::BrokerStatusServer::create_closed(
        endpoint, std::move(*retained),
        privilege::BrokerStatusServerTestAccess::create_prepared(closed_factory_authority(binding),
                                                                 binding.authority_record_digest));
}

[[nodiscard]] auto requester_proof_packet() -> privilege::Bytes {
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/id"), bytes("-u")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("fixture-id")},
        .working_directory = bytes("/tmp"),
        .environment_policy = {.digest = bytes("fixture-environment")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("recipient")},
                .uid = 1'000U,
            },
    };
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return {};
    }
    const privilege::RequesterProofWireRequest request{
        .notice =
            {
                .request_id = {.value = filled<16U>(1U)},
                .route_id = {.value = filled<16U>(21U)},
                .target_nonce = {.value = filled<32U>(41U)},
                .target_boot_identity = {.value = array_bytes(filled<32U>(81U))},
                .target_policy_generation = 7U,
                .invocation_digest = *digest,
            },
        .invocation = invocation,
    };
    const auto encoded = privilege::encode_requester_proof_wire_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto requester_status_proof_packet() -> privilege::Bytes {
    const privilege::StatusChallenge challenge{
        .request_id = {.value = filled<16U>(1U)},
        .route_id = {.value = filled<16U>(21U)},
        .target_nonce = {.value = filled<32U>(41U)},
        .target_boot_identity = {.value = array_bytes(filled<32U>(81U))},
        .policy_generation = 7U,
        .target_broker = {.pinned_key = bytes("target-broker")},
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .requester_uid = 1'000U,
        .response_deadline = std::chrono::seconds{30},
    };
    const auto record = privilege::encode_status_challenge(challenge);
    if (!record.has_value()) {
        return {};
    }
    const auto encoded = privilege::encode_requester_status_proof_wire_request(
        {.challenge = {.record = *record, .signature = bytes("target-signature")}});
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto status_packet(const std::byte first) -> privilege::Bytes {
    const privilege::Request request{
        .operation = privilege::BrokerOperation::status,
        .payload = privilege::StatusRequest{.request_id = request_id(first)},
    };
    const auto encoded = privilege::encode_broker_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto open_packet(const std::byte first) -> privilege::Bytes {
    privilege::RouteId route;
    route.value.front() = first;
    const privilege::Request request{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route,
                .requested_lifetime = std::chrono::seconds{1},
                .selected_key = {.value = {std::byte{1}}},
            },
    };
    const auto encoded = privilege::encode_broker_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto scoped_relay_packet(const std::byte first) -> privilege::Bytes {
    privilege::RouteId route;
    route.value.front() = first;
    const auto encoded = privilege::encode_scoped_relay_launch_request({.route_id = route});
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto target_prepare_packet() -> privilege::Bytes {
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/id"), bytes("--user")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("dev:ino:mode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment-policy-v1")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = bytes("requester-broker")}, .uid = 1'000U},
    };
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return {};
    }
    const privilege::OriginAttestation attestation{
        .route_id = {.value = filled<16U>(1U)},
        .request_id = {.value = filled<16U>(21U)},
        .target_nonce = {.value = filled<32U>(41U)},
        .requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 99U},
        .invocation_digest = *digest,
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .signature = bytes("requester-origin-signature"),
    };
    const auto record = privilege::encode_origin_attestation_record(attestation);
    if (!record.has_value()) {
        return {};
    }
    const auto encoded = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetPrepareWireRequest{
            .invocation = invocation,
            .attestation = attestation,
            .origin_record = *record,
            .origin_signature = attestation.signature,
        }});
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto canonical_inbox_approval_packet() -> privilege::Bytes {
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/id"), bytes("--user")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("dev:ino:mode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment-policy-v1")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = bytes("requester-broker")}, .uid = 1'000U},
    };
    const auto invocation_digest = privilege::invocation_digest(invocation);
    if (!invocation_digest.has_value()) {
        return {};
    }
    const privilege::OriginAttestation attestation{
        .route_id = {.value = filled<16U>(0x11U)},
        .request_id = {.value = filled<16U>(0x91U)},
        .target_nonce = {.value = filled<32U>(0xA1U)},
        .requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 99U},
        .invocation_digest = *invocation_digest,
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .signature = bytes("requester-origin-signature"),
    };
    const auto origin_record = privilege::encode_origin_attestation_record(attestation);
    const auto origin_binding =
        origin_record.has_value()
            ? privilege::origin_proof_binding_digest(*origin_record, attestation.signature)
            : privilege::Result<privilege::OriginProofBindingDigest>{
                  std::unexpected{privilege::Error::invalid_input}};
    if (!origin_record.has_value() || !origin_binding.has_value()) {
        return {};
    }
    const privilege::ChallengeV2 challenge{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = attestation.request_id,
        .target_nonce = attestation.target_nonce,
        .broker_boot_identity = {.value = bytes("target-boot")},
        .policy_generation = 7U,
        .route_id = attestation.route_id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = attestation.requester_broker,
        .target = {.pinned_key = bytes("target-route")},
        .seat = {.pinned_key = bytes("seat-broker")},
        .attested_original_caller = attestation.requester_caller,
        .execution_uid = 0U,
        .selected_key = {.value = bytes("SHA256:0406")},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = bytes("administrator-policy-v1")},
        .origin_proof_binding = *origin_binding,
        .invocation = invocation,
    };
    const auto challenge_frame = privilege::encode_challenge_v2(challenge);
    const auto approval_record = privilege::approval_record_v2_for_challenge(challenge);
    if (!challenge_frame.has_value() || !approval_record.has_value()) {
        return {};
    }
    const privilege::SignedChallengeV2 signed_challenge{
        .challenge = challenge,
        .frame = *challenge_frame,
        .signature = bytes("target-challenge-signature"),
        .signer = {.pinned_key = bytes("target-broker")},
        .origin_record = *origin_record,
        .origin_signature = attestation.signature,
        .origin_signer = attestation.requester_broker,
    };
    const auto tuple = privilege::encode_target_prepare_success_tuple(signed_challenge);
    if (!tuple.has_value()) {
        return {};
    }
    const auto encoded = privilege::encode_inbox_approval_envelope({
        .binding =
            {
                .route_id = challenge.route_id,
                .scope_id = {.value = filled<16U>(0x31U)},
                .inbox_nonce = {.value = filled<32U>(0x51U)},
                .approval_session_nonce = {.value = filled<32U>(0x71U)},
                .request_id = challenge.request_id,
                .target_preflight_nonce = challenge.target_nonce,
                .challenge_digest = approval_record->challenge_digest,
            },
        .canonical_signed_target_challenge = *tuple,
        .origin_sidecar_record = *origin_record,
        .origin_sidecar_signature = attestation.signature,
        .requester_broker_pin = challenge.requester.pinned_key,
    });
    return encoded.value_or(privilege::Bytes{});
}

[[nodiscard]] auto target_authentication_turn_packet(const privilege::RequestId &request_id,
                                                     const privilege::RouteId &route_id)
    -> privilege::Bytes {
    privilege::Bytes result{
        std::byte{'T'}, std::byte{'A'}, std::byte{'T'}, std::byte{'Q'}, std::byte{1},
    };
    result.insert(result.end(), request_id.value.begin(), request_id.value.end());
    result.insert(result.end(), route_id.value.begin(), route_id.value.end());
    return result;
}

[[nodiscard]] auto target_seat_boot_packet() -> privilege::Bytes {
    const privilege::SignedSeatBootProof proof{
        .proof =
            {
                .request_id = {.value = filled<16U>(21U)},
                .route_id = {.value = filled<16U>(1U)},
                .target_preflight_nonce = {.value = filled<32U>(41U)},
                .target_broker = {.pinned_key = bytes("target-broker")},
                .target_route = {.pinned_key = bytes("target-route")},
                .seat_broker = {.pinned_key = bytes("seat-broker")},
                .seat_route = {.pinned_key = bytes("seat-route")},
                .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{1})},
                .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{2})},
            },
        .signature = bytes("signed-boot"),
    };
    const auto frame = privilege::encode_target_exchange_wire_request(
        privilege::TargetSeatBootProofWireRequest{.proof = proof});
    return frame.value_or(privilege::Bytes{});
}

[[nodiscard]] auto target_seat_observation_packet() -> privilege::Bytes {
    const privilege::SignedSeatObservation observation{
        .observation =
            {
                .context =
                    {
                        .request_id = {.value = filled<16U>(21U)},
                        .route_id = {.value = filled<16U>(1U)},
                        .target_preflight_nonce = {.value = filled<32U>(41U)},
                        .seat_broker = {.pinned_key = bytes("seat-broker")},
                        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{2})},
                    },
                .freshness_nonce = {.value = filled<32U>(61U)},
                .sequence = 1U,
                .state = privilege::SeatObservationState::unlocked,
            },
        .signature = bytes("signed-observation"),
    };
    const auto frame = privilege::encode_target_exchange_wire_request(
        privilege::TargetSeatObservationWireRequest{.observation = observation});
    return frame.value_or(privilege::Bytes{});
}

[[nodiscard]] auto target_approve_packet() -> privilege::Bytes {
    const privilege::Approval approval{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::approval_v2,
        .request_id = {.value = filled<16U>(21U)},
        .route_id = {.value = filled<16U>(1U)},
        .nonce = {.value = filled<32U>(41U)},
        .challenge_digest = {.value = bytes(std::string(32U, 'A'))},
        .selected_key = {.value = bytes("SHA256:fixture")},
        .signature = bytes("hardware-signature"),
        .user_present = true,
        .user_verified = true,
    };
    const auto frame = privilege::encode_target_exchange_wire_request(
        privilege::TargetApproveWireRequest{.approval = approval});
    return frame.value_or(privilege::Bytes{});
}

[[nodiscard]] auto target_cancel_packet(const privilege::RequestId &request_id)
    -> privilege::Bytes {
    const auto encoded =
        privilege::encode_target_exchange_wire_request(privilege::TargetExchangeWireRequest{
            privilege::TargetCancelWireRequest{.request_id = request_id}});
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto target_active_result_packet(const privilege::RequestId &request_id)
    -> privilege::Bytes {
    const auto encoded = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetActiveResultWireRequest{
            .request_id = request_id,
        }});
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto target_admission_probe_packet(const privilege::RequestId &request_id)
    -> privilege::Bytes {
    const auto encoded = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetAdmissionProbeWireRequest{
            .request_id = request_id,
            .route_id = {.value = filled<16U>(1U)},
            .seat_nonce = {.value = filled<32U>(71U)},
        }});
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto status_wire_issue_packet(const std::byte first) -> privilege::Bytes {
    const privilege::StatusWireRequest request{
        privilege::StatusIssueWireRequest{.request_id = request_id(first)},
    };
    const auto encoded = privilege::encode_status_wire_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto status_wire_answer_packet(const privilege::StatusProofSubmission &proof)
    -> privilege::Bytes {
    const privilege::StatusWireRequest request{privilege::StatusAnswerWireRequest{.proof = proof}};
    const auto encoded = privilege::encode_status_wire_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

class Key final {
  public:
    Key() : key_{nullptr, &EVP_PKEY_free} {
        const KeyContext context{EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr),
                                 &EVP_PKEY_CTX_free};
        EVP_PKEY *generated{};
        if (context == nullptr || EVP_PKEY_keygen_init(context.get()) != 1 ||
            EVP_PKEY_keygen(context.get(), &generated) != 1) {
            EVP_PKEY_free(generated);
            return;
        }
        key_.reset(generated);
    }
    Key(const Key &) = delete;
    auto operator=(const Key &) -> Key & = delete;
    Key(Key &&) = delete;
    auto operator=(Key &&) -> Key & = delete;
    ~Key() = default;

    [[nodiscard]] auto valid() const noexcept -> bool { return key_ != nullptr; }

    [[nodiscard]] auto identity() const -> privilege::MachineIdentity {
        std::array<unsigned char, 32U> public_key{};
        std::size_t length = public_key.size();
        if (key_ == nullptr ||
            EVP_PKEY_get_raw_public_key(key_.get(), public_key.data(), &length) != 1 ||
            length != public_key.size()) {
            return {};
        }
        privilege::Bytes bytes;
        bytes.reserve(length);
        for (const unsigned char byte : public_key) {
            bytes.push_back(static_cast<std::byte>(byte));
        }
        return {.pinned_key = std::move(bytes)};
    }

    [[nodiscard]] auto sign(const privilege::ByteView record) const
        -> privilege::Result<privilege::Bytes> {
        EVP_MD_CTX *const context = EVP_MD_CTX_new();
        if (key_ == nullptr || context == nullptr ||
            EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key_.get()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::unavailable};
        }
        std::size_t length{};
        // INVARIANT: std::byte input has the byte representation OpenSSL requires.
        const auto *const input = reinterpret_cast<const unsigned char *>(record.data());
        if (EVP_DigestSign(context, nullptr, &length, input, record.size()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::unavailable};
        }
        privilege::Bytes signature(length);
        // INVARIANT: signature is writable byte storage for OpenSSL output.
        auto *const output = reinterpret_cast<unsigned char *>(signature.data());
        if (EVP_DigestSign(context, output, &length, input, record.size()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::unavailable};
        }
        EVP_MD_CTX_free(context);
        signature.resize(length);
        return signature;
    }

    [[nodiscard]] auto verify(const privilege::ByteView record,
                              const privilege::ByteView signature) const
        -> privilege::Result<void> {
        EVP_MD_CTX *const context = EVP_MD_CTX_new();
        // INVARIANT: std::byte input has the byte representation OpenSSL requires.
        const auto *const input = reinterpret_cast<const unsigned char *>(record.data());
        // INVARIANT: std::byte signature has the byte representation OpenSSL
        // requires.
        const auto *const signed_bytes = reinterpret_cast<const unsigned char *>(signature.data());
        if (key_ == nullptr || context == nullptr ||
            EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key_.get()) != 1 ||
            EVP_DigestVerify(context, signed_bytes, signature.size(), input, record.size()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::denied};
        }
        EVP_MD_CTX_free(context);
        return {};
    }

  private:
    using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    using PrivateKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

    PrivateKey key_;
};

class FixtureSigner final : public privilege::StatusRecordSigner {
  public:
    explicit FixtureSigner(const Key &key) : key_{key} {}

    [[nodiscard]] auto sign_status(const privilege::StatusSignaturePurpose purpose,
                                   const privilege::ByteView record) const
        -> privilege::Result<privilege::Bytes> override {
        return purpose == privilege::StatusSignaturePurpose::recovery_status_v1
                   ? key_.sign(record)
                   : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    }

  private:
    const Key &key_;
};

class FixtureVerifier final : public privilege::StatusRecordVerifier {
  public:
    FixtureVerifier(const Key &target, const Key &requester)
        : target_{target}, requester_{requester} {}

    [[nodiscard]] auto verify_status(const privilege::StatusSignaturePurpose purpose,
                                     const privilege::MachineIdentity &identity,
                                     const privilege::ByteView record,
                                     const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        if (purpose != privilege::StatusSignaturePurpose::recovery_status_v1) {
            return std::unexpected{privilege::Error::denied};
        }
        const Key *const key = identity.pinned_key == target_.identity().pinned_key ? &target_
                               : identity.pinned_key == requester_.identity().pinned_key
                                   ? &requester_
                                   : nullptr;
        return key == nullptr ? privilege::Result<void>{std::unexpected{privilege::Error::denied}}
                              : key->verify(record, signature);
    }

  private:
    const Key &target_;
    const Key &requester_;
};

class SocketOwnerAuthority final : public privilege::StatusOwnerAuthority {
  public:
    SocketOwnerAuthority(const Key &requester, const privilege::RequestId &request)
        : requester_{requester}, request_{request} {}

    [[nodiscard]] auto verify_owner(const privilege::KernelPeer &peer,
                                    const privilege::RequestId &request)
        -> privilege::Result<privilege::RequestOwner> override {
        if (request.value != request_.value) {
            return std::unexpected{privilege::Error::denied};
        }
        if (owner_.has_value()) {
            return peer.process().pid == owner_->original_caller.pid &&
                           peer.process().start_identity ==
                               owner_->original_caller.start_identity &&
                           peer.cgroup_identity() == owner_->scope_cgroup
                       ? privilege::Result<privilege::RequestOwner>{*owner_}
                       : privilege::Result<privilege::RequestOwner>{
                             std::unexpected{privilege::Error::denied}};
        }
        privilege::RouteId route{};
        route.value.front() = std::byte{0x71};
        owner_ = privilege::RequestOwner{
            .route_id = route,
            .scope_id = request,
            .scope_cgroup = peer.cgroup_identity(),
            .requester_broker = requester_.identity(),
            .caller_uid = peer.process().uid,
            .original_caller = peer.process(),
        };
        return *owner_;
    }

    [[nodiscard]] auto verify_owner_and_read_outcome(const privilege::KernelPeer &peer,
                                                     const privilege::RequestId &request)
        -> privilege::Result<privilege::VerifiedStatusOutcome> override {
        if (!owner_.has_value() || request.value != request_.value ||
            peer.process().pid != owner_->original_caller.pid ||
            peer.process().start_identity != owner_->original_caller.start_identity ||
            peer.cgroup_identity() != owner_->scope_cgroup) {
            return std::unexpected{privilege::Error::denied};
        }
        return privilege::VerifiedStatusOutcome{
            .owner = *owner_,
            .execution = {.request_id = request, .outcome = privilege::Unknown{}},
        };
    }

  private:
    const Key &requester_;
    privilege::RequestId request_;
    std::optional<privilege::RequestOwner> owner_;
};

class FixtureNonces final : public privilege::StatusNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        privilege::Nonce nonce{};
        nonce.value.front() = std::byte{1};
        return nonce;
    }
};

class FixtureClock final : public privilege::StatusClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override {
        return std::chrono::seconds{1};
    }
};

class SessionStatusWireRuntime final : public privilege::StatusWireRuntime {
  public:
    explicit SessionStatusWireRuntime(std::unique_ptr<privilege::StatusSession> session)
        : session_{std::move(session)} {}

    [[nodiscard]] auto issue(const privilege::KernelPeer &peer, const privilege::RequestId &request)
        -> privilege::Result<privilege::SignedStatusChallenge> override {
        return session_->issue(peer, request);
    }

    [[nodiscard]] auto answer(const privilege::KernelPeer &peer,
                              const privilege::StatusProofSubmission &proof)
        -> privilege::Result<privilege::SignedStatusOutcome> override {
        return session_->answer(peer, proof);
    }

  private:
    std::unique_ptr<privilege::StatusSession> session_;
};

[[nodiscard]] auto proof_for(const Key &requester,
                             const privilege::SignedStatusChallenge &challenge)
    -> privilege::Result<privilege::StatusProofSubmission> {
    const auto digest = privilege::status_challenge_digest(challenge.challenge);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const privilege::StatusProof proof{
        .request_id = challenge.challenge.request_id,
        .route_id = challenge.challenge.route_id,
        .target_nonce = challenge.challenge.target_nonce,
        .challenge_digest = *digest,
        .requester_broker = challenge.challenge.requester_broker,
        .requester_uid = challenge.challenge.requester_uid,
    };
    const auto record = privilege::encode_status_proof(proof);
    const auto signature =
        record.has_value() ? requester.sign(*record)
                           : privilege::Result<privilege::Bytes>{std::unexpected{record.error()}};
    return record.has_value() && signature.has_value()
               ? privilege::Result<privilege::StatusProofSubmission>{{
                     .record = *record,
                     .signature = *signature,
                 }}
               : privilege::Result<privilege::StatusProofSubmission>{
                     std::unexpected{record.has_value() ? signature.error() : record.error()}};
}

[[nodiscard]] auto address(const std::filesystem::path &path) -> sockaddr_un {
    sockaddr_un result{};
    result.sun_family = AF_UNIX;
    const std::string text = path.string();
    // INVARIANT: fixture path fits sun_path and sockaddr_un is zero initialized.
    std::memcpy(result.sun_path, text.data(), text.size());
    return result;
}

[[nodiscard]] auto connect_client(const std::filesystem::path &path) -> Descriptor {
    Descriptor client{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    const sockaddr_un peer = address(path);
    if (client.get() < 0 ||
        ::connect(client.get(),
                  // INVARIANT: sockaddr_un begins with sa_family_t and peer is
                  // fully initialized.
                  reinterpret_cast<const sockaddr *>(&peer), sizeof(peer)) != 0) {
        return Descriptor{};
    }
    return client;
}

[[nodiscard]] auto write_packet(const int client, const privilege::Bytes &packet) -> bool {
    return !packet.empty() && ::send(client, packet.data(), packet.size(), MSG_NOSIGNAL) ==
                                  static_cast<ssize_t>(packet.size());
}

[[nodiscard]] auto write_empty_packet(const int client) -> bool {
    return client >= 0 && ::send(client, nullptr, 0U, MSG_NOSIGNAL) == 0;
}

[[nodiscard]] auto write_packet_with_descriptors(const int client, privilege::Bytes &packet,
                                                 const std::span<const int> descriptors) -> bool {
    if (client < 0 || packet.empty() || descriptors.empty() || descriptors.size() > 2U) {
        return false;
    }
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(2U * sizeof(int))> control{};
    iovec payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = CMSG_SPACE(descriptors.size() * sizeof(int));
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        return false;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(descriptors.size() * sizeof(int));
    // INVARIANT: control reserves exactly the descriptor payload selected by the
    // bounded span.
    std::memcpy(CMSG_DATA(header), descriptors.data(), descriptors.size() * sizeof(int));
    return ::sendmsg(client, &message, MSG_NOSIGNAL) == static_cast<ssize_t>(packet.size());
}

[[nodiscard]] auto unknown_response_matches(const privilege::Bytes &response,
                                            const privilege::RequestId &id) -> bool {
    privilege::Bytes expected{
        std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'S'}, std::byte{1}, std::byte{8},
    };
    expected.insert(expected.end(), id.value.begin(), id.value.end());
    expected.insert(expected.end(), {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}});
    expected.push_back(std::byte{0});
    return response == expected;
}

[[nodiscard]] auto read_response(const int client) -> privilege::Bytes {
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> buffer{};
    const ssize_t received = ::recv(client, buffer.data(), buffer.size(), 0);
    if (received < 0) {
        return {};
    }
    return {buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(received)};
}

[[nodiscard]] auto read_response_for(const int client, const std::chrono::milliseconds timeout)
    -> privilege::Bytes {
    pollfd pending{.fd = client, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(timeout.count()));
    if (ready != 1 ||
        (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        return {};
    }
    return read_response(client);
}

[[nodiscard]] auto wait_for_owned_child_for(const int child,
                                            const std::chrono::milliseconds timeout) -> bool {
    constexpr int kill_signal{9}; // Linux SIGKILL ABI.
    const int pidfd = static_cast<int>(::syscall(SYS_pidfd_open, child, 0U));
    if (pidfd < 0) {
        (void)::syscall(SYS_kill, child, kill_signal);
        int status{};
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        return false;
    }
    const Descriptor descriptor{pidfd};
    pollfd pending{.fd = descriptor.get(), .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(timeout.count()));
    if (ready != 1 ||
        (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        (void)::syscall(SYS_pidfd_send_signal, descriptor.get(), kill_signal, nullptr, 0U);
        int status{};
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        return false;
    }
    for (;;) {
        int status{};
        const auto waited = ::waitpid(child, &status, 0);
        if (waited == child) {
            return status == 0;
        }
        if (waited >= 0 || errno != EINTR) {
            return false;
        }
    }
}

struct RelayResponse final {
    privilege::Bytes frame;
    std::size_t descriptor_count{};
};

[[nodiscard]] auto read_relay_response(const int client) -> RelayResponse {
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> buffer{};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    iovec payload{.iov_base = buffer.data(), .iov_len = buffer.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t received = ::recvmsg(client, &message, MSG_CMSG_CLOEXEC);
    RelayResponse result;
    if (received < 0 ||
        (static_cast<unsigned int>(message.msg_flags) &
         (static_cast<unsigned int>(MSG_TRUNC) | static_cast<unsigned int>(MSG_CTRUNC))) != 0U) {
        return result;
    }
    result.frame.assign(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(received));
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0U) ||
            (header->cmsg_len - CMSG_LEN(0U)) % sizeof(int) != 0U) {
            result.frame.clear();
            return result;
        }
        const std::size_t count = (header->cmsg_len - CMSG_LEN(0U)) / sizeof(int);
        for (std::size_t index{}; index < count; ++index) {
            int descriptor{-1};
            // INVARIANT: the validated SCM_RIGHTS payload contains count complete int
            // values.
            std::memcpy(&descriptor, CMSG_DATA(header) + index * sizeof(int), sizeof(descriptor));
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
            ++result.descriptor_count;
        }
    }
    return result;
}

[[nodiscard]] auto endpoint_for(const TemporaryDirectory &directory)
    -> privilege::BrokerSocketEndpoint {
    return {
        .path = directory.path() / "broker.sock",
        .owner = ::geteuid(),
        .group = ::getegid(),
        .mode = 0660U,
    };
}

[[nodiscard]] auto write_text_file(const std::filesystem::path &path,
                                   const std::string_view contents) -> bool {
    std::ofstream output{path};
    output << contents;
    return output.good();
}

[[nodiscard]] auto enter_root_user_namespace() -> bool {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    return ::unshare(CLONE_NEWUSER) == 0 && write_text_file("/proc/self/setgroups", "deny\n") &&
           write_text_file("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1\n") &&
           write_text_file("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1\n") &&
           ::setresgid(0U, 0U, 0U) == 0 && ::setresuid(0U, 0U, 0U) == 0 && ::geteuid() == 0U &&
           ::getegid() == 0U;
}

[[nodiscard]] auto enter_root_scope_fixture(const std::filesystem::path &root) -> bool {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    if (::unshare(CLONE_NEWUSER) != 0 || !write_text_file("/proc/self/setgroups", "deny\n") ||
        !write_text_file("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1\n") ||
        !write_text_file("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1\n") ||
        ::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0) {
        return false;
    }
    std::error_code error;
    const bool directories =
        std::filesystem::create_directories(root / "etc/omarchy-privilege", error) && !error &&
        std::filesystem::create_directories(root / "proc", error) && !error &&
        std::filesystem::create_directories(root / "run/omarchy-privilege-broker", error) &&
        !error && std::filesystem::create_directories(root / "sys", error) && !error &&
        std::filesystem::create_directories(root / "var/lib/omarchy-privilege", error) && !error;
    if (!directories || ::chmod((root / "run/omarchy-privilege-broker").c_str(), 0700U) != 0 ||
        ::mount("/proc", (root / "proc").c_str(), nullptr, MS_BIND | MS_REC, nullptr) != 0 ||
        ::mount("/sys", (root / "sys").c_str(), nullptr, MS_BIND | MS_REC, nullptr) != 0 ||
        ::chroot(root.c_str()) != 0 || ::chdir("/") != 0) {
        return false;
    }
    return write_text_file("/etc/group", "wheel:x:0:\n") &&
           write_text_file("/etc/nsswitch.conf", "group: files\n") &&
           write_text_file("/etc/omarchy-privilege/installed", "installed\n") &&
           write_text_file("/var/lib/omarchy-privilege/mode", "enabled\n") &&
           ::chmod("/etc/omarchy-privilege/installed", 0644U) == 0 &&
           ::chmod("/var/lib/omarchy-privilege/mode", 0644U) == 0;
}

[[nodiscard]] auto classify_repeatedly(const std::size_t count,
                                       const privilege::ScopeDisposition expected) -> bool {
    std::array<int, 2> peers{-1, -1};
    std::array<int, 2> release{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, peers.data()) != 0 ||
        ::pipe2(release.data(), O_CLOEXEC) != 0 ||
        !privilege::KernelPeer::enable_capture(peers[1]).has_value()) {
        for (const int descriptor : {peers[0], peers[1], release[0], release[1]}) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        return false;
    }
    const int child = ::fork();
    if (child < 0) {
        for (const int descriptor : {peers[0], peers[1], release[0], release[1]}) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        return false;
    }
    if (child == 0) {
        (void)::close(peers[1]);
        (void)::close(release[1]);
        const char message{'P'};
        char signal{};
        const bool held = ::send(peers[0], &message, 1U, MSG_NOSIGNAL) == 1 &&
                          ::read(release[0], &signal, 1U) == 1;
        (void)::close(peers[0]);
        (void)::close(release[0]);
        _exit(held ? 0 : 1);
    }
    (void)::close(peers[0]);
    (void)::close(release[0]);
    std::array<std::byte, 1> payload{};
    auto received = privilege::KernelPeer::receive(peers[1], payload);
    bool classified = received.has_value() && received->second == 1U;
    if (classified) {
        const auto peer = std::move(received->first);
        for (std::size_t index{}; index < count; ++index) {
            const auto result = privilege::classify_caller(peer);
            classified = classified && result.has_value() && result->disposition == expected;
        }
    }
    const char signal{'R'};
    const bool released = ::write(release[1], &signal, 1U) == 1;
    (void)::close(peers[1]);
    (void)::close(release[1]);
    int status{};
    auto waited = ::waitpid(child, &status, 0);
    while (waited < 0 && errno == EINTR) {
        waited = ::waitpid(child, &status, 0);
    }
    return classified && released && waited == child && status == 0;
}

[[nodiscard]] auto owned_listener_witness_prevents_self_probe_backlog() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() / ("broker-listener-witness-" + std::to_string(::getpid()));
    std::error_code error;
    if (!std::filesystem::create_directory(root, error) || error ||
        !write_text_file(root / ".nobackup", "")) {
        return false;
    }
    const int child = ::fork();
    if (child < 0) {
        std::filesystem::remove_all(root, error);
        return false;
    }
    if (child == 0) {
        if (!enter_root_scope_fixture(root)) {
            _exit(2);
        }
        constexpr std::string_view path{"/run/omarchy-privilege-broker/broker.sock"};
        const privilege::BrokerSocketEndpoint endpoint{
            .path = std::filesystem::path{path},
            .owner = 0U,
            .group = 0U,
            .mode = 0660U,
        };
        auto created = privilege::BrokerStatusServer::create(endpoint);
        std::unique_ptr<privilege::BrokerStatusServer> server =
            created.has_value() ? std::move(*created) : nullptr;
        const bool repeated =
            server != nullptr && classify_repeatedly(64U, privilege::ScopeDisposition::local);
        const int replacement_fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        const sockaddr_un replacement_address = address(endpoint.path);
        const bool replaced =
            repeated && ::unlink(endpoint.path.c_str()) == 0 && replacement_fd >= 0 &&
            ::bind(replacement_fd,
                   // INVARIANT: replacement_address is initialized.
                   reinterpret_cast<const sockaddr *>(&replacement_address),
                   sizeof(replacement_address)) == 0 &&
            ::chown(endpoint.path.c_str(), 0U, 0U) == 0 &&
            ::chmod(endpoint.path.c_str(), 0660U) == 0 && ::listen(replacement_fd, 16) == 0 &&
            classify_repeatedly(1U, privilege::ScopeDisposition::refuse);
        server.reset();
        const bool external_listener =
            replaced && classify_repeatedly(1U, privilege::ScopeDisposition::local);
        (void)::close(replacement_fd);
        const bool dead_listener =
            external_listener && classify_repeatedly(1U, privilege::ScopeDisposition::refuse);
        _exit(dead_listener ? 0 : 1);
    }
    int status{};
    auto waited = ::waitpid(child, &status, 0);
    while (waited < 0 && errno == EINTR) {
        waited = ::waitpid(child, &status, 0);
    }
    std::filesystem::remove_all(root, error);
    return waited == child && status == 0 && !error;
}

class EnabledStatusRuntimeFixture final {
  public:
    EnabledStatusRuntimeFixture() : authority_{requester_, request_} {}

    [[nodiscard]] auto valid() const noexcept -> bool {
        return target_.valid() && requester_.valid();
    }

    [[nodiscard]] auto create_server(const privilege::BrokerSocketEndpoint &endpoint)
        -> privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>> {
        const privilege::StatusSessionPolicy policy{
            .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{0x72})},
            .policy_generation = 1U,
            .target_broker = target_.identity(),
            .proof_lifetime = std::chrono::seconds{5},
            .maximum_pending = 1U,
        };
        auto session = privilege::StatusSession::create(policy, authority_, nonces_, signer_,
                                                        verifier_, clock_);
        if (!session.has_value()) {
            return std::unexpected{session.error()};
        }
        return privilege::BrokerStatusServerTestAccess::create_with_status_runtime(
            endpoint, std::make_unique<SessionStatusWireRuntime>(std::move(*session)));
    }

    [[nodiscard]] auto request() const -> const privilege::RequestId & { return request_; }
    [[nodiscard]] auto requester() const -> const Key & { return requester_; }
    [[nodiscard]] auto target() const -> const Key & { return target_; }

  private:
    privilege::RequestId request_{request_id(std::byte{0x61})};
    Key target_;
    Key requester_;
    SocketOwnerAuthority authority_;
    FixtureNonces nonces_;
    FixtureClock clock_;
    FixtureSigner signer_{target_};
    FixtureVerifier verifier_{target_, requester_};
};

[[nodiscard]] auto issue_and_prove(privilege::BrokerStatusServer &server, const int client,
                                   const EnabledStatusRuntimeFixture &fixture)
    -> privilege::Result<privilege::Bytes> {
    const auto issue_packet = status_wire_issue_packet(fixture.request().value.front());
    if (issue_packet.empty() || !write_packet(client, issue_packet) ||
        !server.serve_request().has_value()) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto response = privilege::decode_status_wire_response(
        read_response(client), privilege::StatusWireOperation::issue);
    const auto *const issued = response.has_value()
                                   ? std::get_if<privilege::StatusIssueWireResponse>(&*response)
                                   : nullptr;
    if (issued == nullptr || !fixture.target()
                                  .verify(issued->challenge.record, issued->challenge.signature)
                                  .has_value()) {
        return std::unexpected{privilege::Error::denied};
    }
    const auto proof = proof_for(fixture.requester(), issued->challenge);
    if (!proof.has_value()) {
        return std::unexpected{proof.error()};
    }
    auto answer_packet = status_wire_answer_packet(*proof);
    return answer_packet.empty() ? privilege::Result<privilege::Bytes>{std::unexpected{
                                       privilege::Error::invalid_input}}
                                 : privilege::Result<privilege::Bytes>{std::move(answer_packet)};
}

[[nodiscard]] auto answer_with_target_signature(privilege::BrokerStatusServer &server,
                                                const int client, const privilege::Bytes &packet,
                                                const Key &target) -> privilege::Result<void> {
    if (!write_packet(client, packet) || !server.serve_request().has_value()) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto response = privilege::decode_status_wire_response(
        read_response(client), privilege::StatusWireOperation::answer);
    const auto *const answered = response.has_value()
                                     ? std::get_if<privilege::StatusAnswerWireResponse>(&*response)
                                     : nullptr;
    return answered != nullptr &&
                   target.verify(answered->outcome.record, answered->outcome.signature).has_value()
               ? privilege::Result<void>{}
               : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
}

[[nodiscard]] auto clear_client(privilege::BrokerStatusServer &server, Descriptor &client) -> bool {
    client.reset();
    return !server.serve_request().has_value() && !server.has_client();
}

[[nodiscard]] auto foreign_peer_is_denied(privilege::BrokerStatusServer &server,
                                          const privilege::BrokerSocketEndpoint &endpoint,
                                          const privilege::Bytes &packet) -> bool {
    std::array<int, 2> ready{};
    if (::pipe2(ready.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(ready[0]);
        (void)::close(ready[1]);
        return false;
    }
    if (child == 0) {
        (void)::close(ready[0]);
        const Descriptor foreign = connect_client(endpoint.path);
        const bool sent = foreign.get() >= 0 && write_packet(foreign.get(), packet);
        const std::byte signal = sent ? std::byte{1} : std::byte{};
        (void)::write(ready[1], &signal, 1U);
        (void)::close(ready[1]);
        if (!sent) {
            _exit(1);
        }
        const auto response = privilege::decode_status_wire_response(
            read_response(foreign.get()), privilege::StatusWireOperation::answer);
        const auto *const refusal =
            response.has_value() ? std::get_if<privilege::StatusWireRefusal>(&*response) : nullptr;
        _exit(refusal != nullptr && refusal->error == privilege::Error::denied ? 0 : 1);
    }
    (void)::close(ready[1]);
    std::byte child_sent{};
    const bool child_ready = ::read(ready[0], &child_sent, 1U) == 1 && child_sent == std::byte{1};
    (void)::close(ready[0]);
    const bool served =
        child_ready && server.accept_client().has_value() && server.serve_request().has_value();
    int child_status{};
    return served && ::waitpid(child, &child_status, 0) == child && child_status == 0;
}

[[nodiscard]] auto server_accepts_two_status_messages() -> bool {
    const TemporaryDirectory directory;
    if (!check(directory.valid(), "temporary directory created")) {
        return false;
    }
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(server.has_value(), "server creates with temporary endpoint")) {
        return false;
    }
    struct stat socket_stat{};
    if (!check(::lstat(endpoint.path.c_str(), &socket_stat) == 0 && S_ISSOCK(socket_stat.st_mode) &&
                   socket_stat.st_uid == endpoint.owner && socket_stat.st_gid == endpoint.group &&
                   (socket_stat.st_mode & 0777U) == endpoint.mode,
               "socket ownership and mode are exact")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const auto first = request_id(std::byte{0x11});
    const auto second = request_id(std::byte{0x22});
    return check(client.get() >= 0, "client connects") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(write_packet(client.get(), status_packet(std::byte{0x11})),
                 "first status sends") &&
           check((*server)->serve_request().has_value(), "first status serves") &&
           check(unknown_response_matches(read_response(client.get()), first),
                 "first is canonical unknown") &&
           check((*server)->has_client(), "connection remains after first message") &&
           check(write_packet(client.get(), status_packet(std::byte{0x22})),
                 "second status sends") &&
           check((*server)->serve_request().has_value(), "second status serves") &&
           check(unknown_response_matches(read_response(client.get()), second),
                 "second is canonical unknown") &&
           check((*server)->has_client(), "connection remains after second message");
}

[[nodiscard]] auto fair_server_services_two_parked_clients() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "fair server creates")) {
        return false;
    }
    const Descriptor first = connect_client(endpoint.path);
    const Descriptor second = connect_client(endpoint.path);
    if (!check(first.get() >= 0 && second.get() >= 0, "fair clients connect") ||
        !check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
               "fair server accepts first") ||
        !check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
               "fair server accepts second")) {
        return false;
    }
    const auto first_id = request_id(std::byte{0x31});
    const auto second_id = request_id(std::byte{0x32});
    return check(write_packet(first.get(), status_packet(std::byte{0x31})) &&
                     write_packet(second.get(), status_packet(std::byte{0x32})),
                 "parked clients send status") &&
           check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
                 "fair server services one client") &&
           check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
                 "fair server services sibling") &&
           check(unknown_response_matches(read_response(first.get()), first_id),
                 "first parked client receives its response") &&
           check(unknown_response_matches(read_response(second.get()), second_id),
                 "second parked client receives its response");
}

[[nodiscard]] auto fair_server_evicts_idle_unregistered_clients() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "fair eviction server creates")) {
        return false;
    }
    std::vector<Descriptor> silent_clients;
    silent_clients.reserve(16U);
    for (std::size_t index{}; index < 16U; ++index) {
        silent_clients.push_back(connect_client(endpoint.path));
        if (!check(silent_clients.back().get() >= 0, "silent fair client connects") ||
            !check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
                   "fair server accepts silent client")) {
            return false;
        }
    }
    const Descriptor ready_client = connect_client(endpoint.path);
    const auto ready_id = request_id(std::byte{0x33});
    return check(ready_client.get() >= 0 &&
                     write_packet(ready_client.get(), status_packet(std::byte{0x33})),
                 "seventeenth client queues a real request during silent fill") &&
           check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
                 "temporary full capacity remains nonfatal") &&
           check(::poll(nullptr, 0, 1'100) == 0, "silent slots become idle") &&
           check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
                 "fair server expires idle slots and accepts the queued request") &&
           check((*server)->serve_fair_once(std::chrono::seconds{1}).has_value(),
                 "fair server services the queued request") &&
           check(unknown_response_matches(read_response(ready_client.get()), ready_id),
                 "ready client receives response within fair bound");
}

[[nodiscard]] auto held_pila_requires_only_an_acknowledgement() -> bool {
    const auto unrelated = status_packet(std::byte{0x34});
    const privilege::Bytes acknowledgement_magic{
        std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'K'}, std::byte{1},
    };
    const privilege::Bytes registration_magic{
        std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'H'}, std::byte{1},
    };
    const privilege::Bytes verification_magic{
        std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'V'}, std::byte{1},
    };
    return check(privilege::BrokerStatusServerTestAccess::held_pila_requires_acknowledgement(
                     unrelated),
                 "held PILA blocks unrelated status dispatch") &&
           check(!privilege::BrokerStatusServerTestAccess::held_pila_requires_acknowledgement(
                     acknowledgement_magic),
                 "held PILA permits the PILK packet family") &&
           check(!privilege::BrokerStatusServerTestAccess::held_pila_requires_acknowledgement(
                     registration_magic),
                 "held PILA permits one inbox registration request") &&
           check(!privilege::BrokerStatusServerTestAccess::held_pila_requires_acknowledgement(
                     verification_magic),
                 "held PILA permits matching inbox verification polling");
}

[[nodiscard]] auto held_pila_expires_after_one_second() -> bool {
    const auto prepared = std::chrono::steady_clock::time_point{};
    return check(privilege::BrokerStatusServerTestAccess::held_pila_expired(
                     prepared, prepared + std::chrono::seconds{1}),
                 "held PILA expires at one second") &&
           check(!privilege::BrokerStatusServerTestAccess::held_pila_expired(
                     prepared, prepared + std::chrono::milliseconds{999}),
                 "held PILA remains valid before one second");
}

[[nodiscard]] auto released_controller_lookup_requires_one_live_exact_f() -> bool {
    std::array<int, 2> message{-1, -1};
    std::array<int, 2> current{-1, -1};
    std::array<int, 2> parked{-1, -1};
    std::array<int, 2> disconnected{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, message.data()) != 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, current.data()) != 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, parked.data()) != 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, disconnected.data()) != 0) {
        for (const int descriptor : {
                 message[0],
                 message[1],
                 current[0],
                 current[1],
                 parked[0],
                 parked[1],
                 disconnected[0],
                 disconnected[1],
             }) {
            if (descriptor >= 0) {
                static_cast<void>(::close(descriptor));
            }
        }
        return false;
    }
    const Descriptor message_sender{message[0]};
    const Descriptor message_receiver{message[1]};
    const Descriptor current_peer{current[0]};
    const Descriptor current_socket{current[1]};
    const Descriptor parked_peer{parked[0]};
    const Descriptor parked_socket{parked[1]};
    const Descriptor disconnected_socket{disconnected[0]};
    Descriptor disconnected_peer{disconnected[1]};
    if (!privilege::KernelPeer::enable_capture(message_receiver.get()).has_value()) {
        return false;
    }
    const std::byte packet{std::byte{0x5a}};
    if (::send(message_sender.get(), &packet, sizeof(packet), MSG_NOSIGNAL) !=
        static_cast<ssize_t>(sizeof(packet))) {
        return false;
    }
    std::array<std::byte, 1> received_bytes{};
    auto received = privilege::KernelPeer::receive(message_receiver.get(), received_bytes);
    if (!received.has_value()) {
        return false;
    }
    auto [peer, length] = std::move(*received);
    if (length != 1U) {
        return false;
    }
    privilege::RouteId route{};
    route.value.front() = std::byte{0x42};
    privilege::RouteId wrong_route = route;
    wrong_route.value.front() ^= std::byte{0x01};
    const privilege::ReleasedInteractiveControllerLookupTestCandidate current_candidate{
        .peer = peer.process(),
        .peer_cgroup = peer.cgroup_identity(),
        .route_id = route,
        .peer_pidfd = peer.pidfd(),
        .parked_socket = current_socket.get(),
        .released = true,
    };
    const privilege::ReleasedInteractiveControllerLookupTestCandidate parked_candidate{
        .peer = peer.process(),
        .peer_cgroup = peer.cgroup_identity(),
        .route_id = route,
        .peer_pidfd = peer.pidfd(),
        .parked_socket = parked_socket.get(),
        .released = true,
    };
    auto unrelated_current_candidate = current_candidate;
    unrelated_current_candidate.route_id = wrong_route;
    const std::array parked_lookup_candidates{unrelated_current_candidate, parked_candidate};
    if (::send(current_peer.get(), &packet, sizeof(packet), MSG_NOSIGNAL) !=
        static_cast<ssize_t>(sizeof(packet))) {
        return false;
    }
    const auto current_found =
        privilege::BrokerStatusServerTestAccess::released_interactive_controller_socket(
            peer, route, std::span{&current_candidate, 1U});
    const auto parked_found =
        privilege::BrokerStatusServerTestAccess::released_interactive_controller_socket(
            peer, route, parked_lookup_candidates);

    auto wrong_uid = current_candidate;
    ++wrong_uid.peer.uid;
    auto wrong_pid = current_candidate;
    ++wrong_pid.peer.pid;
    auto wrong_start = current_candidate;
    ++wrong_start.peer.start_identity;
    auto wrong_cgroup = current_candidate;
    ++wrong_cgroup.peer_cgroup;
    auto held = current_candidate;
    held.released = false;
    auto wrong_route_candidate = current_candidate;
    wrong_route_candidate.route_id = wrong_route;
    auto dead_pidfd = current_candidate;
    const int closed_pidfd = ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, 3);
    if (closed_pidfd < 0) {
        return false;
    }
    static_cast<void>(::close(closed_pidfd));
    dead_pidfd.peer_pidfd = closed_pidfd;
    auto disconnected_candidate = current_candidate;
    disconnected_candidate.parked_socket = disconnected_socket.get();
    disconnected_peer.reset();
    const std::array ambiguous{current_candidate, parked_candidate};
    const auto denied =
        [&peer,
         &route](const privilege::ReleasedInteractiveControllerLookupTestCandidate &candidate) {
            return privilege::BrokerStatusServerTestAccess::released_interactive_controller_socket(
                peer, route, std::span{&candidate, 1U});
        };
    const auto uid_denied = denied(wrong_uid);
    const auto pid_denied = denied(wrong_pid);
    const auto start_denied = denied(wrong_start);
    const auto cgroup_denied = denied(wrong_cgroup);
    const auto held_denied = denied(held);
    const auto route_denied = denied(wrong_route_candidate);
    const auto dead_denied = denied(dead_pidfd);
    const auto disconnected_denied = denied(disconnected_candidate);
    const auto ambiguous_denied =
        privilege::BrokerStatusServerTestAccess::released_interactive_controller_socket(peer, route,
                                                                                        ambiguous);
    if (::send(parked_peer.get(), &packet, sizeof(packet), MSG_NOSIGNAL) !=
            static_cast<ssize_t>(sizeof(packet)) ||
        ::shutdown(parked_peer.get(), SHUT_WR) != 0) {
        return false;
    }
    const auto half_closed_denied =
        privilege::BrokerStatusServerTestAccess::released_interactive_controller_socket(
            peer, route, std::span{&parked_candidate, 1U});
    std::byte half_closed_pending{};
    const bool half_closed_byte_still_parked =
        ::recv(parked_socket.get(), &half_closed_pending, sizeof(half_closed_pending),
               MSG_PEEK | MSG_DONTWAIT) == static_cast<ssize_t>(sizeof(half_closed_pending)) &&
        half_closed_pending == packet;
    std::byte pending{};
    const bool current_still_parked =
        ::recv(current_socket.get(), &pending, sizeof(pending), MSG_PEEK | MSG_DONTWAIT) ==
            static_cast<ssize_t>(sizeof(pending)) &&
        pending == packet;
    return check(current_found.has_value() && *current_found == current_socket.get(),
                 "released current F selects its live parked socket") &&
           check(parked_found.has_value() && *parked_found == parked_socket.get(),
                 "released parked F selects its live parked socket") &&
           check(!uid_denied.has_value() && !pid_denied.has_value() && !start_denied.has_value() &&
                     !cgroup_denied.has_value(),
                 "different F uid pid start identity or cgroup is refused") &&
           check(!held_denied.has_value() && !route_denied.has_value() &&
                     !dead_denied.has_value() && !disconnected_denied.has_value() &&
                     !ambiguous_denied.has_value(),
                 "held stale disconnected and ambiguous controller records are refused") &&
           check(!half_closed_denied.has_value() && half_closed_byte_still_parked,
                 "half-closed parked socket is refused without consuming queued data") &&
           check(current_still_parked && ::fcntl(current_socket.get(), F_GETFD) >= 0 &&
                     ::fcntl(parked_socket.get(), F_GETFD) >= 0,
                 "lookup neither consumes nor moves unrelated parked sockets");
}

[[nodiscard]] auto detached_status_wire_refuses_without_root_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates without status runtime")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const auto packet = status_wire_issue_packet(std::byte{0x60});
    if (!check(client.get() >= 0 && !packet.empty(), "status wire client and packet create") ||
        !check((*server)->accept_client().has_value(), "status wire client accepts") ||
        !check(write_packet(client.get(), packet), "status wire issue sends") ||
        !check((*server)->serve_request().has_value(), "status wire issue receives refusal")) {
        return false;
    }
    const auto response = privilege::decode_status_wire_response(
        read_response(client.get()), privilege::StatusWireOperation::issue);
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::StatusWireRefusal>(&*response) : nullptr;
    return check(refusal != nullptr &&
                     refusal->operation == privilege::StatusWireOperation::issue &&
                     refusal->error == privilege::Error::denied,
                 "status wire is typed denial without a root runtime") &&
           check((*server)->has_client(), "status wire refusal preserves the single connection");
}

[[nodiscard]] auto enabled_status_runtime_signs_and_binds_the_captured_peer() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    EnabledStatusRuntimeFixture fixture;
    auto server = fixture.create_server(endpoint);
    Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && fixture.valid() && server.has_value() && client.get() >= 0,
               "enabled status runtime fixture creates") ||
        !check((*server)->accept_client().has_value(), "enabled runtime accepts owner")) {
        return false;
    }
    const auto owner_answer = issue_and_prove(**server, client.get(), fixture);
    if (!check(owner_answer.has_value(), "PSRQ produces a target-signed challenge and proof") ||
        !check(answer_with_target_signature(**server, client.get(), *owner_answer, fixture.target())
                   .has_value(),
               "PSRS returns a target-signed outcome")) {
        return false;
    }
    const auto foreign_answer = issue_and_prove(**server, client.get(), fixture);
    if (!check(foreign_answer.has_value(), "second PSRQ produces a valid proof") ||
        !check(clear_client(**server, client), "owner disconnect clears the first client") ||
        !check(foreign_peer_is_denied(**server, endpoint, *foreign_answer),
               "foreign kernel peer receives PSRS denial") ||
        !check(!(*server)->serve_request().has_value() && !(*server)->has_client(),
               "foreign client disconnect clears the server")) {
        return false;
    }
    const Descriptor recovered = connect_client(endpoint.path);
    const auto status_id = request_id(std::byte{0x62});
    return check(recovered.get() >= 0 && (*server)->accept_client().has_value() &&
                     write_packet(recovered.get(), status_packet(std::byte{0x62})) &&
                     (*server)->serve_request().has_value() &&
                     unknown_response_matches(read_response(recovered.get()), status_id),
                 "enabled status runtime preserves PRPC ID-only unknown");
}

[[nodiscard]] auto unsupported_operation_is_closed() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    return check(client.get() >= 0, "client connects") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(write_packet(client.get(), open_packet(std::byte{0x33})), "open sends") &&
           check(!(*server)->serve_request().has_value(), "open is refused") &&
           check(!(*server)->has_client(), "unsupported operation closes connection");
}

[[nodiscard]] auto onward_prepare_is_closed_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    std::array<int, 2> pair{};
    if (!directory.valid() || !server.has_value() ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor sender{pair[0]};
    const Descriptor receiver{pair[1]};
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> buffer{};
    const auto packet = status_packet(std::byte{0x34});
    if (!privilege::KernelPeer::enable_capture(receiver.get()).has_value() ||
        !write_packet(sender.get(), packet)) {
        return false;
    }
    auto received = privilege::KernelPeer::receive(receiver.get(), buffer);
    if (!received.has_value()) {
        return false;
    }
    auto [peer, unused_length] = std::move(*received);
    (void)unused_length;
    const privilege::Invocation invocation{};
    const privilege::OriginAttestation attestation{};
    return check(!(*server)->prepare_onward_internal(peer, invocation, attestation).has_value(),
                 "unconfigured server refuses onward admission before route or "
                 "signer lookup");
}

[[nodiscard]] auto
target_approve_refused_without_root_services(privilege::BrokerStatusServer &server,
                                             const int client, const privilege::Bytes &frame)
    -> bool {
    if (!check(write_packet(client, frame), "target approval sends") ||
        !check(server.serve_request().has_value(), "target approval receives refusal")) {
        return false;
    }
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto response = privilege::decode_target_exchange_wire_response(
        read_response(client), metadata, privilege::TargetExchangeOperation::approve);
    const auto *const refusal = response.has_value()
                                    ? std::get_if<privilege::TargetExchangeWireRefusal>(&*response)
                                    : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::denied,
                 "target approval denies without root policy and a held observed job");
}

[[nodiscard]] auto
target_admission_probe_refused_without_root_services(privilege::BrokerStatusServer &server,
                                                     const int client,
                                                     const privilege::Bytes &frame) -> bool {
    if (!check(write_packet(client, frame), "target admission probe sends") ||
        !check(server.serve_request().has_value(),
               "target admission probe receives an explicit refusal")) {
        return false;
    }
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto response = privilege::decode_target_exchange_wire_response(
        read_response(client), metadata, privilege::TargetExchangeOperation::admission_probe);
    const auto *const refusal = response.has_value()
                                    ? std::get_if<privilege::TargetExchangeWireRefusal>(&*response)
                                    : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::denied,
                 "target admission probe denies without a live held precommit request");
}

[[nodiscard]] auto target_exchange_refuses_without_root_services_and_closes_on_loss() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const auto prepare = target_prepare_packet();
    const auto boot = target_seat_boot_packet();
    const auto observation = target_seat_observation_packet();
    const auto approve = target_approve_packet();
    const auto id = request_id(std::byte{0x3a});
    const auto cancel = target_cancel_packet(id);
    const auto active_result = target_active_result_packet(id);
    const auto admission_probe = target_admission_probe_packet(id);
    Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && !prepare.empty() && !boot.empty() &&
                   !observation.empty() && !approve.empty() && !cancel.empty() &&
                   !active_result.empty() && !admission_probe.empty() && client.get() >= 0,
               "target exchange fixture creates") ||
        !check((*server)->accept_client().has_value(), "target exchange client accepts") ||
        !check(write_packet(client.get(), prepare), "target prepare sends") ||
        !check((*server)->serve_request().has_value(),
               "target prepare reaches the root-only onward gate")) {
        return false;
    }
    const privilege::TargetExchangePacketMetadata no_descriptors{};
    const auto prepare_response = privilege::decode_target_exchange_wire_response(
        read_response(client.get()), no_descriptors, privilege::TargetExchangeOperation::prepare);
    const auto *const prepare_refusal =
        prepare_response.has_value()
            ? std::get_if<privilege::TargetExchangeWireRefusal>(&*prepare_response)
            : nullptr;
    if (!check(prepare_refusal != nullptr && prepare_refusal->error == privilege::Error::denied,
               "target prepare is denied before root policy, authority, and "
               "signer lookup") ||
        !check((*server)->has_client(), "target prepare refusal preserves the exchange") ||
        !check(write_packet(client.get(), boot), "seat boot proof sends") ||
        !check((*server)->serve_request().has_value(), "seat boot proof receives refusal")) {
        return false;
    }
    const auto boot_response = privilege::decode_target_exchange_wire_response(
        read_response(client.get()), no_descriptors,
        privilege::TargetExchangeOperation::seat_boot_proof);
    const auto *const boot_refusal =
        boot_response.has_value()
            ? std::get_if<privilege::TargetExchangeWireRefusal>(&*boot_response)
            : nullptr;
    if (!check(boot_refusal != nullptr && boot_refusal->error == privilege::Error::denied,
               "seat boot proof denies without a root-held job") ||
        !check(write_packet(client.get(), observation), "seat observation sends") ||
        !check((*server)->serve_request().has_value(), "seat observation receives refusal")) {
        return false;
    }
    const auto observation_response = privilege::decode_target_exchange_wire_response(
        read_response(client.get()), no_descriptors,
        privilege::TargetExchangeOperation::seat_observation);
    const auto *const observation_refusal =
        observation_response.has_value()
            ? std::get_if<privilege::TargetExchangeWireRefusal>(&*observation_response)
            : nullptr;
    if (!check(observation_refusal != nullptr &&
                   observation_refusal->error == privilege::Error::denied,
               "seat observation denies without a root-held job") ||
        !target_approve_refused_without_root_services(**server, client.get(), approve) ||
        !check(write_packet(client.get(), cancel), "target cancel sends") ||
        !check((*server)->serve_request().has_value(),
               "target cancel receives an explicit refusal")) {
        return false;
    }
    const auto cancel_response = privilege::decode_target_exchange_wire_response(
        read_response(client.get()), no_descriptors, privilege::TargetExchangeOperation::cancel);
    const auto *const cancel_refusal =
        cancel_response.has_value()
            ? std::get_if<privilege::TargetExchangeWireRefusal>(&*cancel_response)
            : nullptr;
    if (!check(cancel_refusal != nullptr && cancel_refusal->error == privilege::Error::denied,
               "target cancel denies without root policy and result signer") ||
        !target_admission_probe_refused_without_root_services(**server, client.get(),
                                                              admission_probe) ||
        !check(write_packet(client.get(), active_result), "target active-result sends") ||
        !check((*server)->serve_request().has_value(),
               "target active-result receives an explicit refusal")) {
        return false;
    }
    const auto active_response = privilege::decode_target_exchange_wire_response(
        read_response(client.get()), no_descriptors,
        privilege::TargetExchangeOperation::active_result);
    const auto *const active_refusal =
        active_response.has_value()
            ? std::get_if<privilege::TargetExchangeWireRefusal>(&*active_response)
            : nullptr;
    return check(active_refusal != nullptr && active_refusal->error == privilege::Error::denied,
                 "target active-result denies without root policy and result "
                 "signer") &&
           check((*server)->has_client(), "target exchange remains open before transport loss") &&
           check(clear_client(**server, client), "target exchange is discarded on transport loss");
}

[[nodiscard]] auto target_exchange_rejects_malformed_unknown_and_descriptor_frames() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const auto id = request_id(std::byte{0x3b});
    privilege::Bytes malformed = target_cancel_packet(id);
    privilege::Bytes unknown = target_cancel_packet(id);
    privilege::Bytes descriptor_packet = target_cancel_packet(id);
    if (malformed.empty() || unknown.size() <= 5U || descriptor_packet.empty()) {
        return false;
    }
    malformed.pop_back();
    unknown[5U] = std::byte{0x7fU};
    const Descriptor malformed_client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && malformed_client.get() >= 0,
               "malformed target exchange fixture creates") ||
        !check((*server)->accept_client().has_value(), "malformed target exchange accepts") ||
        !check(write_packet(malformed_client.get(), malformed),
               "malformed target exchange sends") ||
        !check(!(*server)->serve_request().has_value(), "malformed target exchange is closed") ||
        !check(!(*server)->has_client(), "malformed target exchange drops its connection")) {
        return false;
    }
    const Descriptor unknown_client = connect_client(endpoint.path);
    if (!check(unknown_client.get() >= 0, "unknown target operation client connects") ||
        !check((*server)->accept_client().has_value(), "unknown target operation accepts") ||
        !check(write_packet(unknown_client.get(), unknown), "unknown target operation sends") ||
        !check(!(*server)->serve_request().has_value(), "unknown target operation is closed") ||
        !check(!(*server)->has_client(), "unknown target operation drops its connection")) {
        return false;
    }
    std::array<int, 2> pipe_descriptors{-1, -1};
    if (::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const Descriptor pipe_read{pipe_descriptors[0]};
    const Descriptor pipe_write{pipe_descriptors[1]};
    const Descriptor descriptor_client = connect_client(endpoint.path);
    const std::array descriptors{pipe_read.get()};
    return check(descriptor_client.get() >= 0, "descriptor target exchange client connects") &&
           check((*server)->accept_client().has_value(), "descriptor target exchange accepts") &&
           check(write_packet_with_descriptors(descriptor_client.get(), descriptor_packet,
                                               descriptors),
                 "descriptor target exchange sends") &&
           check(!(*server)->serve_request().has_value(),
                 "descriptor target exchange is closed before dispatch") &&
           check(!(*server)->has_client(), "descriptor target exchange drops its connection");
}

[[nodiscard]] auto target_authentication_turn_is_typed_refusal_without_a_prepared_job() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    std::array<int, 2> pipe_descriptors{-1, -1};
    if (!directory.valid() || !server.has_value() ||
        ::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : pipe_descriptors) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        return false;
    }
    const Descriptor pipe_read{pipe_descriptors[0]};
    const Descriptor pipe_write{pipe_descriptors[1]};
    const Descriptor client = connect_client(endpoint.path);
    privilege::RouteId route{};
    route.value.front() = std::byte{0x52};
    privilege::Bytes packet = target_authentication_turn_packet(request_id(std::byte{0x51}), route);
    const std::array descriptors{pipe_read.get()};
    const std::array<std::byte, 7> expected{
        std::byte{'T'},
        std::byte{'A'},
        std::byte{'T'},
        std::byte{'A'},
        std::byte{1},
        std::byte{0xff},
        static_cast<std::byte>(privilege::Error::denied),
    };
    return check(client.get() >= 0 && packet.size() == 37U,
                 "target authentication-turn fixture creates") &&
           check((*server)->accept_client().has_value(),
                 "target authentication-turn client accepts") &&
           check(write_packet_with_descriptors(client.get(), packet, descriptors),
                 "target authentication-turn sends one descriptor") &&
           check((*server)->serve_request().has_value(),
                 "target authentication-turn receives a typed refusal") &&
           check(read_response(client.get()) == privilege::Bytes{expected.begin(), expected.end()},
                 "target authentication-turn refusal has the fixed TATA grammar") &&
           check((*server)->has_client(), "target authentication-turn refusal "
                                          "preserves the local connection");
}

[[nodiscard]] auto scoped_relay_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    if (!directory.valid() || !server.has_value() || ::pipe2(input.data(), O_CLOEXEC) != 0 ||
        ::pipe2(output.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : output) {
            (void)::close(descriptor);
        }
        return false;
    }
    const Descriptor input_read{input[0]};
    const Descriptor input_write{input[1]};
    const Descriptor output_read{output[0]};
    const Descriptor output_write{output[1]};
    const Descriptor client = connect_client(endpoint.path);
    privilege::Bytes packet = scoped_relay_packet(std::byte{0x36});
    const std::array descriptors{input_read.get(), output_write.get()};
    if (!check(client.get() >= 0 && !packet.empty(), "scoped relay fixture creates") ||
        !check((*server)->accept_client().has_value(), "scoped relay client accepts") ||
        !check(write_packet_with_descriptors(client.get(), packet, descriptors),
               "scoped relay sends two descriptors") ||
        !check((*server)->serve_request().has_value(),
               "unconfigured scoped relay receives typed refusal")) {
        return false;
    }
    const RelayResponse response = read_relay_response(client.get());
    const auto decoded = privilege::decode_scoped_relay_launch_response(
        response.frame, {.received_file_descriptors = response.descriptor_count});
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::ScopedRelayLaunchRefusal>(&*decoded) : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured scoped relay is a typed unsupported refusal") &&
           check(response.descriptor_count == 0U,
                 "scoped relay refusal never transfers a launcher pidfd") &&
           check((*server)->has_client(), "scoped relay refusal preserves the connection");
}

[[nodiscard]] auto queue_command_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    std::array<int, 2> first{-1, -1};
    std::array<int, 2> second{-1, -1};
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/id"), bytes("-u")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("fixture-id")},
        .working_directory = bytes("/tmp"),
        .environment_policy = {.digest = bytes("fixture-environment")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("recipient")},
                .uid = 1'000U,
            },
    };
    const auto canonical = privilege::encode_invocation_record(invocation);
    const privilege::QueueInteractiveCommandRequest request{
        .route_id = {.value = filled<16U>(0x41U)},
        .canonical_invocation = canonical.value_or(privilege::Bytes{}),
        .mode = privilege::QueuedCommandMode::direct,
    };
    auto packet = privilege::encode_queue_interactive_command_request(request);
    if (!directory.valid() || !server.has_value() || !canonical.has_value() ||
        !packet.has_value() || ::pipe2(first.data(), O_CLOEXEC) != 0 ||
        ::pipe2(second.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : first) {
            (void)::close(descriptor);
        }
        for (const int descriptor : second) {
            (void)::close(descriptor);
        }
        return false;
    }
    const Descriptor first_read{first[0]};
    const Descriptor first_write{first[1]};
    const Descriptor second_read{second[0]};
    const Descriptor second_write{second[1]};
    const Descriptor client = connect_client(endpoint.path);
    const std::array descriptors{first_write.get(), second_write.get()};
    if (!check(client.get() >= 0, "queue command fixture creates") ||
        !check((*server)->accept_client().has_value(), "queue command client accepts") ||
        !check(write_packet_with_descriptors(client.get(), *packet, descriptors),
               "queue command sends two output descriptors") ||
        !check((*server)->serve_request().has_value(), "queue command receives a typed refusal")) {
        return false;
    }
    const auto response = privilege::decode_queue_interactive_command_reply(
        read_response(client.get()), {.received_file_descriptors = 0U});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*response)
                             : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured queue command is a typed unsupported refusal") &&
           check((*server)->has_client(), "queue command refusal preserves the connection");
}

[[nodiscard]] auto unregistered_pifm_is_denied_on_the_real_broker_socket() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::Bytes packet = canonical_inbox_approval_packet();
    const Descriptor client = connect_client(endpoint.path);
    if (!directory.valid() || !server.has_value() || packet.empty() || client.get() < 0 ||
        !(*server)->accept_client().has_value() || !write_packet(client.get(), packet)) {
        return check(false, "unregistered PIFM fixture creates");
    }
    const auto served = (*server)->serve_request();
    const auto reply = read_response_for(client.get(), std::chrono::milliseconds{20});
    return check(!served.has_value() && served.error() == privilege::Error::denied,
                 "unregistered PIFM refuses before mailbox creation") &&
           check(reply.empty(), "unregistered PIFM sends no synthetic acknowledgement") &&
           check((*server)->has_client(), "unregistered PIFM preserves the broker transport");
}

[[nodiscard]] auto parent_cancellation_closes_retained_relay_transport() -> bool {
    const TemporaryDirectory directory;
    const auto server = privilege::BrokerStatusServer::create(endpoint_for(directory));
    if (!server) {
        return false;
    }
    const Descriptor relay = connect_client(endpoint_for(directory).path);
    if (relay.get() < 0 || !(*server)->accept_client()) {
        return false;
    }
    std::array<int, 2U> foreign{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, foreign.data()) != 0) {
        return false;
    }
    const Descriptor foreign_sender{foreign[0]};
    const Descriptor foreign_receiver{foreign[1]};
    if (!check(privilege::BrokerStatusServerTestAccess::cancel_retained_inbox(**server).has_value(),
               "registered relay survives idle cleanup until parent cancellation")) {
        return false;
    }
    pollfd ended{.fd = relay.get(), .events = POLLIN, .revents = 0};
    std::byte byte{};
    return check(
               ::poll(&ended, 1U, 20) == 1 && ::recv(relay.get(), &byte, 1U, MSG_DONTWAIT) == 0,
               "parent cancellation closes the retained relay so seat readiness cannot survive") &&
           check(::send(foreign_sender.get(), &byte, 1U, MSG_NOSIGNAL) == 1 &&
                     ::recv(foreign_receiver.get(), &byte, 1U, MSG_DONTWAIT) == 1,
                 "cancellation preserves an unrelated socket");
}

[[nodiscard]] auto queued_command_read_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::ReadQueuedInteractiveCommandRequest request{
        .route_id = {.value = filled<16U>(0x51U)},
    };
    const auto packet = privilege::encode_read_queued_interactive_command_request(request);
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && packet.has_value() && client.get() >= 0,
               "queued command read fixture creates") ||
        !check((*server)->accept_client().has_value(), "queued command read client accepts") ||
        !check(write_packet(client.get(), *packet), "queued command read sends PIRN") ||
        !check((*server)->serve_request().has_value(),
               "queued command read receives a typed refusal")) {
        return false;
    }
    const auto response = privilege::decode_read_queued_interactive_command_reply(
        read_response(client.get()), {.received_file_descriptors = 0U});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*response)
                             : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured queued command read is a typed unsupported "
                 "refusal") &&
           check((*server)->has_client(), "queued command read refusal preserves the connection");
}

[[nodiscard]] auto queued_command_cancel_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::CancelQueuedInteractiveCommandRequest request{
        .request_id = {.value = filled<16U>(0x61U)},
        .ticket = {.value = filled<32U>(0x62U)},
        .route_id = {.value = filled<16U>(0x63U)},
    };
    const auto packet = privilege::encode_cancel_queued_interactive_command_request(request);
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && packet.has_value() && client.get() >= 0,
               "queued command cancellation fixture creates") ||
        !check((*server)->accept_client().has_value(),
               "queued command cancellation client accepts") ||
        !check(write_packet(client.get(), *packet), "queued command cancellation sends PIRC") ||
        !check((*server)->serve_request().has_value(),
               "queued command cancellation receives a typed refusal")) {
        return false;
    }
    const auto response = privilege::decode_cancel_queued_interactive_command_reply(
        read_response(client.get()), {.received_file_descriptors = 0U});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*response)
                             : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured queued command cancellation is a typed unsupported refusal") &&
           check((*server)->has_client(),
                 "queued command cancellation refusal preserves the connection");
}

[[nodiscard]] auto queued_command_query_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::QueryQueuedInteractiveCommandRequest request{
        .request_id = {.value = filled<16U>(0x71U)},
        .ticket = {.value = filled<32U>(0x72U)},
        .route_id = {.value = filled<16U>(0x73U)},
    };
    const auto packet = privilege::encode_query_queued_interactive_command_request(request);
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && packet.has_value() && client.get() >= 0,
               "queued command query fixture creates") ||
        !check((*server)->accept_client().has_value(), "queued command query client accepts") ||
        !check(write_packet(client.get(), *packet), "queued command query sends PIRW") ||
        !check((*server)->serve_request().has_value(),
               "queued command query receives a typed refusal")) {
        return false;
    }
    const auto response = privilege::decode_query_queued_interactive_command_reply(
        read_response(client.get()), {.received_file_descriptors = 0U});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*response)
                             : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured queued command query is a typed unsupported refusal") &&
           check((*server)->has_client(), "queued command query refusal preserves the connection");
}

[[nodiscard]] auto origin_relay_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::OriginRelayPreflightRequest request{
        .request_id = request_id(std::byte{0x39}),
        .invocation_digest = {.value = privilege::Bytes(32U, std::byte{0x55})},
    };
    const auto packet =
        privilege::encode_origin_relay_request(privilege::OriginRelayRequest{request});
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && packet.has_value() && client.get() >= 0,
               "origin relay fixture creates") ||
        !check((*server)->accept_client().has_value(), "origin relay client accepts") ||
        !check(write_packet(client.get(), *packet), "origin relay preflight sends") ||
        !check((*server)->serve_request().has_value(),
               "unconfigured origin relay receives typed refusal")) {
        return false;
    }
    const auto decoded = privilege::decode_origin_relay_response(read_response(client.get()), {});
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::OriginRelayRefusal>(&*decoded) : nullptr;
    return check(refusal != nullptr && refusal->operation == 1U &&
                     refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured origin relay is a typed unsupported refusal") &&
           check(!(*server)->has_client(), "origin relay reply closes its one-operation socket");
}

[[nodiscard]] auto direct_queued_bind_is_typed_refusal_without_route_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::Bytes packet{
        std::byte{'P'}, std::byte{'I'}, std::byte{'P'}, std::byte{'B'}, std::byte{1},
    };
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && client.get() >= 0,
               "direct queued bind fixture creates") ||
        !check((*server)->accept_client().has_value(), "direct queued bind client accepts") ||
        !check(write_packet(client.get(), packet), "direct queued bind sends PIPB") ||
        !check((*server)->serve_request().has_value(),
               "malformed direct queued bind receives typed refusal")) {
        return false;
    }
    const auto response = privilege::decode_direct_queued_prepare_bind_reply(
        read_response(client.get()), {.received_file_descriptors = 0U});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*response)
                             : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::invalid_input,
                 "direct queued bind malformed PIPB is a typed invalid refusal") &&
           check((*server)->has_client(), "direct queued bind refusal preserves the connection");
}

[[nodiscard]] auto requester_proof_refuses_without_requester_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::Bytes packet = requester_proof_packet();
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && !packet.empty() && client.get() >= 0,
               "requester proof fixture creates") ||
        !check((*server)->accept_client().has_value(), "requester proof client accepts") ||
        !check(write_packet(client.get(), packet), "requester proof sends") ||
        !check((*server)->serve_request().has_value(),
               "unconfigured requester proof receives typed refusal")) {
        return false;
    }
    const auto decoded =
        privilege::decode_requester_proof_wire_response(read_response(client.get()), {});
    const auto *const refusal = decoded.has_value()
                                    ? std::get_if<privilege::RequesterProofWireRefusal>(&*decoded)
                                    : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured requester proof is a typed unsupported refusal") &&
           check((*server)->has_client(), "requester proof refusal preserves the connection");
}

[[nodiscard]] auto requester_proof_rejects_malformed_and_descriptor_packets() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    privilege::Bytes malformed = requester_proof_packet();
    if (malformed.empty()) {
        return false;
    }
    malformed.pop_back();
    Descriptor malformed_client = connect_client(endpoint.path);
    if (!directory.valid() || !server.has_value() || malformed_client.get() < 0 ||
        !(*server)->accept_client().has_value() ||
        !write_packet(malformed_client.get(), malformed) ||
        !(*server)->serve_request().has_value()) {
        return false;
    }
    const auto malformed_response =
        privilege::decode_requester_proof_wire_response(read_response(malformed_client.get()), {});
    const auto *const malformed_refusal =
        malformed_response.has_value()
            ? std::get_if<privilege::RequesterProofWireRefusal>(&*malformed_response)
            : nullptr;
    if (!check(malformed_refusal != nullptr &&
                   malformed_refusal->error == privilege::Error::invalid_input,
               "malformed requester proof has a typed invalid-input refusal") ||
        !check((*server)->has_client(), "malformed requester proof preserves the connection") ||
        !check(clear_client(**server, malformed_client),
               "malformed requester proof client clears")) {
        return false;
    }
    privilege::Bytes descriptor_packet = requester_proof_packet();
    const Descriptor descriptor_client = connect_client(endpoint.path);
    std::array<int, 2> pipe_descriptors{-1, -1};
    if (descriptor_packet.empty() || descriptor_client.get() < 0 ||
        ::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : pipe_descriptors) {
            (void)::close(descriptor);
        }
        return false;
    }
    const Descriptor pipe_read{pipe_descriptors[0]};
    const Descriptor pipe_write{pipe_descriptors[1]};
    const std::array descriptor{pipe_read.get()};
    if (!check((*server)->accept_client().has_value(),
               "descriptor requester proof client accepts") ||
        !check(
            write_packet_with_descriptors(descriptor_client.get(), descriptor_packet, descriptor),
            "descriptor requester proof sends") ||
        !check((*server)->serve_request().has_value(),
               "descriptor requester proof receives typed refusal")) {
        return false;
    }
    const auto descriptor_response =
        privilege::decode_requester_proof_wire_response(read_response(descriptor_client.get()), {});
    const auto *const descriptor_refusal =
        descriptor_response.has_value()
            ? std::get_if<privilege::RequesterProofWireRefusal>(&*descriptor_response)
            : nullptr;
    return check(descriptor_refusal != nullptr &&
                     descriptor_refusal->error == privilege::Error::invalid_input,
                 "descriptor requester proof has a typed invalid-input refusal") &&
           check((*server)->has_client(), "descriptor requester proof preserves the connection");
}

[[nodiscard]] auto requester_status_proof_refuses_without_requester_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const privilege::Bytes packet = requester_status_proof_packet();
    const Descriptor client = connect_client(endpoint.path);
    if (!check(directory.valid() && server.has_value() && !packet.empty() && client.get() >= 0,
               "requester status proof fixture creates") ||
        !check((*server)->accept_client().has_value(), "requester status proof client accepts") ||
        !check(write_packet(client.get(), packet), "requester status proof sends") ||
        !check((*server)->serve_request().has_value(),
               "unconfigured requester status proof receives typed refusal")) {
        return false;
    }
    const auto decoded =
        privilege::decode_requester_status_proof_wire_response(read_response(client.get()), {});
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::RequesterStatusProofWireRefusal>(&*decoded)
                            : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::unsupported_operation,
                 "unconfigured requester status proof is a typed unsupported "
                 "refusal") &&
           check((*server)->has_client(),
                 "requester status proof refusal preserves the connection");
}

[[nodiscard]] auto requester_status_proof_rejects_malformed_and_descriptor_packets() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    privilege::Bytes malformed = requester_status_proof_packet();
    if (malformed.empty()) {
        return false;
    }
    malformed.pop_back();
    Descriptor malformed_client = connect_client(endpoint.path);
    if (!directory.valid() || !server.has_value() || malformed_client.get() < 0 ||
        !(*server)->accept_client().has_value() ||
        !write_packet(malformed_client.get(), malformed) ||
        !(*server)->serve_request().has_value()) {
        return false;
    }
    const auto malformed_response = privilege::decode_requester_status_proof_wire_response(
        read_response(malformed_client.get()), {});
    const auto *const malformed_refusal =
        malformed_response.has_value()
            ? std::get_if<privilege::RequesterStatusProofWireRefusal>(&*malformed_response)
            : nullptr;
    if (!check(malformed_refusal != nullptr &&
                   malformed_refusal->error == privilege::Error::invalid_input,
               "malformed requester status proof has a typed invalid-input "
               "refusal") ||
        !check((*server)->has_client(),
               "malformed requester status proof preserves the connection") ||
        !check(clear_client(**server, malformed_client),
               "malformed requester status proof client clears")) {
        return false;
    }
    privilege::Bytes descriptor_packet = requester_status_proof_packet();
    const Descriptor descriptor_client = connect_client(endpoint.path);
    std::array<int, 2> pipe_descriptors{-1, -1};
    if (descriptor_packet.empty() || descriptor_client.get() < 0 ||
        ::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : pipe_descriptors) {
            (void)::close(descriptor);
        }
        return false;
    }
    const Descriptor pipe_read{pipe_descriptors[0]};
    const Descriptor pipe_write{pipe_descriptors[1]};
    const std::array descriptor{pipe_read.get()};
    if (!check((*server)->accept_client().has_value(),
               "descriptor requester status proof client accepts") ||
        !check(
            write_packet_with_descriptors(descriptor_client.get(), descriptor_packet, descriptor),
            "descriptor requester status proof sends") ||
        !check((*server)->serve_request().has_value(),
               "descriptor requester status proof receives typed refusal")) {
        return false;
    }
    const auto descriptor_response = privilege::decode_requester_status_proof_wire_response(
        read_response(descriptor_client.get()), {});
    const auto *const descriptor_refusal =
        descriptor_response.has_value()
            ? std::get_if<privilege::RequesterStatusProofWireRefusal>(&*descriptor_response)
            : nullptr;
    return check(descriptor_refusal != nullptr &&
                     descriptor_refusal->error == privilege::Error::invalid_input,
                 "descriptor requester status proof has a typed invalid-input "
                 "refusal") &&
           check((*server)->has_client(), "descriptor requester status proof "
                                          "refusal preserves the connection");
}

[[nodiscard]] auto scoped_relay_requires_exactly_two_descriptors() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    std::array<int, 2> input{-1, -1};
    if (!directory.valid() || !server.has_value() || ::pipe2(input.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : input) {
            (void)::close(descriptor);
        }
        return false;
    }
    const Descriptor input_read{input[0]};
    const Descriptor input_write{input[1]};
    const Descriptor client = connect_client(endpoint.path);
    privilege::Bytes packet = scoped_relay_packet(std::byte{0x37});
    const std::array descriptor{input_read.get()};
    return check(client.get() >= 0 && !packet.empty(),
                 "one-descriptor scoped relay fixture creates") &&
           check((*server)->accept_client().has_value(),
                 "one-descriptor scoped relay client accepts") &&
           check(write_packet_with_descriptors(client.get(), packet, descriptor),
                 "one-descriptor scoped relay sends") &&
           check(!(*server)->serve_request().has_value(),
                 "one-descriptor scoped relay is closed before launch") &&
           check(!(*server)->has_client(), "one-descriptor scoped relay connection is discarded");
}

[[nodiscard]] auto transferred_descriptor_is_closed() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const Descriptor transferred{::dup(STDIN_FILENO)};
    privilege::Bytes packet = status_packet(std::byte{0x44});
    std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    using IoVector = std::remove_pointer_t<decltype(msghdr{}.msg_iov)>;
    IoVector payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header != nullptr) {
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        const int raw_descriptor = transferred.get();
        // INVARIANT: control stores a CMSG_LEN(sizeof(int)) SCM_RIGHTS payload.
        std::memcpy(CMSG_DATA(header), &raw_descriptor, sizeof(raw_descriptor));
    }
    return check(client.get() >= 0 && transferred.get() >= 0 && !packet.empty() &&
                     header != nullptr,
                 "fd fixture creates") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(::sendmsg(client.get(), &message, MSG_NOSIGNAL) ==
                     static_cast<ssize_t>(packet.size()),
                 "fd packet sends") &&
           check(!(*server)->serve_request().has_value(), "fd packet is refused") &&
           check(!(*server)->has_client(), "fd packet closes connection");
}

[[nodiscard]] auto truncated_packet_is_closed() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const privilege::Bytes oversized(privilege::Limits::maximum_frame_bytes + 1U, std::byte{0});
    return check(client.get() >= 0, "client connects") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(write_packet(client.get(), oversized), "oversized packet sends") &&
           check(!(*server)->serve_request().has_value(), "truncated packet is refused") &&
           check(!(*server)->has_client(), "truncated packet closes connection");
}

[[nodiscard]] auto absent_capture_is_refused() -> bool {
    std::array<int, 2> pair{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor sender{pair[0]};
    const Descriptor receiver{pair[1]};
    const privilege::Bytes packet = status_packet(std::byte{0x55});
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> buffer{};
    return check(write_packet(sender.get(), packet), "packet sends without credential capture") &&
           check(!privilege::KernelPeer::receive(receiver.get(), buffer).has_value(),
                 "missing credentials are refused");
}

[[nodiscard]] auto forged_credentials_are_rejected_by_kernel() -> bool {
    std::array<int, 2> pair{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor sender{pair[0]};
    const Descriptor receiver{pair[1]};
    privilege::Bytes packet = status_packet(std::byte{0x56});
    std::array<std::byte, CMSG_SPACE(sizeof(ucred))> control{};
    using IoVector = std::remove_pointer_t<decltype(msghdr{}.msg_iov)>;
    IoVector payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        return false;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_CREDENTIALS;
    header->cmsg_len = CMSG_LEN(sizeof(ucred));
    const ucred forged{.pid = ::getpid() + 1, .uid = ::getuid(), .gid = ::getgid()};
    // INVARIANT: control stores a CMSG_LEN(sizeof(ucred)) SCM_CREDENTIALS
    // payload.
    std::memcpy(CMSG_DATA(header), &forged, sizeof(forged));
    errno = 0;
    const ssize_t sent = ::sendmsg(sender.get(), &message, MSG_NOSIGNAL);
    return check(sent < 0 && errno == EPERM, "kernel rejects forged credentials");
}

[[nodiscard]] auto preexisting_target_is_refused() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    const auto endpoint = endpoint_for(directory);
    const Descriptor file{
        ::open(endpoint.path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U)};
    if (file.get() < 0) {
        return false;
    }
    return check(!privilege::BrokerStatusServer::create(endpoint).has_value(),
                 "existing target is never overwritten");
}

[[nodiscard]] auto writable_socket_parent_is_refused() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    std::error_code error;
    std::filesystem::permissions(directory.path(), std::filesystem::perms::group_write,
                                 std::filesystem::perm_options::add, error);
    return check(!error, "test parent becomes group writable") &&
           check(!privilege::BrokerStatusServer::create(endpoint_for(directory)).has_value(),
                 "writable socket parent is refused");
}

[[nodiscard]] auto bound_socket_is_removed_for_restart() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    const auto endpoint = endpoint_for(directory);
    {
        const auto first = privilege::BrokerStatusServer::create(endpoint);
        if (!check(first.has_value(), "initial server creates")) {
            return false;
        }
    }
    const bool removed = !std::filesystem::exists(endpoint.path);
    const auto second = privilege::BrokerStatusServer::create(endpoint);
    return check(removed, "destroyed server removes its socket") &&
           check(second.has_value(), "server restarts after cleanup");
}

[[nodiscard]] auto post_bind_failure_removes_socket() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    auto endpoint = endpoint_for(directory);
    endpoint.group = std::numeric_limits<gid_t>::max();
    const auto rejected = privilege::BrokerStatusServer::create(endpoint);
    return check(!rejected.has_value(), "invalid post-bind ownership is refused") &&
           check(!std::filesystem::exists(endpoint.path), "post-bind failure removes its socket");
}

[[nodiscard]] auto silent_client_cannot_block_next_accept() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor silent = connect_client(endpoint.path);
    if (!check(silent.get() >= 0, "silent client connects") ||
        !check((*server)->accept_client().has_value(), "silent client accepts")) {
        return false;
    }
    const auto start = std::chrono::steady_clock::now();
    const bool refused = !(*server)->serve_request().has_value();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    return check(refused && elapsed >= std::chrono::milliseconds{800} &&
                     elapsed < std::chrono::seconds{3},
                 "silent client times out within a bound") &&
           check(!(*server)->has_client(), "silent client disconnects");
}

[[nodiscard]] auto delayed_first_packet_is_served() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    if (!check(client.get() >= 0, "delayed client connects") ||
        !check((*server)->accept_client().has_value(), "delayed client accepts")) {
        return false;
    }
    const auto packet = status_packet(std::byte{0x58});
    bool sent = false;
    std::thread sender{[&] {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
        sent = write_packet(client.get(), packet);
    }};
    const bool served = (*server)->serve_request().has_value();
    sender.join();
    return check(sent && served, "packet sent after accept is served") &&
           check(unknown_response_matches(read_response(client.get()), request_id(std::byte{0x58})),
                 "delayed packet gets canonical reply");
}

[[nodiscard]] auto concurrent_sender_child(const privilege::BrokerSocketEndpoint &endpoint,
                                           const privilege::Bytes &packet, const int ready,
                                           const int send_now) -> int {
    const Descriptor client = connect_client(endpoint.path);
    const char connected{'C'};
    const bool ready_to_send = client.get() >= 0 && ::write(ready, &connected, 1U) == 1;
    char release{};
    const bool sent = ready_to_send && ::read(send_now, &release, 1U) == 1 && release == 'S' &&
                      write_packet(client.get(), packet);
    const bool replied =
        sent && unknown_response_matches(read_response(client.get()), request_id(std::byte{0x5CU}));
    return replied ? 0 : 1;
}

[[nodiscard]] auto concurrent_first_packet_attempt(privilege::BrokerStatusServer &server,
                                                   const privilege::BrokerSocketEndpoint &endpoint,
                                                   const privilege::Bytes &packet) -> bool {
    std::array<int, 2> ready{-1, -1};
    std::array<int, 2> send_now{-1, -1};
    if (::pipe2(ready.data(), O_CLOEXEC) != 0) {
        return false;
    }
    Descriptor ready_read{ready[0]};
    Descriptor ready_write{ready[1]};
    if (::pipe2(send_now.data(), O_CLOEXEC) != 0) {
        return false;
    }
    Descriptor send_read{send_now[0]};
    Descriptor send_write{send_now[1]};
    const int child = ::fork();
    if (child == 0) {
        ready_read.reset();
        send_write.reset();
        _exit(concurrent_sender_child(endpoint, packet, ready_write.get(), send_read.get()));
    }
    if (child < 0) {
        return false;
    }
    ready_write.reset();
    send_read.reset();
    char connected{};
    const char release{'S'};
    // Race the first send against accept. Waiting until the send completes misses
    // the credential-capture window that produced PID 0 before the listener fix.
    const bool released = ::read(ready_read.get(), &connected, 1U) == 1 && connected == 'C' &&
                          ::write(send_write.get(), &release, 1U) == 1;
    const bool accepted = released && server.accept_client_for(std::chrono::seconds{1}).has_value();
    const bool served = accepted && server.serve_request().has_value();
    if (!released || !accepted) {
        constexpr int linux_sigkill{9};
        (void)::syscall(SYS_kill, child, linux_sigkill);
    }
    int child_status{};
    const bool exited = ::waitpid(child, &child_status, 0) == child && child_status == 0;
    const bool cleared =
        !server.has_client() || (!server.serve_request().has_value() && !server.has_client());
    return released && accepted && served && exited && cleared;
}

[[nodiscard]] auto concurrent_first_packet_keeps_sender_identity() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "concurrent sender fixture creates")) {
        return false;
    }
    const auto packet = status_packet(std::byte{0x5CU});
    constexpr unsigned int attempts{64U};
    for (unsigned int attempt{}; attempt < attempts; ++attempt) {
        if (!concurrent_first_packet_attempt(**server, endpoint, packet)) {
            return check(false, "concurrent first packet retains the live sender identity");
        }
    }
    return check(true, "concurrent first packet retains the live sender identity");
}

[[nodiscard]] auto empty_probe_does_not_delay_next_client() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    Descriptor probe = connect_client(endpoint.path);
    if (!check(probe.get() >= 0, "empty probe connects") ||
        !check((*server)->accept_client().has_value(), "empty probe accepts")) {
        return false;
    }
    probe.reset();
    const auto start = std::chrono::steady_clock::now();
    const bool refused = !(*server)->serve_request().has_value();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    const Descriptor client = connect_client(endpoint.path);
    return check(refused && elapsed < std::chrono::milliseconds{500} && !(*server)->has_client(),
                 "closed probe is discarded without waiting") &&
           check(client.get() >= 0 && (*server)->accept_client().has_value(),
                 "next client is accepted") &&
           check(write_packet(client.get(), status_packet(std::byte{0x59})), "next client sends") &&
           check((*server)->serve_request().has_value(), "next client serves") &&
           check(unknown_response_matches(read_response(client.get()), request_id(std::byte{0x59})),
                 "next client gets canonical reply");
}

[[nodiscard]] auto clean_disconnect_is_discarded() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "clean-disconnect fixture creates")) {
        return false;
    }
    Descriptor clean = connect_client(endpoint.path);
    if (!check(clean.get() >= 0, "clean probe connects") ||
        !check((*server)->accept_client().has_value(), "clean probe accepts")) {
        return false;
    }
    const auto pending_close = (*server)->discard_clean_disconnect();
    if (!check(pending_close.has_value() && !pending_close->has_value() && (*server)->has_client(),
               "connected probe remains pending before it closes")) {
        return false;
    }
    clean.reset();
    const auto discarded = (*server)->discard_clean_disconnect();
    if (!check(discarded.has_value() && discarded->has_value(), "closed probe has a final state")) {
        return false;
    }
    return check(discarded->value_or(false) && !(*server)->has_client(),
                 "clean close is discarded");
}

[[nodiscard]] auto zero_packet_is_retained_by_clean_disconnect_probe() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "zero-packet fixture creates")) {
        return false;
    }
    const Descriptor empty = connect_client(endpoint.path);
    if (!check(empty.get() >= 0 && write_empty_packet(empty.get()), "zero-byte packet sends") ||
        !check((*server)->accept_client().has_value(), "zero-byte packet accepts")) {
        return false;
    }
    const auto zero_packet = (*server)->discard_clean_disconnect();
    return check(zero_packet.has_value() && zero_packet->has_value(),
                 "zero-byte packet has a final state") &&
           check(!zero_packet->value_or(true) && (*server)->has_client(),
                 "zero-byte packet is retained") &&
           check(!(*server)->serve_request().has_value() && !(*server)->has_client(),
                 "zero-byte packet follows normal refusal");
}

[[nodiscard]] auto malformed_packet_is_retained_by_clean_disconnect_probe() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "malformed-packet fixture creates")) {
        return false;
    }
    const Descriptor malformed = connect_client(endpoint.path);
    if (!check(malformed.get() >= 0 && write_packet(malformed.get(), bytes("malformed")),
               "malformed packet sends") ||
        !check((*server)->accept_client().has_value(), "malformed packet accepts")) {
        return false;
    }
    const auto malformed_packet = (*server)->discard_clean_disconnect();
    return check(malformed_packet.has_value() && malformed_packet->has_value(),
                 "malformed packet has a final state") &&
           check(!malformed_packet->value_or(true) && (*server)->has_client(),
                 "malformed packet is retained") &&
           check(!(*server)->serve_request().has_value() && !(*server)->has_client(),
                 "malformed packet follows normal refusal");
}

[[nodiscard]] auto valid_packet_is_retained_by_clean_disconnect_probe() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "valid-packet fixture creates")) {
        return false;
    }
    Descriptor valid = connect_client(endpoint.path);
    if (!check(valid.get() >= 0 && write_packet(valid.get(), status_packet(std::byte{0x5AU})),
               "valid packet sends") ||
        !check((*server)->accept_client().has_value(), "valid packet accepts")) {
        return false;
    }
    const auto valid_packet = (*server)->discard_clean_disconnect();
    if (!check(valid_packet.has_value() && valid_packet->has_value(),
               "valid packet has a final state") ||
        !check(!valid_packet->value_or(true) && (*server)->has_client(),
               "valid packet is retained") ||
        !check((*server)->serve_request().has_value(), "valid packet still serves") ||
        !check(unknown_response_matches(read_response(valid.get()), request_id(std::byte{0x5AU})),
               "valid packet keeps canonical reply")) {
        return false;
    }
    valid.reset();
    return check(!(*server)->serve_request().has_value() && !(*server)->has_client(),
                 "served packet close clears the peer");
}

[[nodiscard]] auto pending_peer_is_retained_until_close_or_packet() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "pending peer fixture creates")) {
        return false;
    }
    const Descriptor delayed = connect_client(endpoint.path);
    if (!check(delayed.get() >= 0 && (*server)->accept_client().has_value(),
               "delayed packet accepts")) {
        return false;
    }
    const auto pending_packet = (*server)->discard_clean_disconnect();
    if (!check(pending_packet.has_value() && !pending_packet->has_value() &&
                   (*server)->has_client(),
               "connected packet sender remains pending before it writes") ||
        !check(write_packet(delayed.get(), status_packet(std::byte{0x5BU})),
               "delayed packet sends")) {
        return false;
    }
    const auto ready_packet = (*server)->discard_clean_disconnect();
    return check(ready_packet.has_value() && ready_packet->has_value(),
                 "delayed packet has a final state") &&
           check(!ready_packet->value_or(true) && (*server)->has_client(),
                 "delayed packet remains retained after it writes") &&
           check((*server)->serve_request().has_value(), "delayed packet still serves") &&
           check(
               unknown_response_matches(read_response(delayed.get()), request_id(std::byte{0x5BU})),
               "delayed packet keeps canonical reply");
}

[[nodiscard]] auto bounded_accept_does_not_wait_for_an_absent_client() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "bounded accept fixture creates")) {
        return false;
    }
    const auto start = std::chrono::steady_clock::now();
    const auto direct_absent = (*server)->accept_client();
    const auto absent = (*server)->accept_client_for(std::chrono::milliseconds{20});
    const auto elapsed = std::chrono::steady_clock::now() - start;
    Descriptor closed = connect_client(endpoint.path);
    if (!check(closed.get() >= 0, "closed client fixture connects")) {
        return false;
    }
    closed.reset();
    const auto closed_start = std::chrono::steady_clock::now();
    const auto closed_result = (*server)->accept_client_for(std::chrono::milliseconds{20});
    const auto closed_elapsed = std::chrono::steady_clock::now() - closed_start;
    if (closed_result.has_value() && (*server)->serve_request().has_value()) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    return check(!direct_absent.has_value() &&
                     direct_absent.error() == privilege::Error::unavailable &&
                     !absent.has_value() && absent.error() == privilege::Error::unavailable &&
                     (closed_result.has_value() ||
                      closed_result.error() == privilege::Error::unavailable) &&
                     elapsed < std::chrono::milliseconds{500} &&
                     closed_elapsed < std::chrono::milliseconds{500} && !(*server)->has_client(),
                 "bounded accept returns when no client arrives") &&
           check(client.get() >= 0 &&
                     (*server)->accept_client_for(std::chrono::milliseconds{20}).has_value(),
                 "bounded accept receives a later client");
}

[[nodiscard]] auto unread_client_cannot_block_response() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    int receive_buffer{512};
    const privilege::Bytes packet = status_packet(std::byte{0x57});
    if (!check(client.get() >= 0 && !packet.empty(), "unread client fixture creates") ||
        ::setsockopt(client.get(), SOL_SOCKET, SO_RCVBUF, &receive_buffer,
                     sizeof(receive_buffer)) != 0 ||
        !(*server)->accept_client().has_value()) {
        return false;
    }
    for (unsigned int request_count{}; request_count != 8'192U; ++request_count) {
        if (!write_packet(client.get(), packet)) {
            return false;
        }
        if (!(*server)->serve_request().has_value()) {
            return check(!(*server)->has_client(),
                         "unread client disconnects instead of blocking send");
        }
    }
    return check(false, "unread client eventually exhausts response queue");
}

[[nodiscard]] auto maintenance_status_latches_admission_before_empty_cleanup() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!directory.valid() || !server.has_value()) {
        return false;
    }
    const auto initial = (*server)->maintenance_status_internal();
    const auto restart = (*server)->settle_for_lifecycle_internal(
        privilege::LifecycleSettlementOperation::prepare_restart);
    const auto after_restart = (*server)->maintenance_status_internal();
    if (!check(!restart.has_value() && !after_restart.admission_closed &&
                   !after_restart.scopes_closed,
               "restart without current authority refuses without changing runtime")) {
        return false;
    }
    const auto first = (*server)->quiesce_for_maintenance_internal();
    const auto second = (*server)->quiesce_for_maintenance_internal();
    const auto current = (*server)->maintenance_status_internal();
    return check(!initial.admission_closed && !initial.scopes_closed &&
                     initial.active_committed_jobs == 0U && first.has_value() &&
                     first->admission_closed && first->scopes_closed &&
                     first->active_committed_jobs == 0U && second.has_value() &&
                     current.admission_closed && current.scopes_closed &&
                     current.active_committed_jobs == 0U,
                 "maintenance closes admission before an idempotent empty cleanup");
}

[[nodiscard]] auto admission_handoff_failure_closes_without_regular_maintenance_transition()
    -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!directory.valid() || !server.has_value()) {
        return false;
    }
    const auto quiesced =
        privilege::BrokerStatusServerTestAccess::quiesce_after_admission_handoff_failure(**server);
    const auto status = (*server)->maintenance_status_internal();
    return check(quiesced.has_value() && quiesced->admission_closed && quiesced->scopes_closed &&
                     quiesced->active_committed_jobs == 0U && status.admission_closed &&
                     status.scopes_closed && status.active_committed_jobs == 0U,
                 "admission-handoff failure closes without regular maintenance transition");
}

[[nodiscard]] auto maintenance_status_wire_keeps_admission_open() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    auto endpoint = endpoint_for(directory);
    endpoint.owner = 0U;
    endpoint.group = 0U;
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        if (!enter_root_user_namespace()) {
            _exit(2);
        }
        const auto server = privilege::BrokerStatusServer::create(endpoint);
        const auto request =
            privilege::encode_maintenance_wire_request(privilege::MaintenanceWireOperation::status);
        const Descriptor client = connect_client(endpoint.path);
        if (!server.has_value() || !request.has_value() || client.get() < 0 ||
            !(*server)->accept_client().has_value() || !write_packet(client.get(), *request) ||
            !(*server)->serve_request().has_value()) {
            _exit(1);
        }
        const auto response = privilege::decode_maintenance_wire_response(
            read_response_for(client.get(), std::chrono::milliseconds{500}), {});
        const auto *const status = response.has_value()
                                       ? std::get_if<privilege::BrokerMaintenanceStatus>(&*response)
                                       : nullptr;
        const auto live = (*server)->maintenance_status_internal();
        _exit(status != nullptr && !status->admission_closed && !status->scopes_closed &&
                      !live.admission_closed && !live.scopes_closed
                  ? 0
                  : 1);
    }
    return check(wait_for_owned_child_for(child, std::chrono::seconds{2}),
                 "root status observes admission without closing it");
}

[[nodiscard]] auto maintenance_wire_refuses_nonroot_without_latching() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const auto request = privilege::encode_maintenance_wire_request();
    if (!directory.valid() || !server.has_value() || !request.has_value()) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    if (client.get() < 0 || !(*server)->accept_client().has_value() ||
        !write_packet(client.get(), *request) || !(*server)->serve_request().has_value()) {
        return false;
    }
    const auto response =
        privilege::decode_maintenance_wire_response(read_response(client.get()), {});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::MaintenanceWireRefusal>(&*response) : nullptr;
    const auto status = (*server)->maintenance_status_internal();
    return check(refusal != nullptr && refusal->error == privilege::Error::denied &&
                     !status.admission_closed && !status.scopes_closed &&
                     status.active_committed_jobs == 0U,
                 "a nonroot maintenance frame is denied without latching admission");
}

[[nodiscard]] auto lifecycle_settlement_wire_refuses_nonroot_without_latching() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    const auto request = privilege::encode_lifecycle_settlement_wire_request(
        privilege::LifecycleSettlementOperation::settle);
    if (!directory.valid() || !server.has_value() || !request.has_value()) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    if (client.get() < 0 || !(*server)->accept_client().has_value() ||
        !write_packet(client.get(), *request) || !(*server)->serve_request().has_value()) {
        return false;
    }
    const auto response =
        privilege::decode_lifecycle_settlement_wire_response(read_response(client.get()), {});
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::LifecycleSettlementWireRefusal>(&*response)
                             : nullptr;
    const auto status = (*server)->maintenance_status_internal();
    return check(refusal != nullptr &&
                     refusal->operation == privilege::LifecycleSettlementOperation::settle &&
                     refusal->error == privilege::Error::denied && !status.admission_closed &&
                     !status.scopes_closed && status.active_committed_jobs == 0U,
                 "a nonroot lifecycle settlement frame is denied without latching admission");
}

[[nodiscard]] auto closed_runtime_refuses_root_lifecycle_settlement_without_ledger() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    auto endpoint = endpoint_for(directory);
    endpoint.owner = 0U;
    endpoint.group = 0U;
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        if (!enter_root_user_namespace()) {
            _exit(2);
        }
        auto server = create_closed_runtime_fixture(endpoint);
        const auto request = privilege::encode_lifecycle_settlement_wire_request(
            privilege::LifecycleSettlementOperation::quiesce);
        const Descriptor client = connect_client(endpoint.path);
        const bool served = server.has_value() && request.has_value() && client.get() >= 0 &&
                            (*server)->accept_client().has_value() &&
                            write_packet(client.get(), *request) &&
                            (*server)->serve_request().has_value();
        const auto response =
            served ? privilege::decode_lifecycle_settlement_wire_response(
                         read_response_for(client.get(), std::chrono::milliseconds{500}), {})
                   : privilege::Result<privilege::LifecycleSettlementWireReply>{
                         std::unexpected{privilege::Error::unavailable}};
        const auto *const refusal =
            response.has_value()
                ? std::get_if<privilege::LifecycleSettlementWireRefusal>(&*response)
                : nullptr;
        _exit(refusal != nullptr &&
                      refusal->operation == privilege::LifecycleSettlementOperation::quiesce &&
                      refusal->error == privilege::Error::denied
                  ? 0
                  : 1);
    }
    return check(wait_for_owned_child_for(child, std::chrono::seconds{2}),
                 "closed runtime refuses root lifecycle settlement without a retained ledger");
}

[[nodiscard]] auto closed_runtime_starts_closed_and_refuses_public_frames() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = create_closed_runtime_fixture(endpoint);
    const auto maintenance = privilege::encode_maintenance_wire_request();
    const auto closed_status = privilege::encode_closed_status_wire_request();
    if (!check(directory.valid() && server.has_value() && maintenance.has_value() &&
                   closed_status.has_value(),
               "closed runtime fixture creates")) {
        return false;
    }
    const auto initial = (*server)->maintenance_status_internal();
    const auto serve_closed_frame =
        [&server, &endpoint](const privilege::Bytes &frame) -> privilege::Result<privilege::Bytes> {
        const Descriptor client = connect_client(endpoint.path);
        if (client.get() < 0 || frame.empty() || !write_packet(client.get(), frame) ||
            !(*server)->serve_fair_once(std::chrono::seconds{1}).has_value() ||
            !(*server)->serve_fair_once(std::chrono::seconds{1}).has_value()) {
            return std::unexpected{privilege::Error::unavailable};
        }
        const privilege::Bytes response =
            read_response_for(client.get(), std::chrono::milliseconds{500});
        return response.empty() ? privilege::Result<privilege::Bytes>{std::unexpected{
                                      privilege::Error::unavailable}}
                                : privilege::Result<privilege::Bytes>{response};
    };
    const auto status_response = serve_closed_frame(status_packet(std::byte{0x31}));
    const auto expected_status_refusal = privilege::encode_broker_error_response(
        privilege::BrokerOperation::status, privilege::Error::unsupported_operation);
    const auto requester_response = serve_closed_frame(requester_proof_packet());
    const auto target_response = serve_closed_frame(target_prepare_packet());
    const auto maintenance_response = serve_closed_frame(*maintenance);
    const auto closed_status_response = serve_closed_frame(*closed_status);
    const privilege::Bytes malformed_maintenance{
        std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'T'}, std::byte{1}, std::byte{0},
    };
    const auto malformed_response = serve_closed_frame(malformed_maintenance);
    const auto requester =
        requester_response.has_value()
            ? privilege::decode_requester_proof_wire_response(*requester_response, {})
            : privilege::Result<privilege::RequesterProofWireResponse>{
                  std::unexpected{requester_response.error()}};
    const privilege::TargetExchangePacketMetadata target_metadata{};
    const auto target =
        target_response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *target_response, target_metadata, privilege::TargetExchangeOperation::prepare)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{target_response.error()}};
    const auto maintenance_reply =
        maintenance_response.has_value()
            ? privilege::decode_maintenance_wire_response(*maintenance_response, {})
            : privilege::Result<privilege::MaintenanceWireReply>{
                  std::unexpected{maintenance_response.error()}};
    const auto malformed =
        malformed_response.has_value()
            ? privilege::decode_maintenance_wire_response(*malformed_response, {})
            : privilege::Result<privilege::MaintenanceWireReply>{
                  std::unexpected{malformed_response.error()}};
    const auto closed_reply =
        closed_status_response.has_value()
            ? privilege::decode_closed_status_wire_response(*closed_status_response, {})
            : privilege::Result<privilege::ClosedStatusWireReply>{
                  std::unexpected{closed_status_response.error()}};
    const auto *const requester_refusal =
        requester.has_value() ? std::get_if<privilege::RequesterProofWireRefusal>(&*requester)
                              : nullptr;
    const auto *const target_refusal =
        target.has_value() ? std::get_if<privilege::TargetExchangeWireRefusal>(&*target) : nullptr;
    const auto *const maintenance_refusal =
        maintenance_reply.has_value()
            ? std::get_if<privilege::MaintenanceWireRefusal>(&*maintenance_reply)
            : nullptr;
    const auto *const malformed_refusal =
        malformed.has_value() ? std::get_if<privilege::MaintenanceWireRefusal>(&*malformed)
                              : nullptr;
    const auto *const closed_refusal =
        closed_reply.has_value() ? std::get_if<privilege::ClosedStatusWireRefusal>(&*closed_reply)
                                 : nullptr;
    const auto final = (*server)->maintenance_status_internal();
    return check(status_response.has_value() && expected_status_refusal.has_value() &&
                     *status_response == *expected_status_refusal,
                 "closed runtime refuses unsigned status") &&
           check(requester_refusal != nullptr &&
                     requester_refusal->error == privilege::Error::unsupported_operation,
                 "closed runtime refuses requester proof") &&
           check(target_refusal != nullptr && target_refusal->error == privilege::Error::denied,
                 "closed runtime refuses target prepare") &&
           check(maintenance_refusal != nullptr &&
                     maintenance_refusal->error == privilege::Error::denied,
                 "closed runtime refuses nonroot maintenance") &&
           check(malformed_refusal != nullptr &&
                     malformed_refusal->error == privilege::Error::invalid_input,
                 "closed runtime refuses malformed maintenance") &&
           check(closed_refusal != nullptr && closed_refusal->error == privilege::Error::denied,
                 "closed runtime refuses nonroot closed-status proof") &&
           check(initial.admission_closed && !initial.scopes_closed &&
                     initial.active_committed_jobs == 0U && final.admission_closed &&
                     final.active_committed_jobs == 0U,
                 "closed runtime retains no active broker state");
}

[[nodiscard]] auto closed_runtime_allows_root_maintenance_in_user_namespace() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    auto endpoint = endpoint_for(directory);
    endpoint.owner = 0U;
    endpoint.group = 0U;
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        if (!enter_root_user_namespace()) {
            _exit(2);
        }
        auto server = create_closed_runtime_fixture(endpoint);
        const auto request = privilege::encode_maintenance_wire_request();
        const auto closed_status = privilege::encode_closed_status_wire_request();
        Descriptor client = connect_client(endpoint.path);
        const bool served = server.has_value() && request.has_value() && client.get() >= 0 &&
                            (*server)->accept_client().has_value() &&
                            write_packet(client.get(), *request) &&
                            (*server)->serve_request().has_value();
        const auto response =
            served ? privilege::decode_maintenance_wire_response(
                         read_response_for(client.get(), std::chrono::milliseconds{500}), {})
                   : privilege::Result<privilege::MaintenanceWireReply>{
                         std::unexpected{privilege::Error::unavailable}};
        const auto *const status = response.has_value()
                                       ? std::get_if<privilege::BrokerMaintenanceStatus>(&*response)
                                       : nullptr;
        client.reset();
        const auto released =
            server.has_value()
                ? (*server)->discard_clean_disconnect()
                : privilege::Result<std::optional<bool>>{std::unexpected{privilege::Error::denied}};
        const Descriptor status_client = connect_client(endpoint.path);
        const bool closed_served = released.has_value() && released->has_value() && **released &&
                                   server.has_value() && closed_status.has_value() &&
                                   status_client.get() >= 0 &&
                                   (*server)->accept_client().has_value() &&
                                   write_packet(status_client.get(), *closed_status) &&
                                   (*server)->serve_request().has_value();
        const auto closed_reply =
            closed_served
                ? privilege::decode_closed_status_wire_response(
                      read_response_for(status_client.get(), std::chrono::milliseconds{500}), {})
                : privilege::Result<privilege::ClosedStatusWireReply>{
                      std::unexpected{privilege::Error::unavailable}};
        _exit(status != nullptr && status->admission_closed && status->scopes_closed &&
                      status->active_committed_jobs == 0U && closed_reply.has_value() &&
                      std::holds_alternative<privilege::ClosedStatusWireProof>(*closed_reply)
                  ? 0
                  : 1);
    }
    return check(wait_for_owned_child_for(child, std::chrono::seconds{2}),
                 "closed runtime accepts root maintenance in its user namespace");
}

[[nodiscard]] auto closed_runtime_refuses_nonroot_admission_handoff() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = create_closed_runtime_fixture(endpoint);
    const auto handoff = privilege::encode_admission_handoff_wire_request();
    const Descriptor client = connect_client(endpoint.path);
    if (!directory.valid() || !server.has_value() || !handoff.has_value() || client.get() < 0 ||
        !write_packet(client.get(), *handoff) ||
        !(*server)->serve_fair_once(std::chrono::seconds{1}).has_value() ||
        !(*server)->serve_fair_once(std::chrono::seconds{1}).has_value()) {
        return false;
    }
    const privilege::Bytes response =
        read_response_for(client.get(), std::chrono::milliseconds{500});
    const auto reply = privilege::decode_admission_handoff_wire_response(response, {});
    const auto *const refusal =
        reply.has_value() ? std::get_if<privilege::AdmissionHandoffWireRefusal>(&*reply) : nullptr;
    return check(refusal != nullptr && refusal->error == privilege::Error::denied,
                 "closed runtime refuses nonroot admission handoff");
}

// This fails if a prepared replacement opens a second outcomes lock or allows normal startup
// pruning to discard the terminal record before the pending activation is acknowledged.
[[nodiscard]] auto prepared_closed_runtime_retains_the_original_outcomes_lock() -> bool {
    const TemporaryDirectory directory;
    const int child = ::fork();
    if (!directory.valid() || child < 0) {
        return false;
    }
    if (child == 0) {
        if (!enter_root_scope_fixture(directory.path()) ||
            ::mkdir("/var/lib/omarchy-privilege/outcomes", 0700U) != 0) {
            _exit(1);
        }
        std::ofstream const nobackup{"/var/lib/omarchy-privilege/outcomes/.nobackup"};
        const std::filesystem::path outcomes_path{"/var/lib/omarchy-privilege/outcomes"};
        const auto policy = closed_factory_policy(std::chrono::seconds{60}, 1U);
        const auto current_policy = closed_factory_policy(std::chrono::seconds{60}, 1U);
        const auto binding = closed_factory_binding();
        const auto id = request_id(std::byte{0x41});
        auto store = privilege::OutcomeStore::open(outcomes_path);
        if (!policy.has_value() || !current_policy.has_value() || !nobackup || !store.has_value() ||
            !(*store)->record_prepared(id).has_value() || !(*store)->cancel(id).has_value()) {
            _exit(1);
        }
        store->reset();
        privilege::BrokerRuntimePaths runtime_paths;
        runtime_paths.outcomes = outcomes_path;
        privilege::BrokerStatusServerTestAccess::install_closed_evidence({
            .prepared_verified = true,
            .current_policy = *current_policy,
            .witness = closed_factory_witness(binding),
            .witness_published = true,
        });
        const privilege::BrokerSocketEndpoint endpoint{
            .path = "/run/omarchy-privilege-broker/broker.sock",
            .owner = 0U,
            .group = 0U,
            .mode = 0660U,
        };
        auto server = privilege::BrokerStatusServer::create_closed(
            endpoint, *policy,
            privilege::BrokerStatusServerTestAccess::create_prepared(
                closed_factory_authority(binding), binding.authority_record_digest),
            std::move(runtime_paths));
        const auto competing_audit =
            privilege::OutcomeStore::open_audit_for_lifecycle(outcomes_path);
        const auto settled = server.has_value()
                                 ? (*server)->settle_for_lifecycle_internal(
                                       privilege::LifecycleSettlementOperation::quiesce)
                                 : privilege::Result<privilege::LifecycleSettlementStatus>{
                                       std::unexpected{server.error()}};
        const bool held = server.has_value() && !competing_audit.has_value() &&
                          competing_audit.error() == privilege::Error::unavailable &&
                          !settled.has_value() && settled.error() == privilege::Error::denied;
        server->reset();
        const auto audit = privilege::OutcomeStore::open_audit_for_lifecycle(outcomes_path);
        const auto preserved =
            audit.has_value()
                ? (*audit)->query(id)
                : privilege::Result<privilege::ExecutionResult>{std::unexpected{audit.error()}};
        _exit(held && audit.has_value() && preserved.has_value() &&
                      std::holds_alternative<privilege::NotStarted>(preserved->outcome)
                  ? 0
                  : 1);
    }
    return check(wait_for_owned_child_for(child, std::chrono::seconds{2}),
                 "prepared replacement retains terminal outcomes and its original OFD lock");
}

[[nodiscard]] auto closed_runtime_rejects_changed_prepared_or_root_evidence() -> bool {
    const privilege::ClosedRuntimeTestBinding binding{
        .profile = {.value = privilege::Bytes(64U, std::byte{0x11})},
        .generation = 7U,
        .boot = {.value = privilege::Bytes(32U, std::byte{0x22})},
        .authority_record_digest = privilege::Bytes(32U, std::byte{0x33}),
    };
    const privilege::CurrentPolicyWitness matching{
        .profile = binding.profile,
        .profile_epoch = binding.generation,
        .authority_instance_generation = binding.generation,
        .root_policy_generation = binding.generation,
        .boot = binding.boot,
        .root_policy_digest = privilege::Bytes(32U, std::byte{0x44}),
        .public_enrollment_digest = privilege::Bytes(32U, std::byte{0x55}),
        .authority_record_digest = binding.authority_record_digest,
    };
    auto changed_profile = matching;
    changed_profile.profile.value.front() ^= std::byte{0x01};
    auto changed_root_generation = matching;
    ++changed_root_generation.root_policy_generation;
    auto changed_boot = matching;
    changed_boot.boot.value.front() ^= std::byte{0x01};
    auto changed_prepared_record = matching;
    changed_prepared_record.authority_record_digest.front() ^= std::byte{0x01};
    const auto retained = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto current = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto changed_route = closed_factory_policy(std::chrono::seconds{59}, 1U);
    const auto changed_limit = closed_factory_policy(std::chrono::seconds{60}, 2U);
    const privilege::ClosedRuntimeTestBinding factory_binding{
        .profile = {.value = bytes("closed-profile")},
        .generation = 7U,
        .boot = {.value = bytes("closed-boot")},
        .authority_record_digest = privilege::Bytes(32U, std::byte{0x66}),
    };
    const privilege::CurrentPolicyWitness factory_witness{
        .profile = factory_binding.profile,
        .profile_epoch = factory_binding.generation,
        .authority_instance_generation = factory_binding.generation,
        .root_policy_generation = factory_binding.generation,
        .boot = factory_binding.boot,
        .root_policy_digest = privilege::Bytes(32U, std::byte{0x77}),
        .public_enrollment_digest = privilege::Bytes(32U, std::byte{0x88}),
        .authority_record_digest = factory_binding.authority_record_digest,
    };
    const auto factory_retained = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto factory_current = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto actual_factory =
        [&factory_binding](const privilege::BrokerSocketEndpoint &factory_endpoint,
                           privilege::RootPolicy factory_retained,
                           privilege::RootPolicy factory_current,
                           privilege::CurrentPolicyWitness factory_witness,
                           const bool prepared_verified, const bool witness_published)
        -> privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>> {
        privilege::BrokerStatusServerTestAccess::install_closed_evidence({
            .prepared_verified = prepared_verified,
            .current_policy = std::move(factory_current),
            .witness = std::move(factory_witness),
            .witness_published = witness_published,
        });
        return privilege::BrokerStatusServer::create_closed(
            factory_endpoint, std::move(factory_retained),
            privilege::BrokerStatusServerTestAccess::create_prepared(
                closed_factory_authority(factory_binding),
                factory_binding.authority_record_digest));
    };
    const auto factory_server =
        factory_retained.has_value() && factory_current.has_value() && directory.valid()
            ? actual_factory(endpoint, *factory_retained, *factory_current, factory_witness, true,
                             true)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::unavailable}};
    const TemporaryDirectory root_mismatch_directory;
    const auto root_mismatch_retained = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto root_mismatch_current = closed_factory_policy(std::chrono::seconds{59}, 1U);
    const auto root_mismatch =
        root_mismatch_retained.has_value() && root_mismatch_current.has_value() &&
                root_mismatch_directory.valid()
            ? actual_factory(endpoint_for(root_mismatch_directory), *root_mismatch_retained,
                             *root_mismatch_current, factory_witness, true, true)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::unavailable}};
    const TemporaryDirectory authority_mismatch_directory;
    const auto authority_mismatch_retained = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto authority_mismatch_current = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto authority_mismatch =
        authority_mismatch_retained.has_value() && authority_mismatch_current.has_value() &&
                authority_mismatch_directory.valid()
            ? actual_factory(endpoint_for(authority_mismatch_directory),
                             *authority_mismatch_retained, *authority_mismatch_current,
                             factory_witness, false, true)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::unavailable}};
    auto witness_mismatch = factory_witness;
    witness_mismatch.boot.value.front() ^= std::byte{0x01};
    const TemporaryDirectory witness_mismatch_directory;
    const auto witness_mismatch_retained = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto witness_mismatch_current = closed_factory_policy(std::chrono::seconds{60}, 1U);
    const auto witness_rejected =
        witness_mismatch_retained.has_value() && witness_mismatch_current.has_value() &&
                witness_mismatch_directory.valid()
            ? actual_factory(endpoint_for(witness_mismatch_directory), *witness_mismatch_retained,
                             *witness_mismatch_current, std::move(witness_mismatch), true, true)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::unavailable}};
    return check(retained.has_value() && current.has_value() && changed_route.has_value() &&
                     changed_limit.has_value() &&
                     privilege::BrokerStatusServerTestAccess::closed_runtime_binding_matches(
                         binding, matching) &&
                     !privilege::BrokerStatusServerTestAccess::closed_runtime_binding_matches(
                         binding, changed_profile) &&
                     !privilege::BrokerStatusServerTestAccess::closed_runtime_binding_matches(
                         binding, changed_root_generation) &&
                     !privilege::BrokerStatusServerTestAccess::closed_runtime_binding_matches(
                         binding, changed_boot) &&
                     !privilege::BrokerStatusServerTestAccess::closed_runtime_binding_matches(
                         binding, changed_prepared_record),
                 "closed runtime rejects changed prepared and root evidence without "
                 "hardware") &&
           check(privilege::BrokerStatusServerTestAccess::closed_runtime_factory_evidence_matches(
                     *retained, *current, factory_binding, factory_witness) &&
                     !privilege::BrokerStatusServerTestAccess::
                         closed_runtime_factory_evidence_matches(
                             *retained, *changed_route, factory_binding, factory_witness) &&
                     !privilege::BrokerStatusServerTestAccess::
                         closed_runtime_factory_evidence_matches(*retained, *changed_limit,
                                                                 factory_binding, factory_witness),
                 "closed factory rejects same-generation route and limit replacement") &&
           check(factory_server.has_value(),
                 "closed factory accepts harness-supplied verified maintenance evidence") &&
           check(!root_mismatch.has_value() && !authority_mismatch.has_value() &&
                     !witness_rejected.has_value(),
                 "closed factory rejects mismatched root, authority, and witness evidence");
}

[[nodiscard]] auto reviewed_profile_mapping_allows_only_the_exact_program() -> bool {
    const privilege::ProfileManifest manifest{
        .id = {.value = privilege::Bytes(64U, std::byte{0x11})},
        .source_directories = {std::filesystem::path{"/etc/polkit-1/actions"}},
        .compiled_action_directory = "/usr/share/polkit-1/actions",
        .compiled_rules_directory = "/usr/share/polkit-1/rules.d",
        .source_build_path = "/usr/lib/polkit-1/polkitd",
        .image_path = "/var/lib/omarchy-privilege/policy/profile.squashfs",
        .enrollment_path = "/var/lib/omarchy-privilege/policy/policy.enrollment",
        .review_evidence_path = "/var/lib/omarchy-privilege/policy/policy.review",
        .source_tree_digest = privilege::Bytes{std::byte{0x33}},
        .image_digest = privilege::Bytes{std::byte{0x44}},
        .verity_digest = privilege::Bytes{std::byte{0x55}},
        .reviewed_non_retention_evidence = privilege::Bytes{std::byte{0x66}},
        .mappings =
            {
                {
                    .executable_path = "/usr/bin/true",
                    .action_id = "org.freedesktop.policykit.exec",
                    .argv1 = "/usr/bin/true",
                    .reviewed = true,
                },
            },
        .capture_epoch = 7U,
        .capture_boot_identity = {.value = privilege::Bytes(32U, std::byte{0x22})},
    };
    const privilege::AuthorityInstance authority{
        .profile = manifest.id,
        .broker_boot_identity = manifest.capture_boot_identity,
        .policy_generation = manifest.capture_epoch,
        .authority_process = {.uid = 0U, .pid = 1, .start_identity = 1U},
        .mount_namespace = 1U,
        .system_bus_owner = privilege::Bytes{std::byte{0x77}},
        .policy_snapshot_digest = privilege::Bytes{std::byte{0x88}},
        .policy_snapshot_verity_digest = privilege::Bytes{std::byte{0x99}},
        .policy_snapshot_device = 1U,
        .policy_snapshot_inode = 1U,
    };
    const privilege::Invocation reviewed{
        .argv = {bytes("/usr/bin/true")},
        .executable =
            {
                .path = bytes("/usr/bin/true"),
                .file_identity = privilege::Bytes{std::byte{0xaa}},
            },
        .working_directory = bytes("/"),
        .environment_policy = {.digest = privilege::Bytes{std::byte{0xbb}}},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = privilege::Bytes{std::byte{0xcc}}},
                .uid = 0U,
            },
    };
    privilege::Invocation unreviewed = reviewed;
    unreviewed.argv.front() = bytes("/usr/bin/id");
    unreviewed.executable.path = bytes("/usr/bin/id");

    const auto allowed = privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
        manifest, authority, reviewed);
    const auto denied = privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
        manifest, authority, unreviewed);

    auto custom_action = manifest;
    custom_action.mappings.front().action_id = "org.omarchy.privilege.custom";
    const auto custom_denied =
        privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
            custom_action, authority, reviewed);

    auto ambiguous = manifest;
    ambiguous.mappings.push_back(ambiguous.mappings.front());
    const auto ambiguous_denied =
        privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
            ambiguous, authority, reviewed);

    auto wrong_boot = authority;
    wrong_boot.broker_boot_identity.value.front() ^= std::byte{0x01};
    const auto boot_binding_denied =
        privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
            manifest, wrong_boot, reviewed);
    auto wrong_profile = authority;
    wrong_profile.profile.value.front() ^= std::byte{0x01};
    const auto profile_binding_denied =
        privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
            manifest, wrong_profile, reviewed);
    auto wrong_generation = authority;
    ++wrong_generation.policy_generation;
    const auto generation_binding_denied =
        privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(
            manifest, wrong_generation, reviewed);
    auto empty = manifest;
    empty.mappings.clear();
    const auto empty_denied =
        privilege::BrokerStatusServerTestAccess::reviewed_invocation_is_eligible(empty, authority,
                                                                                 reviewed);
    return check(allowed.has_value() && *allowed && denied.has_value() && !*denied &&
                     custom_denied.has_value() && !*custom_denied && ambiguous_denied.has_value() &&
                     !*ambiguous_denied && boot_binding_denied.has_value() &&
                     !*boot_binding_denied && profile_binding_denied.has_value() &&
                     !*profile_binding_denied && generation_binding_denied.has_value() &&
                     !*generation_binding_denied && empty_denied.has_value() && !*empty_denied,
                 "a captured reviewed profile admits only its exact generic "
                 "execution mapping");
}

[[nodiscard]] auto witness_policies_differ_on_seat_key_choice() -> bool {
    const auto off = closed_factory_policy(std::chrono::seconds{60}, 1U, false);
    const auto off_again = closed_factory_policy(std::chrono::seconds{60}, 1U, false);
    const auto on = closed_factory_policy(std::chrono::seconds{60}, 1U, true);
    return check(off.has_value() && off_again.has_value() && on.has_value(),
                 "seat key choice policies build") &&
           check(privilege::detail::same_root_policy_for_testing(*off, *off_again),
                 "identical witness policies match") &&
           check(!privilege::detail::same_root_policy_for_testing(*off, *on),
                 "witness policies differing only in seat_key_choice do not match");
}

[[nodiscard]] auto key_0406() -> privilege::HardwareKeyFingerprint {
    return {.value = bytes("SHA256:fixture-0406")};
}

[[nodiscard]] auto key_0407() -> privilege::HardwareKeyFingerprint {
    return {.value = bytes("SHA256:fixture-0407")};
}

// One route whose default key is 0407, listing the given keys, with the flag as given.
[[nodiscard]] auto key_choice_policy(std::vector<privilege::HardwareKeyFingerprint> allowed_keys,
                                     const bool seat_key_choice)
    -> privilege::Result<privilege::RootPolicy> {
    privilege::Route route{
        .id = {.value = filled<16U>(1U)},
        .profile = {.value = bytes("closed-profile")},
        .requester = {.pinned_key = bytes("closed-requester")},
        .target = {.pinned_key = bytes("closed-target")},
        .seat = {.pinned_key = bytes("closed-seat")},
        .selected_key = key_0407(),
        .policy_generation = 7U,
        .remaining_lifetime = std::chrono::seconds{60},
    };
    const privilege::BrokerLimits limits;
    return privilege::RootPolicy::create({
        .boot_identity = {.value = bytes("closed-boot")},
        .profile = {.value = bytes("closed-profile")},
        .policy_generation = 7U,
        .limits = limits,
        .routes =
            {
                {
                    .route = std::move(route),
                    .requester_broker = broker_identity(1U),
                    .target_broker = broker_identity(33U),
                    .seat_broker = broker_identity(65U),
                    .allowed_keys = std::move(allowed_keys),
                    .caller_uids = {1'000U},
                    .administrator_uids = {1'000U},
                    .seat_key_choice = seat_key_choice,
                },
            },
        .displayed_keys = {},
    });
}

// The challenge a target retained for a job: v4 lists the keys, v2 fixes the one key.
[[nodiscard]] auto retained_challenge(std::vector<privilege::HardwareKeyFingerprint> allowed_keys,
                                      const privilege::HardwareKeyFingerprint &selected)
    -> privilege::ChallengeV2 {
    privilege::ChallengeV2 challenge{};
    challenge.route_id = {.value = filled<16U>(1U)};
    if (allowed_keys.empty()) {
        challenge.protocol_version = 2U;
        challenge.purpose = privilege::SignedPurpose::challenge_v2;
        challenge.selected_key = selected;
        return challenge;
    }
    challenge.protocol_version = 4U;
    challenge.purpose = privilege::SignedPurpose::challenge_v4;
    challenge.hint_key = selected;
    challenge.allowed_keys = std::move(allowed_keys);
    return challenge;
}

[[nodiscard]] auto approval_key_allowed_refuses_key_missing_from_current_policy() -> bool {
    const auto current = key_choice_policy({key_0407()}, true);
    const auto *const enrollment =
        current.has_value() ? current->find_route({.value = filled<16U>(1U)}) : nullptr;
    if (!check(enrollment != nullptr, "current single-key policy builds")) {
        return false;
    }
    const auto challenge = retained_challenge({key_0406(), key_0407()}, key_0407());
    return check(!privilege::approval_key_allowed(*enrollment, challenge, key_0406()),
                 "a listed key removed from current policy is not allowed at approval") &&
           check(privilege::approval_key_allowed(*enrollment, challenge, key_0407()),
                 "a listed key still in current policy is allowed at approval");
}

[[nodiscard]] auto approval_key_allowed_requires_both_lists_and_the_flag() -> bool {
    const auto both = key_choice_policy({key_0406(), key_0407()}, true);
    const auto unflagged = key_choice_policy({key_0406(), key_0407()}, false);
    const auto *const flagged_route =
        both.has_value() ? both->find_route({.value = filled<16U>(1U)}) : nullptr;
    const auto *const unflagged_route =
        unflagged.has_value() ? unflagged->find_route({.value = filled<16U>(1U)}) : nullptr;
    if (!check(flagged_route != nullptr && unflagged_route != nullptr, "two-key policies build")) {
        return false;
    }
    const privilege::HardwareKeyFingerprint outsider{.value = bytes("SHA256:fixture-0408")};
    const privilege::HardwareKeyFingerprint empty_key{};
    const auto narrowed = retained_challenge({key_0407()}, key_0407());
    const auto listed = retained_challenge({key_0406(), key_0407()}, key_0407());
    const auto v2 = retained_challenge({}, key_0407());
    return check(!privilege::approval_key_allowed(*flagged_route, narrowed, key_0406()),
                 "a current key the retained challenge did not list is not allowed") &&
           check(!privilege::approval_key_allowed(*flagged_route, listed, outsider),
                 "a key in neither list is not allowed") &&
           check(!privilege::approval_key_allowed(*flagged_route, listed, empty_key),
                 "an empty used key is not allowed") &&
           check(!privilege::approval_key_allowed(*unflagged_route, listed, key_0406()),
                 "a v4 receipt is not allowed once current policy lowers the flag") &&
           check(privilege::approval_key_allowed(*flagged_route, v2, key_0407()),
                 "v2 allows the challenge key that current policy lists") &&
           check(privilege::approval_key_allowed(*unflagged_route, v2, key_0407()),
                 "v2 needs no flag");
}

[[nodiscard]] auto approval_key_allowed_keeps_the_v2_rule() -> bool {
    // The v2 rule checks only that the challenge's fixed key is still enrolled. It never reads the
    // used key: the verifier then holds the approval to exactly that key.
    const auto current = key_choice_policy({key_0407()}, false);
    const auto *const enrollment =
        current.has_value() ? current->find_route({.value = filled<16U>(1U)}) : nullptr;
    if (!check(enrollment != nullptr, "v2 policy with only the default key builds")) {
        return false;
    }
    const auto removed = retained_challenge({}, key_0406());
    const auto kept = retained_challenge({}, key_0407());
    return check(!privilege::approval_key_allowed(*enrollment, removed, key_0406()),
                 "v2 challenge key removed from current policy is not allowed") &&
           check(privilege::approval_key_allowed(*enrollment, kept, key_0407()),
                 "v2 challenge key in current policy is allowed") &&
           check(privilege::approval_key_allowed(*enrollment, kept, key_0406()),
                 "v2 rule reads the challenge key, not the used key");
}

[[nodiscard]] auto policy_without_0406_is_unequal_to_the_retained_policy() -> bool {
    // Pure part only. approve_target first reloads the root policy file and compares it with the
    // retained policy through root_policies_equal (has_current_policy_and_authority, stage
    // authority_before_verify). This shows a policy with 0406 removed does not compare equal. No
    // test here drives approve_target itself; that needs a root lab case.
    const auto retained = key_choice_policy({key_0406(), key_0407()}, true);
    const auto rewritten = key_choice_policy({key_0407()}, true);
    const auto reread = key_choice_policy({key_0406(), key_0407()}, true);
    return check(retained.has_value() && rewritten.has_value() && reread.has_value(),
                 "retained and rewritten policies build") &&
           check(privilege::root_policies_equal(*retained, *reread),
                 "an unchanged policy file still compares equal") &&
           check(!privilege::root_policies_equal(*retained, *rewritten),
                 "a policy file with 0406 removed refuses at the authority stage");
}

[[nodiscard]] auto lowered_flag_policy_is_unequal_and_its_key_choice_is_v2() -> bool {
    const auto retained = key_choice_policy({key_0406(), key_0407()}, true);
    const auto lowered = key_choice_policy({key_0406(), key_0407()}, false);
    const auto *const lowered_route =
        lowered.has_value() ? lowered->find_route({.value = filled<16U>(1U)}) : nullptr;
    if (!check(retained.has_value() && lowered_route != nullptr,
               "flagged and lowered policies build")) {
        return false;
    }
    // Pure part only. A lowered flag makes the policies unequal, which approve_target refuses at
    // the authority stage; the NotStarted settlement by tick's drift quiesce is not driven here.
    const bool refused = !privilege::root_policies_equal(*retained, *lowered);
    // A broker built from the lowered policy prepares a v2 challenge for the same lease.
    const auto choice = privilege::onward_key_choice(*lowered_route, key_0407(),
                                                     privilege::LeaseKeyScope::route_set);
    return check(refused, "lowering the flag with a pending v4 job refuses its approval") &&
           check(choice.has_value() && choice->allowed.empty() &&
                     choice->hint.value == key_0407().value,
                 "a broker built from the lowered policy prepares v2");
}

[[nodiscard]] auto approval_key_allowed_accepts_touch_without_the_flag() -> bool {
    const auto unflagged = key_choice_policy({key_0406(), key_0407()}, false);
    const auto narrowed = key_choice_policy({key_0407()}, false);
    const auto *const route =
        unflagged.has_value() ? unflagged->find_route({.value = filled<16U>(1U)}) : nullptr;
    const auto *const only_0407 =
        narrowed.has_value() ? narrowed->find_route({.value = filled<16U>(1U)}) : nullptr;
    if (!check(route != nullptr && only_0407 != nullptr, "touch-mode policies build")) {
        return false;
    }
    const auto listed = retained_challenge({key_0406(), key_0407()}, key_0407());
    const privilege::HardwareKeyFingerprint outsider{.value = bytes("SHA256:fixture-0408")};
    const privilege::HardwareKeyFingerprint empty_key{};
    return check(privilege::approval_key_allowed(*route, listed, key_0406(),
                                                 privilege::ApprovalVerification::touch),
                 "touch mode allows a key on the retained challenge and the current route") &&
           check(privilege::approval_key_allowed(*route, listed, key_0407(),
                                                 privilege::ApprovalVerification::touch),
                 "touch mode allows the other listed key") &&
           check(!privilege::approval_key_allowed(*route, listed, outsider,
                                                  privilege::ApprovalVerification::touch),
                 "touch mode refuses a key on neither list") &&
           check(!privilege::approval_key_allowed(*route, listed, empty_key,
                                                  privilege::ApprovalVerification::touch),
                 "touch mode refuses an empty used key") &&
           check(!privilege::approval_key_allowed(*only_0407, listed, key_0406(),
                                                  privilege::ApprovalVerification::touch),
                 "touch mode refuses a key the current route dropped") &&
           check(!privilege::approval_key_allowed(*route, listed, key_0406(),
                                                  privilege::ApprovalVerification::pin),
                 "pin mode still refuses an unflagged v4 receipt");
}

[[nodiscard]] auto v4_approval_key_checks() -> bool {
    const bool missing = approval_key_allowed_refuses_key_missing_from_current_policy();
    const bool lists = approval_key_allowed_requires_both_lists_and_the_flag();
    const bool v2 = approval_key_allowed_keeps_the_v2_rule();
    const bool touch = approval_key_allowed_accepts_touch_without_the_flag();
    const bool authority = policy_without_0406_is_unequal_to_the_retained_policy();
    return lowered_flag_policy_is_unequal_and_its_key_choice_is_v2() && missing && lists && v2 &&
           touch && authority;
}

} // namespace

auto main() -> int {
    const bool passed =
        server_accepts_two_status_messages() && fair_server_services_two_parked_clients() &&
        fair_server_evicts_idle_unregistered_clients() &&
        held_pila_requires_only_an_acknowledgement() && held_pila_expires_after_one_second() &&
        released_controller_lookup_requires_one_live_exact_f() &&
        detached_status_wire_refuses_without_root_runtime() &&
        enabled_status_runtime_signs_and_binds_the_captured_peer() &&
        unsupported_operation_is_closed() && transferred_descriptor_is_closed() &&
        onward_prepare_is_closed_without_route_runtime() &&
        target_exchange_refuses_without_root_services_and_closes_on_loss() &&
        target_exchange_rejects_malformed_unknown_and_descriptor_frames() &&
        target_authentication_turn_is_typed_refusal_without_a_prepared_job() &&
        scoped_relay_is_typed_refusal_without_route_runtime() &&
        queue_command_is_typed_refusal_without_route_runtime() &&
        unregistered_pifm_is_denied_on_the_real_broker_socket() &&
        parent_cancellation_closes_retained_relay_transport() &&
        queued_command_read_is_typed_refusal_without_route_runtime() &&
        queued_command_cancel_is_typed_refusal_without_route_runtime() &&
        queued_command_query_is_typed_refusal_without_route_runtime() &&
        origin_relay_is_typed_refusal_without_route_runtime() &&
        direct_queued_bind_is_typed_refusal_without_route_runtime() &&
        requester_proof_refuses_without_requester_runtime() &&
        requester_proof_rejects_malformed_and_descriptor_packets() &&
        requester_status_proof_refuses_without_requester_runtime() &&
        requester_status_proof_rejects_malformed_and_descriptor_packets() &&
        scoped_relay_requires_exactly_two_descriptors() && truncated_packet_is_closed() &&
        absent_capture_is_refused() && forged_credentials_are_rejected_by_kernel() &&
        preexisting_target_is_refused() && writable_socket_parent_is_refused() &&
        bound_socket_is_removed_for_restart() && post_bind_failure_removes_socket() &&
        owned_listener_witness_prevents_self_probe_backlog() &&
        silent_client_cannot_block_next_accept() && delayed_first_packet_is_served() &&
        concurrent_first_packet_keeps_sender_identity() &&
        empty_probe_does_not_delay_next_client() && clean_disconnect_is_discarded() &&
        zero_packet_is_retained_by_clean_disconnect_probe() &&
        malformed_packet_is_retained_by_clean_disconnect_probe() &&
        valid_packet_is_retained_by_clean_disconnect_probe() &&
        pending_peer_is_retained_until_close_or_packet() &&
        bounded_accept_does_not_wait_for_an_absent_client() &&
        unread_client_cannot_block_response() &&
        maintenance_status_latches_admission_before_empty_cleanup() &&
        admission_handoff_failure_closes_without_regular_maintenance_transition() &&
        maintenance_status_wire_keeps_admission_open() &&
        maintenance_wire_refuses_nonroot_without_latching() &&
        lifecycle_settlement_wire_refuses_nonroot_without_latching() &&
        closed_runtime_starts_closed_and_refuses_public_frames() &&
        closed_runtime_allows_root_maintenance_in_user_namespace() &&
        closed_runtime_refuses_root_lifecycle_settlement_without_ledger() &&
        closed_runtime_refuses_nonroot_admission_handoff() &&
        prepared_closed_runtime_retains_the_original_outcomes_lock() &&
        closed_runtime_rejects_changed_prepared_or_root_evidence() &&
        reviewed_profile_mapping_allows_only_the_exact_program() &&
        witness_policies_differ_on_seat_key_choice() && v4_approval_key_checks();
    return passed ? 0 : 1;
}
