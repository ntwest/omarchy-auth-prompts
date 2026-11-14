#include "seat_challenge_verifier.hpp"

#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_observation_signer.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto identifier(const std::byte value) -> std::array<std::byte, 16> {
    std::array<std::byte, 16> result{};
    result.front() = value;
    return result;
}

[[nodiscard]] auto nonce(const std::byte value) -> privilege::Nonce {
    privilege::Nonce result{};
    result.value.front() = value;
    return result;
}

[[nodiscard]] auto key(const std::byte value) -> privilege::MachineIdentity {
    privilege::Bytes result;
    result.reserve(51U);
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{11}});
    constexpr std::string_view algorithm{"ssh-ed25519"};
    for (const char character : algorithm) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{32}});
    result.insert(result.end(), 32U, value);
    return {.pinned_key = std::move(result)};
}

[[nodiscard]] auto route_label(const std::string_view value) -> privilege::MachineIdentity {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return {.pinned_key = std::move(result)};
}

[[nodiscard]] auto configuration() -> privilege::SeatChallengeVerifierConfiguration {
    return {
        .target_broker = key(std::byte{1}),
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{15})},
        .seat_broker = key(std::byte{2}),
        .route_target = route_label("target-host"),
        .route_seat = route_label("seat-host"),
        .route_id = {.value = identifier(std::byte{3})},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
    };
}

[[nodiscard]] auto signed_challenge() -> privilege::ChallengeV2 {
    return {
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = {.value = identifier(std::byte{5})},
        .target_nonce = nonce(std::byte{6}),
        .broker_boot_identity = configuration().target_boot_identity,
        .policy_generation = 1U,
        .route_id = configuration().route_id,
        .approval_deadline = std::chrono::seconds{10},
        .requester = route_label("requester-host"),
        .target = configuration().route_target,
        .seat = configuration().route_seat,
        .attested_original_caller = {.uid = 1000U, .pid = 1, .start_identity = 1U},
        .execution_uid = 0U,
        .selected_key = {.value = privilege::Bytes{std::byte{9}}},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = privilege::Bytes{std::byte{10}}},
        .origin_proof_binding = {.value = privilege::Bytes(32U, std::byte{11})},
        .invocation =
            {
                .argv = {privilege::Bytes{std::byte{'t'}}},
                .executable =
                    {
                        .path = privilege::Bytes{std::byte{'/'}, std::byte{'t'}},
                        .file_identity = privilege::Bytes{std::byte{'i'}},
                    },
                .working_directory = privilege::Bytes{std::byte{'/'}},
                .environment_policy = {.digest = privilege::Bytes{std::byte{'e'}}},
                .output_recipient = {.machine = route_label("requester-host"), .uid = 1000U},
            },
    };
}

class FixtureRecordVerifier final : public privilege::TargetChallengeRecordVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::MachineIdentity &identity,
                              const privilege::ByteView record,
                              const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++calls;
        last_identity = identity;
        last_record.assign(record.begin(), record.end());
        last_signature.assign(signature.begin(), signature.end());
        return accept ? privilege::Result<void>{}
                      : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    mutable unsigned int calls{};
    mutable privilege::MachineIdentity last_identity{};
    mutable privilege::Bytes last_record;
    mutable privilege::Bytes last_signature;
    bool accept{true};
};

[[nodiscard]] auto request(const privilege::Bytes &record)
    -> privilege::SeatObservationSigningRequest {
    return {
        .challenge =
            {
                .context =
                    {
                        .request_id = {.value = identifier(std::byte{5})},
                        .route_id = {.value = identifier(std::byte{3})},
                        .target_preflight_nonce = nonce(std::byte{6}),
                        .seat_broker = key(std::byte{2}),
                        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
                    },
                .freshness_nonce = nonce(std::byte{13}),
                .sequence = 1U,
            },
        .target_broker = key(std::byte{1}),
        .target_challenge_record = record,
        .target_challenge_signature = privilege::Bytes{std::byte{14}},
    };
}

auto test_derives_context_from_verified_target_challenge() -> bool {
    const auto record = privilege::encode_challenge_v2(signed_challenge());
    if (!check(record.has_value(), "fixture challenge encodes")) {
        return false;
    }
    auto verifier = std::make_unique<FixtureRecordVerifier>();
    const FixtureRecordVerifier *const raw = verifier.get();
    const auto adapter = privilege::RootSeatObservationChallengeVerifier::create_for_testing(
        configuration(), std::move(verifier));
    if (!check(adapter.has_value(), "fixture adapter constructs")) {
        return false;
    }
    const auto verified = (*adapter)->verify(request(*record));
    return check(verified.has_value(), "valid signed challenge is accepted") &&
           check(raw->calls == 1U, "helper verifier is called once") &&
           check(raw->last_identity.pinned_key == key(std::byte{1}).pinned_key,
                 "target key is selected from root configuration") &&
           check(raw->last_record == *record, "exact signed record is verified") &&
           check(verified->challenge.context.request_id.value == identifier(std::byte{5}),
                 "request id is derived from signed record") &&
           check(verified->challenge.context.target_preflight_nonce.value ==
                     nonce(std::byte{6}).value,
                 "target nonce is derived from signed record") &&
           check(verified->challenge.context.seat_boot_identity.value ==
                     configuration().seat_boot_identity.value,
                 "seat boot identity is root configuration") &&
           check(verified->challenge.freshness_nonce.value == nonce(std::byte{13}).value &&
                     verified->challenge.sequence == 1U,
                 "target session freshness remains structurally validated relay "
                 "data");
}

auto test_boot_preflight_derives_only_verified_challenge_bindings() -> bool {
    const auto record = privilege::encode_challenge_v2(signed_challenge());
    if (!record.has_value()) {
        return false;
    }
    auto verifier = std::make_unique<FixtureRecordVerifier>();
    FixtureRecordVerifier *const raw = verifier.get();
    const auto adapter = privilege::RootSeatObservationChallengeVerifier::create_for_testing(
        configuration(), std::move(verifier));
    if (!adapter.has_value()) {
        return false;
    }
    const privilege::Bytes signature{std::byte{14}};
    const auto proof = (*adapter)->verify_boot_proof_challenge(*record, signature);
    if (!check(proof.has_value(), "signed target challenge admits boot preflight")) {
        return false;
    }
    auto wrong_route = signed_challenge();
    wrong_route.seat = route_label("other-seat-host");
    const auto wrong_record = privilege::encode_challenge_v2(wrong_route);
    if (!wrong_record.has_value()) {
        return false;
    }
    const auto rejected_route = (*adapter)->verify_boot_proof_challenge(*wrong_record, signature);
    auto wrong_boot = signed_challenge();
    wrong_boot.broker_boot_identity.value.front() ^= std::byte{1};
    const auto wrong_boot_record = privilege::encode_challenge_v2(wrong_boot);
    if (!wrong_boot_record.has_value()) {
        return false;
    }
    const auto rejected_boot =
        (*adapter)->verify_boot_proof_challenge(*wrong_boot_record, signature);
    raw->accept = false;
    const auto rejected_signature = (*adapter)->verify_boot_proof_challenge(*record, signature);
    return check(raw->last_identity.pinned_key == configuration().target_broker.pinned_key,
                 "boot preflight verifies with pinned target broker") &&
           check(proof->request_id.value == signed_challenge().request_id.value &&
                     proof->route_id.value == configuration().route_id.value &&
                     proof->target_preflight_nonce.value == signed_challenge().target_nonce.value &&
                     proof->target_broker.pinned_key == configuration().target_broker.pinned_key &&
                     proof->target_route.pinned_key == configuration().route_target.pinned_key &&
                     proof->seat_broker.pinned_key == configuration().seat_broker.pinned_key &&
                     proof->seat_route.pinned_key == configuration().route_seat.pinned_key &&
                     proof->target_boot_identity.value ==
                         configuration().target_boot_identity.value,
                 "boot preflight binds target, route, nonce and boot") &&
           check(!rejected_route.has_value() && !rejected_boot.has_value() &&
                     !rejected_signature.has_value(),
                 "route, boot, and signature mismatches refuse boot preflight");
}

auto test_mismatches_refuse_before_or_after_helper_verification() -> bool {
    const auto record = privilege::encode_challenge_v2(signed_challenge());
    if (!record.has_value()) {
        return false;
    }
    auto verifier = std::make_unique<FixtureRecordVerifier>();
    FixtureRecordVerifier *const raw = verifier.get();
    const auto adapter = privilege::RootSeatObservationChallengeVerifier::create_for_testing(
        configuration(), std::move(verifier));
    if (!adapter.has_value()) {
        return false;
    }
    auto mismatched = request(*record);
    mismatched.challenge.context.route_id.value = identifier(std::byte{15});
    const auto route = (*adapter)->verify(mismatched);
    mismatched = request(*record);
    mismatched.challenge.freshness_nonce = nonce(std::byte{});
    const auto freshness = (*adapter)->verify(mismatched);
    mismatched = request(*record);
    mismatched.target_broker = key(std::byte{16});
    const auto target = (*adapter)->verify(mismatched);
    mismatched = request(*record);
    mismatched.challenge.sequence = 0U;
    const auto sequence = (*adapter)->verify(mismatched);
    auto wrong_route_target = signed_challenge();
    wrong_route_target.target = route_label("other-target-host");
    const auto wrong_route_target_record = privilege::encode_challenge_v2(wrong_route_target);
    const auto route_target = wrong_route_target_record.has_value()
                                  ? (*adapter)->verify(request(*wrong_route_target_record))
                                  : privilege::Result<privilege::VerifiedSeatObservationChallenge>{
                                        std::unexpected{privilege::Error::invalid_input}};
    auto wrong_route_seat = signed_challenge();
    wrong_route_seat.seat = route_label("other-seat-host");
    const auto wrong_route_seat_record = privilege::encode_challenge_v2(wrong_route_seat);
    const auto route_seat = wrong_route_seat_record.has_value()
                                ? (*adapter)->verify(request(*wrong_route_seat_record))
                                : privilege::Result<privilege::VerifiedSeatObservationChallenge>{
                                      std::unexpected{privilege::Error::invalid_input}};
    auto wrong_target_boot = signed_challenge();
    wrong_target_boot.broker_boot_identity.value.front() = std::byte{16};
    const auto wrong_target_boot_record = privilege::encode_challenge_v2(wrong_target_boot);
    const auto target_boot = wrong_target_boot_record.has_value()
                                 ? (*adapter)->verify(request(*wrong_target_boot_record))
                                 : privilege::Result<privilege::VerifiedSeatObservationChallenge>{
                                       std::unexpected{privilege::Error::invalid_input}};
    auto hostile_record = *record;
    hostile_record.push_back(std::byte{});
    const auto malformed = (*adapter)->verify(request(hostile_record));
    auto oversized_signature = request(*record);
    oversized_signature.target_challenge_signature.assign(
        privilege::Limits::maximum_frame_bytes + 1U, std::byte{1});
    const auto oversized = (*adapter)->verify(oversized_signature);
    raw->accept = false;
    const auto signature = (*adapter)->verify(request(*record));
    return check(!route.has_value(), "route substitution is refused") &&
           check(!freshness.has_value(), "zero unsigned freshness nonce is refused") &&
           check(!target.has_value(), "relay target substitution is refused") &&
           check(!sequence.has_value(), "zero unsigned freshness sequence is refused") &&
           check(!route_target.has_value(), "signed route target substitution is refused") &&
           check(!route_seat.has_value(), "signed route seat substitution is refused") &&
           check(!target_boot.has_value(), "signed target boot substitution is refused") &&
           check(!malformed.has_value(), "malformed hostile record is refused") &&
           check(!oversized.has_value(), "oversized hostile signature is refused") &&
           check(!signature.has_value(), "failed target signature is refused") &&
           check(raw->calls == 1U, "only structurally valid records reach helper verification");
}

auto test_root_configuration_requires_a_nonzero_seat_boot_identity() -> bool {
    auto invalid = configuration();
    invalid.seat_boot_identity.value.assign(32U, std::byte{});
    return check(!privilege::RootSeatObservationChallengeVerifier::create_for_testing(
                      std::move(invalid), std::make_unique<FixtureRecordVerifier>())
                      .has_value(),
                 "zero seat boot identity is not an enrollment");
}

auto test_root_configuration_requires_canonical_broker_keys_and_target_boot_identity() -> bool {
    auto malformed_target = configuration();
    malformed_target.target_broker.pinned_key = privilege::Bytes{std::byte{1}};
    const auto malformed_target_result =
        privilege::RootSeatObservationChallengeVerifier::create_for_testing(
            std::move(malformed_target), std::make_unique<FixtureRecordVerifier>());
    auto malformed_seat = configuration();
    malformed_seat.seat_broker.pinned_key[4] = std::byte{'x'};
    const auto malformed_seat_result =
        privilege::RootSeatObservationChallengeVerifier::create_for_testing(
            std::move(malformed_seat), std::make_unique<FixtureRecordVerifier>());
    auto missing_target_boot = configuration();
    missing_target_boot.target_boot_identity.value.assign(32U, std::byte{});
    const auto missing_target_boot_result =
        privilege::RootSeatObservationChallengeVerifier::create_for_testing(
            std::move(missing_target_boot), std::make_unique<FixtureRecordVerifier>());
    auto missing_route_target = configuration();
    missing_route_target.route_target = {};
    const auto missing_route_target_result =
        privilege::RootSeatObservationChallengeVerifier::create_for_testing(
            std::move(missing_route_target), std::make_unique<FixtureRecordVerifier>());
    auto nul_route_seat = configuration();
    nul_route_seat.route_seat.pinned_key.push_back(std::byte{});
    const auto nul_route_seat_result =
        privilege::RootSeatObservationChallengeVerifier::create_for_testing(
            std::move(nul_route_seat), std::make_unique<FixtureRecordVerifier>());
    return check(!malformed_target_result.has_value(), "noncanonical target broker key refuses") &&
           check(!malformed_seat_result.has_value(), "noncanonical seat broker key refuses") &&
           check(!missing_target_boot_result.has_value(), "zero target boot identity refuses") &&
           check(!missing_route_target_result.has_value(), "missing route target refuses") &&
           check(!nul_route_seat_result.has_value(), "route seat containing NUL refuses");
}

auto test_helper_reaper_defers_worker_until_an_unreaped_helper_is_adopted() -> bool {
    const bool reserved_without_worker =
        privilege::seat_challenge_reaper_reservation_is_threadless_for_test();
    const auto child = ::fork();
    if (child == 0) {
        _exit(0);
    }
    if (child < 0) {
        return false;
    }
    const bool worker_after_adoption =
        privilege::seat_challenge_reaper_adoption_starts_worker_for_test(child);
    int status{};
    const auto waited = ::waitpid(child, &status, 0);
    return check(reserved_without_worker,
                 "normal helper reservation does not start a persistent worker") &&
           check(worker_after_adoption, "unreaped helper adoption starts the bounded worker") &&
           check(waited == child || (waited < 0 && errno == ECHILD),
                 "adopted helper remains owned by either reaper or test");
}

auto test_helper_reaper_worker_start_failure_retains_the_owned_child_and_blocks_new_helpers()
    -> bool {
    const auto test_process = ::fork();
    if (test_process == 0) {
        const auto helper = ::fork();
        if (helper == 0) {
            _exit(0);
        }
        if (helper < 0) {
            _exit(1);
        }
        _exit(privilege::seat_challenge_reaper_worker_start_failure_retains_child_for_test(helper)
                  ? 0
                  : 1);
    }
    if (test_process < 0) {
        return false;
    }
    int status{};
    const auto waited = ::waitpid(test_process, &status, 0);
    return check(waited == test_process && status == 0,
                 "worker-start failure retains its helper and blocks later helper reservations");
}

} // namespace

auto main() -> int {
    return test_derives_context_from_verified_target_challenge() &&
                   test_boot_preflight_derives_only_verified_challenge_bindings() &&
                   test_mismatches_refuse_before_or_after_helper_verification() &&
                   test_root_configuration_requires_a_nonzero_seat_boot_identity() &&
                   test_root_configuration_requires_canonical_broker_keys_and_target_boot_identity() &&
                   test_helper_reaper_worker_start_failure_retains_the_owned_child_and_blocks_new_helpers() &&
                   test_helper_reaper_defers_worker_until_an_unreaped_helper_is_adopted()
               ? 0
               : 1;
}
