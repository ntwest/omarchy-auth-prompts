#include "target_seat_state.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation.hpp"
#include "target_controller.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <string_view>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto enrollment() -> privilege::RouteEnrollment {
    privilege::RouteEnrollment result{};
    result.route.id.value = filled<16U>(std::byte{2});
    result.route.policy_generation = 1U;
    result.route.requester.pinned_key = bytes("requester");
    result.route.target.pinned_key = bytes("target");
    result.route.seat.pinned_key = bytes("seat");
    result.target_broker.pinned_key = bytes("target-broker");
    result.seat_broker.pinned_key = bytes("seat-broker");
    return result;
}

[[nodiscard]] auto challenge() -> privilege::SignedChallengeV2 {
    privilege::ChallengeV2 value{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = {.value = filled<16U>(std::byte{1})},
        .target_nonce = {.value = filled<32U>(std::byte{3})},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{8})},
        .policy_generation = 1U,
        .route_id = enrollment().route.id,
        .approval_deadline = std::chrono::seconds{5},
        .requester = enrollment().route.requester,
        .target = enrollment().route.target,
        .seat = enrollment().route.seat,
        .attested_original_caller = {.uid = 1000U, .pid = 1, .start_identity = 1U},
        .execution_uid = 0U,
        .selected_key = {.value = privilege::Bytes{std::byte{9}}},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = privilege::Bytes{std::byte{10}}},
        .origin_proof_binding = {.value = privilege::Bytes(32U, std::byte{11})},
        .invocation =
            {
                .argv = {bytes("/usr/bin/id")},
                .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("file-id")},
                .working_directory = bytes("/"),
                .environment_policy = {.digest = bytes("environment")},
                .output_recipient =
                    {
                        .machine = enrollment().route.requester,
                        .uid = 1000U,
                    },
            },
    };
    const auto frame = privilege::encode_challenge_v2(value);
    privilege::SignedChallengeV2 result{};
    result.challenge = std::move(value);
    result.frame = frame.value_or(privilege::Bytes{});
    result.signature = {std::byte{12}};
    result.signer = enrollment().target_broker;
    return result;
}

[[nodiscard]] auto job() -> privilege::OwnedJob {
    privilege::OwnedJob result{};
    result.request_id = challenge().challenge.request_id;
    result.route_id = enrollment().route.id;
    result.scope.route_id = enrollment().route.id;
    result.scope.request_id = challenge().challenge.request_id;
    result.scope.deadline = std::chrono::seconds{10};
    return result;
}

[[nodiscard]] auto proof() -> privilege::SignedSeatBootProof {
    return {
        .proof =
            {
                .request_id = challenge().challenge.request_id,
                .route_id = enrollment().route.id,
                .target_preflight_nonce = challenge().challenge.target_nonce,
                .target_broker = enrollment().target_broker,
                .target_route = enrollment().route.target,
                .seat_broker = enrollment().seat_broker,
                .seat_route = enrollment().route.seat,
                .target_boot_identity = challenge().challenge.broker_boot_identity,
                .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
            },
        .signature = {std::byte{13}},
    };
}

class FixtureClock final : public privilege::SeatObservationClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return time; }
    std::chrono::nanoseconds time{std::chrono::seconds{1}};
};

class FixtureNonceSource final : public privilege::SeatObservationNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        return privilege::Nonce{.value = filled<32U>(std::byte{14})};
    }
};

class FixtureVerifier final : public privilege::SeatBootProofVerifier,
                              public privilege::SeatObservationVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::MachineIdentity &issuer,
                              const privilege::ByteView record,
                              const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        const auto expected = privilege::encode_seat_boot_proof_record(proof().proof);
        return expected.has_value() && issuer.pinned_key == enrollment().seat_broker.pinned_key &&
                       privilege::Bytes{record.begin(), record.end()} == *expected &&
                       privilege::Bytes{signature.begin(), signature.end()} == proof().signature
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto verify_seat_observation(
        const privilege::SeatObservationSignaturePurpose purpose,
        const privilege::MachineIdentity &identity, const privilege::SeatObservation &observation,
        const privilege::ByteView signature) const -> privilege::Result<void> override {
        return purpose == privilege::SeatObservationSignaturePurpose::seat_observation_v1 &&
                       identity.pinned_key == enrollment().seat_broker.pinned_key &&
                       observation.state == privilege::SeatObservationState::unlocked &&
                       privilege::Bytes{signature.begin(), signature.end()} ==
                           privilege::Bytes{std::byte{15}}
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }
};

class FixtureChallengeVerifier final : public privilege::TargetChallengeRecordVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::MachineIdentity &issuer,
                              const privilege::ByteView record,
                              const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        const auto decoded = privilege::decode_challenge_v2(record);
        const auto canonical = decoded.has_value()
                                   ? privilege::encode_challenge_v2(*decoded)
                                   : privilege::Result<privilege::Bytes>{
                                         std::unexpected{privilege::Error::invalid_input}};
        return issuer.pinned_key == enrollment().target_broker.pinned_key &&
                       canonical.has_value() &&
                       privilege::Bytes{record.begin(), record.end()} == *canonical &&
                       privilege::Bytes{signature.begin(), signature.end()} ==
                           privilege::Bytes{std::byte{12}}
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }
};

[[nodiscard]] auto requires_one_proof_before_observation_and_freshness() -> bool {
    FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    auto held = challenge();
    held.challenge.approval_deadline =
        privilege::seat_observation_freshness_lifetime + std::chrono::seconds{2};
    const auto frame = privilege::encode_challenge_v2(held.challenge);
    if (!frame.has_value()) {
        return false;
    }
    held.frame = *frame;
    auto held_job = job();
    const auto absolute =
        clock.time + privilege::seat_observation_freshness_lifetime + std::chrono::seconds{1};
    held_job.scope.deadline = absolute;
    auto state = privilege::TargetSeatProofState::create_for_testing(
        held, enrollment(), held_job, held.challenge.broker_boot_identity, absolute,
        challenge_verifier, verifier, verifier, nonces, clock);
    if (!check(state.has_value(), "held target challenge creates seat proof state")) {
        return false;
    }
    const auto before = (*state)->is_fresh(job().request_id);
    auto wrong = proof();
    wrong.proof.target_preflight_nonce.value.front() ^= std::byte{1};
    const auto mismatched = (*state)->accept_boot_proof(wrong);
    const auto first = (*state)->accept_boot_proof(proof());
    if (!check(!before.has_value() && !mismatched.has_value() && first.has_value(),
               "freshness starts only after matching signed boot proof")) {
        return false;
    }
    const auto replay = (*state)->accept_boot_proof(proof());
    const privilege::SignedSeatObservation observation{
        .observation =
            {
                .context = first->context,
                .freshness_nonce = first->freshness_nonce,
                .sequence = first->sequence,
                .state = privilege::SeatObservationState::unlocked,
            },
        .signature = {std::byte{15}},
    };
    const auto accepted = (*state)->accept_observation(observation);
    const privilege::TargetControllerSeatFreshness &controller_freshness = **state;
    const auto fresh = controller_freshness.is_fresh(job().request_id);
    clock.time += privilege::seat_observation_freshness_lifetime;
    const auto expired = controller_freshness.is_fresh(job().request_id);
    return check(!replay.has_value() && accepted.has_value() && fresh.has_value() &&
                     !expired.has_value(),
                 "boot proof is one-use and freshness expires on target clock");
}

[[nodiscard]] auto permits_distinct_scope_and_job_ids() -> bool {
    const FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    auto retained_job = job();
    retained_job.scope.request_id.value.front() ^= std::byte{1};
    const auto distinct_ids = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), retained_job, challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    auto swapped_job = retained_job;
    swapped_job.request_id.value.front() ^= std::byte{1};
    const auto wrong_job = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), swapped_job, challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    return check(distinct_ids.has_value() && !wrong_job.has_value(),
                 "scope identity is distinct while the signed job identity remains exact");
}

[[nodiscard]] auto rejects_wrong_boot_and_expired_preflight() -> bool {
    FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    const privilege::BootIdentity wrong_boot{.value = privilege::Bytes(32U, std::byte{7})};
    const auto boot = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), job(), wrong_boot, std::chrono::seconds{6}, challenge_verifier,
        verifier, verifier, nonces, clock);
    clock.time = std::chrono::seconds{11};
    const auto expired = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), job(), challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    return check(!boot.has_value() && !expired.has_value(),
                 "wrong target boot or deadline refuses before proof admission");
}

[[nodiscard]] auto rejects_tampered_challenge_and_inactive_job() -> bool {
    const FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    auto tampered = challenge();
    tampered.signature.front() ^= std::byte{1};
    const auto bad_signature = privilege::TargetSeatProofState::create_for_testing(
        tampered, enrollment(), job(), tampered.challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    auto committed = job();
    committed.state = privilege::ExecutionState::committed;
    const auto bad_job = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), committed, challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    auto refusing = job();
    refusing.scope.state = privilege::ScopeState::refusing;
    const auto bad_scope = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), refusing, challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    auto changed_policy = enrollment();
    changed_policy.route.policy_generation = 2U;
    const auto bad_generation = privilege::TargetSeatProofState::create_for_testing(
        challenge(), changed_policy, job(), challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    return check(!bad_signature.has_value() && !bad_job.has_value() && !bad_scope.has_value() &&
                     !bad_generation.has_value(),
                 "signed challenge and current active, uncommitted target job required");
}

[[nodiscard]] auto delayed_construction_keeps_original_target_deadline() -> bool {
    FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    clock.time = std::chrono::seconds{4};
    auto state = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), job(), challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    if (!check(state.has_value(), "delayed creation retains original absolute deadline")) {
        return false;
    }
    const auto widened = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), job(), challenge().challenge.broker_boot_identity,
        std::chrono::seconds{10}, challenge_verifier, verifier, verifier, nonces, clock);
    clock.time = std::chrono::seconds{6};
    const auto expired = (*state)->accept_boot_proof(proof());
    return check(!expired.has_value() && !widened.has_value(),
                 "original deadline expires and cannot be widened from signed duration");
}

[[nodiscard]] auto retirement_revokes_an_unanswered_boot_proof() -> bool {
    const FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    auto state = privilege::TargetSeatProofState::create_for_testing(
        challenge(), enrollment(), job(), challenge().challenge.broker_boot_identity,
        std::chrono::seconds{6}, challenge_verifier, verifier, verifier, nonces, clock);
    if (!state.has_value()) {
        return false;
    }
    const auto closed = (*state)->retire();
    const auto late_proof = (*state)->accept_boot_proof(proof());
    return check(closed.has_value() && !late_proof.has_value(),
                 "retiring the held job permanently revokes its boot-proof nonce");
}

[[nodiscard]] auto approval_deadline_caps_a_fresh_observation() -> bool {
    FixtureClock clock;
    FixtureNonceSource nonces;
    FixtureVerifier verifier;
    FixtureChallengeVerifier challenge_verifier;
    auto short_challenge = challenge();
    short_challenge.challenge.approval_deadline = std::chrono::seconds{1};
    const auto frame = privilege::encode_challenge_v2(short_challenge.challenge);
    if (!frame.has_value()) {
        return false;
    }
    short_challenge.frame = *frame;
    auto state = privilege::TargetSeatProofState::create_for_testing(
        short_challenge, enrollment(), job(), short_challenge.challenge.broker_boot_identity,
        std::chrono::seconds{2}, challenge_verifier, verifier, verifier, nonces, clock);
    if (!state.has_value()) {
        return false;
    }
    const auto first = (*state)->accept_boot_proof(proof());
    if (!first.has_value()) {
        return false;
    }
    const auto observed = (*state)->accept_observation({
        .observation =
            {
                .context = first->context,
                .freshness_nonce = first->freshness_nonce,
                .sequence = first->sequence,
                .state = privilege::SeatObservationState::unlocked,
            },
        .signature = {std::byte{15}},
    });
    clock.time = std::chrono::milliseconds{2'100};
    const auto expired = (*state)->is_fresh(job().request_id);
    return check(observed.has_value() && !expired.has_value() &&
                     expired.error() == privilege::Error::expired,
                 "approval deadline ends freshness before the freshness nonce expires");
}

} // namespace

auto main() -> int {
    return requires_one_proof_before_observation_and_freshness() &&
                   permits_distinct_scope_and_job_ids() &&
                   rejects_wrong_boot_and_expired_preflight() &&
                   rejects_tampered_challenge_and_inactive_job() &&
                   delayed_construction_keeps_original_target_deadline() &&
                   retirement_revokes_an_unanswered_boot_proof() &&
                   approval_deadline_caps_a_fresh_observation()
               ? 0
               : 1;
}
