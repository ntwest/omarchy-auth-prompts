#include "seat_observation_issuer.hpp"

#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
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
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto broker_identity() -> privilege::MachineIdentity {
    privilege::Bytes result;
    result.reserve(51U);
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{11}});
    constexpr std::string_view algorithm{"ssh-ed25519"};
    for (const char character : algorithm) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{32}});
    result.insert(result.end(), 32U, std::byte{7});
    return {.pinned_key = std::move(result)};
}

[[nodiscard]] auto other_broker_identity() -> privilege::MachineIdentity {
    auto identity = broker_identity();
    identity.pinned_key.back() = std::byte{8};
    return identity;
}

[[nodiscard]] auto boot_configuration() -> privilege::SeatChallengeVerifierConfiguration {
    return {
        .target_broker = broker_identity(),
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{15})},
        .seat_broker = other_broker_identity(),
        .route_target = {.pinned_key = bytes("target-host")},
        .route_seat = {.pinned_key = bytes("seat-host")},
        .route_id = {.value = filled<16U>(std::byte{2})},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
    };
}

[[nodiscard]] auto boot_challenge() -> privilege::ChallengeV2 {
    const auto enrollment = boot_configuration();
    return {
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = {.value = filled<16U>(std::byte{1})},
        .target_nonce = {.value = filled<32U>(std::byte{3})},
        .broker_boot_identity = enrollment.target_boot_identity,
        .policy_generation = 1U,
        .route_id = enrollment.route_id,
        .approval_deadline = std::chrono::seconds{10},
        .requester = {.pinned_key = bytes("requester-host")},
        .target = enrollment.route_target,
        .seat = enrollment.route_seat,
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
                        .machine = {.pinned_key = bytes("requester-host")},
                        .uid = 1000U,
                    },
            },
    };
}

class FixtureTargetChallengeVerifier final : public privilege::TargetChallengeRecordVerifier {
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

class FixtureBootProofSigner final : public privilege::SeatBootProofRecordSigner {
  public:
    [[nodiscard]] auto sign_seat_boot_proof_v1(const privilege::ByteView canonical_record)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        record.assign(canonical_record.begin(), canonical_record.end());
        return result;
    }
    unsigned int calls{};
    privilege::Bytes record;
    privilege::Result<privilege::Bytes> result{bytes("boot-proof-signature")};
};

[[nodiscard]] auto observation() -> privilege::SeatObservation {
    return {
        .context =
            {
                .request_id = {.value = filled<16U>(std::byte{1})},
                .route_id = {.value = filled<16U>(std::byte{2})},
                .target_preflight_nonce = {.value = filled<32U>(std::byte{3})},
                .seat_broker = {.pinned_key = bytes("seat-broker")},
                .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
            },
        .freshness_nonce = {.value = filled<32U>(std::byte{5})},
        .sequence = 1U,
        .state = privilege::SeatObservationState::unlocked,
    };
}

class FixtureSigner final : public privilege::SeatObservationRecordSigner {
  public:
    [[nodiscard]] auto sign_seat_observation_v1(const privilege::ByteView canonical_record)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        record.assign(canonical_record.begin(), canonical_record.end());
        return result;
    }

    unsigned int calls{};
    privilege::Bytes record;
    privilege::Result<privilege::Bytes> result{bytes("signature")};
};

class FixtureBootSource final : public privilege::SeatBootIdentitySource {
  public:
    [[nodiscard]] auto current() const -> privilege::Result<privilege::BootIdentity> override {
        return boot;
    }

    privilege::BootIdentity boot{.value = privilege::Bytes(32U, std::byte{4})};
};

struct BootProofIssuerFixture final {
    FixtureTargetChallengeVerifier *verifier{};
    FixtureBootProofSigner *signer{};
    FixtureBootSource *boot_source{};
    std::unique_ptr<privilege::RootSeatBootProofIssuer> issuer;
};

[[nodiscard]] auto make_boot_proof_issuer() -> privilege::Result<BootProofIssuerFixture> {
    auto verifier = std::make_unique<FixtureTargetChallengeVerifier>();
    auto signer = std::make_unique<FixtureBootProofSigner>();
    auto boot_source = std::make_unique<FixtureBootSource>();
    auto *const verifier_view = verifier.get();
    auto *const signer_view = signer.get();
    auto *const boot_view = boot_source.get();
    auto issuer = privilege::RootSeatBootProofIssuer::create_for_testing(
        boot_configuration(), std::move(verifier), std::move(signer), std::move(boot_source));
    if (!issuer.has_value()) {
        return std::unexpected{issuer.error()};
    }
    return BootProofIssuerFixture{
        .verifier = verifier_view,
        .signer = signer_view,
        .boot_source = boot_view,
        .issuer = std::move(*issuer),
    };
}

[[nodiscard]] auto issues_boot_proof_only_for_verified_target_challenge() -> bool {
    auto fixture = make_boot_proof_issuer();
    const auto challenge = privilege::encode_challenge_v2(boot_challenge());
    if (!fixture.has_value() || !challenge.has_value()) {
        return false;
    }
    const auto signature = bytes("target-signature");
    const auto issued = fixture->issuer->issue(*challenge, signature);
    const auto record =
        issued.has_value()
            ? privilege::encode_seat_boot_proof_record(issued->proof)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    return check(issued.has_value() && record.has_value(), "verified challenge issues proof") &&
           check(fixture->verifier->calls == 1U && fixture->verifier->last_record == *challenge &&
                     fixture->verifier->last_signature == signature &&
                     fixture->verifier->last_identity.pinned_key ==
                         boot_configuration().target_broker.pinned_key,
                 "target signature is checked against enrolled broker") &&
           check(issued->proof.request_id.value == boot_challenge().request_id.value &&
                     issued->proof.target_preflight_nonce.value ==
                         boot_challenge().target_nonce.value &&
                     issued->proof.target_boot_identity.value ==
                         boot_configuration().target_boot_identity.value &&
                     issued->proof.seat_boot_identity.value ==
                         boot_configuration().seat_boot_identity.value &&
                     issued->proof.seat_broker.pinned_key ==
                         boot_configuration().seat_broker.pinned_key,
                 "proof binds signed target challenge and captured seat boot") &&
           check(fixture->signer->calls == 1U && fixture->signer->record == *record &&
                     issued->signature == bytes("boot-proof-signature"),
                 "B9 signer receives exact canonical proof once");
}

[[nodiscard]] auto refuses_boot_proof_after_reboot_or_bad_target_signature() -> bool {
    auto fixture = make_boot_proof_issuer();
    const auto challenge = privilege::encode_challenge_v2(boot_challenge());
    if (!fixture.has_value() || !challenge.has_value()) {
        return false;
    }
    fixture->verifier->accept = false;
    const auto bad_signature = fixture->issuer->issue(*challenge, bytes("bad-signature"));
    fixture->verifier->accept = true;
    fixture->boot_source->boot.value.assign(32U, std::byte{9});
    const auto rebooted = fixture->issuer->issue(*challenge, bytes("target-signature"));
    return check(!bad_signature.has_value() && !rebooted.has_value() &&
                     fixture->signer->calls == 0U,
                 "failed target verification and changed seat boot never reach signer");
}

struct FixtureIssuer final {
    FixtureSigner *signer{};
    FixtureBootSource *boot_source{};
    std::unique_ptr<privilege::RootSeatObservationIssuer> issuer;
};

[[nodiscard]] auto make_issuer() -> privilege::Result<FixtureIssuer> {
    auto signer = std::make_unique<FixtureSigner>();
    auto boot_source = std::make_unique<FixtureBootSource>();
    FixtureSigner *const signer_view = signer.get();
    FixtureBootSource *const boot_view = boot_source.get();
    auto issuer = privilege::RootSeatObservationIssuer::create_for_testing(
        broker_identity(), std::move(signer), std::move(boot_source));
    if (!issuer.has_value()) {
        return std::unexpected{issuer.error()};
    }
    return FixtureIssuer{
        .signer = signer_view,
        .boot_source = boot_view,
        .issuer = std::move(*issuer),
    };
}

[[nodiscard]] auto refuses_stale_or_mismatched_boot_before_signing() -> bool {
    auto fixture = make_issuer();
    if (!fixture.has_value()) {
        return false;
    }
    auto wrong = observation();
    wrong.context.seat_boot_identity.value.assign(32U, std::byte{9});
    const auto wrong_record = privilege::encode_seat_observation_record(wrong);
    const auto expected_record = privilege::encode_seat_observation_record(observation());
    if (!wrong_record.has_value() || !expected_record.has_value()) {
        return false;
    }
    const auto mismatch =
        fixture->issuer->sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                              broker_identity(), *wrong_record);
    fixture->boot_source->boot.value.assign(32U, std::byte{9});
    const auto rebooted =
        fixture->issuer->sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                              broker_identity(), *expected_record);
    return check(!mismatch.has_value() && !rebooted.has_value() && fixture->signer->calls == 0U,
                 "issuer refuses a mismatched record and a changed kernel boot");
}

[[nodiscard]] auto refuses_a_missing_boot_source() -> bool {
    auto signer = std::make_unique<FixtureSigner>();
    const FixtureSigner *const signer_view = signer.get();
    privilege::RootSeatObservationIssuer issuer{
        broker_identity(), std::move(signer), nullptr,
        privilege::BootIdentity{.value = privilege::Bytes(32U, std::byte{4})}};
    const auto record = privilege::encode_seat_observation_record(observation());
    if (!record.has_value()) {
        return false;
    }
    const auto result = issuer.sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                                    broker_identity(), *record);
    return check(!result.has_value() && result.error() == privilege::Error::denied &&
                     signer_view->calls == 0U,
                 "issuer refuses a missing boot source before helper signing");
}

[[nodiscard]] auto signs_only_canonical_sob_for_its_fixed_issuer() -> bool {
    auto fixture = make_issuer();
    const auto value = observation();
    if (!fixture.has_value()) {
        return false;
    }
    const auto expected = privilege::encode_seat_observation_record(value);
    if (!expected.has_value()) {
        return false;
    }
    const auto signature =
        fixture->issuer->sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                              broker_identity(), *expected);
    constexpr std::array expected_magic{
        std::byte{'S'}, std::byte{'O'}, std::byte{'B'}, std::byte{1}, std::byte{0xB6},
    };
    return check(signature.has_value(), "fixed issuer signs canonical observation") &&
           check(fixture->signer->calls == 1U, "signer receives one request") &&
           check(fixture->signer->record == *expected, "signer receives exact SOB record") &&
           check(fixture->signer->record.size() >= expected_magic.size() &&
                     std::ranges::equal(
                         privilege::ByteView{fixture->signer->record}.first(expected_magic.size()),
                         expected_magic),
                 "signer receives only the B6 seat-observation-v1 record") &&
           check(*signature == bytes("signature"), "issuer preserves helper signature bytes");
}

[[nodiscard]] auto refuses_other_purposes_issuers_and_noncanonical_records() -> bool {
    auto fixture = make_issuer();
    const auto encoded = privilege::encode_seat_observation_record(observation());
    auto other = broker_identity();
    other.pinned_key.back() = std::byte{8};
    if (!fixture.has_value() || !encoded.has_value()) {
        return false;
    }
    const auto wrong_purpose =
        fixture->issuer->sign(static_cast<privilege::SeatObservationSignaturePurpose>(0xB7U),
                              broker_identity(), *encoded);
    const auto wrong_issuer = fixture->issuer->sign(
        privilege::SeatObservationSignaturePurpose::seat_observation_v1, other, *encoded);
    auto noncanonical = *encoded;
    noncanonical.back() = std::byte{3};
    const auto malformed =
        fixture->issuer->sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                              broker_identity(), noncanonical);
    return check(!wrong_purpose.has_value() && wrong_purpose.error() == privilege::Error::denied,
                 "other purpose refuses") &&
           check(!wrong_issuer.has_value() && wrong_issuer.error() == privilege::Error::denied,
                 "other issuer refuses") &&
           check(!malformed.has_value() && malformed.error() == privilege::Error::invalid_input,
                 "noncanonical SOB refuses") &&
           check(fixture->signer->calls == 0U, "invalid signing never reaches helper");
}

[[nodiscard]] auto propagates_a_signer_failure_without_a_signature() -> bool {
    auto fixture = make_issuer();
    const auto encoded = privilege::encode_seat_observation_record(observation());
    if (!fixture.has_value() || !encoded.has_value()) {
        return false;
    }
    fixture->signer->result = std::unexpected{privilege::Error::unavailable};
    const auto signature =
        fixture->issuer->sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                              broker_identity(), *encoded);
    return check(!signature.has_value() && signature.error() == privilege::Error::unavailable,
                 "signer failure fails closed") &&
           check(fixture->signer->calls == 1U, "signer failure has one bounded request");
}

[[nodiscard]] auto refuses_an_empty_helper_signature() -> bool {
    auto fixture = make_issuer();
    const auto encoded = privilege::encode_seat_observation_record(observation());
    if (!fixture.has_value() || !encoded.has_value()) {
        return false;
    }
    fixture->signer->result = privilege::Bytes{};
    const auto signature =
        fixture->issuer->sign(privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                              broker_identity(), *encoded);
    return check(!signature.has_value() && signature.error() == privilege::Error::denied,
                 "empty helper signature refuses") &&
           check(fixture->signer->calls == 1U, "empty helper signature has one request");
}

} // namespace

auto main() -> int {
    return issues_boot_proof_only_for_verified_target_challenge() &&
                   refuses_boot_proof_after_reboot_or_bad_target_signature() &&
                   signs_only_canonical_sob_for_its_fixed_issuer() &&
                   refuses_a_missing_boot_source() &&
                   refuses_stale_or_mismatched_boot_before_signing() &&
                   refuses_other_purposes_issuers_and_noncanonical_records() &&
                   propagates_a_signer_failure_without_a_signature() &&
                   refuses_an_empty_helper_signature()
               ? 0
               : 1;
}
