#include "seat_observation_issuer.hpp"

#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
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
    return signs_only_canonical_sob_for_its_fixed_issuer() && refuses_a_missing_boot_source() &&
                   refuses_stale_or_mismatched_boot_before_signing() &&
                   refuses_other_purposes_issuers_and_noncanonical_records() &&
                   propagates_a_signer_failure_without_a_signature() &&
                   refuses_an_empty_helper_signature()
               ? 0
               : 1;
}
