#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>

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

[[nodiscard]] auto proof() -> privilege::SeatBootProof {
    return {
        .request_id = {.value = filled<16U>(std::byte{1})},
        .route_id = {.value = filled<16U>(std::byte{2})},
        .target_preflight_nonce = {.value = filled<32U>(std::byte{3})},
        .target_broker = {.pinned_key = {std::byte{4}}},
        .target_route = {.pinned_key = {std::byte{5}}},
        .seat_broker = {.pinned_key = {std::byte{6}}},
        .seat_route = {.pinned_key = {std::byte{7}}},
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{8})},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
    };
}

[[nodiscard]] auto expected() -> privilege::SeatBootProofExpected {
    const auto value = proof();
    return {
        .request_id = value.request_id,
        .route_id = value.route_id,
        .target_preflight_nonce = value.target_preflight_nonce,
        .target_broker = value.target_broker,
        .target_route = value.target_route,
        .seat_broker = value.seat_broker,
        .seat_route = value.seat_route,
        .target_boot_identity = value.target_boot_identity,
    };
}

class FixtureVerifier final : public privilege::SeatBootProofVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::MachineIdentity &issuer,
                              const privilege::ByteView record,
                              const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++calls;
        const auto expected_record = privilege::encode_seat_boot_proof_record(proof());
        return issuer.pinned_key == proof().seat_broker.pinned_key && expected_record.has_value() &&
                       std::ranges::equal(record, *expected_record) &&
                       std::ranges::equal(signature, privilege::Bytes{std::byte{10}})
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    mutable unsigned int calls{};
};

class ReentrantVerifier final : public privilege::SeatBootProofVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::MachineIdentity &, privilege::ByteView,
                              privilege::ByteView) const -> privilege::Result<void> override {
        ++calls;
        if (calls == 1U && admission != nullptr) {
            nested_result = admission->accept(submission);
        }
        return {};
    }

    privilege::SeatBootProofAdmission *admission{};
    privilege::SignedSeatBootProof submission{};
    mutable privilege::Result<privilege::SeatObservationContext> nested_result;
    mutable unsigned int calls{};
};

class FixtureClock final : public privilege::SeatObservationClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }
    std::chrono::nanoseconds value{std::chrono::seconds{1}};
};

class DeadlineVerifier final : public privilege::SeatBootProofVerifier {
  public:
    explicit DeadlineVerifier(FixtureClock &clock) noexcept : clock_{clock} {}

    [[nodiscard]] auto verify(const privilege::MachineIdentity &, privilege::ByteView,
                              privilege::ByteView) const -> privilege::Result<void> override {
        clock_.value = std::chrono::seconds{3};
        return {};
    }

  private:
    FixtureClock &clock_;
};

[[nodiscard]] auto make_preflight(const FixtureClock &clock)
    -> privilege::Result<std::unique_ptr<privilege::RetainedSeatBootPreflight>> {
    return privilege::RetainedSeatBootPreflight::create(expected(), std::chrono::seconds{3}, clock);
}

[[nodiscard]] auto canonical_round_trip_and_rejections() -> bool {
    const auto record = privilege::encode_seat_boot_proof_record(proof());
    if (!record.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_seat_boot_proof_record(*record);
    auto zero_boot = proof();
    zero_boot.seat_boot_identity.value.assign(32U, std::byte{});
    const auto invalid = privilege::encode_seat_boot_proof_record(zero_boot);
    auto trailing = *record;
    trailing.push_back(std::byte{});
    const auto trailing_result = privilege::decode_seat_boot_proof_record(trailing);
    return check(decoded.has_value() &&
                     decoded->seat_boot_identity.value == proof().seat_boot_identity.value,
                 "canonical boot proof round trips") &&
           check(!invalid.has_value() && !trailing_result.has_value(),
                 "zero boot and trailing bytes are refused");
}

[[nodiscard]] auto admits_once_only_for_prepared_context() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    const auto preflight = make_preflight(clock);
    if (!preflight.has_value()) {
        return false;
    }
    const auto registry = privilege::SeatBootProofAdmission::create(**preflight, verifier);
    const auto restarted = privilege::SeatBootProofAdmission::create(**preflight, verifier);
    auto wrong = proof();
    wrong.route_id.value.front() = std::byte{11};
    const auto mismatch = (*registry)->accept({.proof = wrong, .signature = {std::byte{10}}});
    const auto invalid_signature =
        (*registry)->accept({.proof = proof(), .signature = {std::byte{11}}});
    const auto accepted = (*registry)->accept({.proof = proof(), .signature = {std::byte{10}}});
    const auto replay = (*restarted)->accept({.proof = proof(), .signature = {std::byte{10}}});
    return check(!mismatch.has_value() && !invalid_signature.has_value() && accepted.has_value() &&
                     !replay.has_value() &&
                     accepted->seat_boot_identity.value == proof().seat_boot_identity.value &&
                     verifier.calls == 2U,
                 "target binds one verified boot proof to its prepared context");
}

[[nodiscard]] auto reserves_proof_while_verifying() -> bool {
    const FixtureClock clock;
    ReentrantVerifier verifier;
    const auto preflight = make_preflight(clock);
    if (!preflight.has_value()) {
        return false;
    }
    const auto registry = privilege::SeatBootProofAdmission::create(**preflight, verifier);
    verifier.admission = registry->get();
    verifier.submission = {.proof = proof(), .signature = {std::byte{10}}};
    const auto accepted = (*registry)->accept(verifier.submission);
    return check(accepted.has_value() && !verifier.nested_result.has_value() &&
                     verifier.nested_result.error() == privilege::Error::denied &&
                     verifier.calls == 1U,
                 "one proof verification owns the prepared request at a time");
}

[[nodiscard]] auto expired_or_revoked_preflight_refuses() -> bool {
    FixtureClock clock;
    FixtureVerifier verifier;
    const auto expired_state = make_preflight(clock);
    if (!expired_state.has_value()) {
        return false;
    }
    const auto expired_admission =
        privilege::SeatBootProofAdmission::create(**expired_state, verifier);
    clock.value = std::chrono::seconds{3};
    const auto expired =
        (*expired_admission)->accept({.proof = proof(), .signature = {std::byte{10}}});
    clock.value = std::chrono::seconds{1};
    const auto revoked_state = make_preflight(clock);
    if (!revoked_state.has_value()) {
        return false;
    }
    (*revoked_state)->revoke();
    const auto revoked_admission =
        privilege::SeatBootProofAdmission::create(**revoked_state, verifier);
    const auto revoked =
        (*revoked_admission)->accept({.proof = proof(), .signature = {std::byte{10}}});
    return check(!expired.has_value() && !revoked.has_value() && verifier.calls == 0U,
                 "expired and revoked target preflight refuse before signature verification");
}

[[nodiscard]] auto expiry_during_signature_verification_refuses() -> bool {
    FixtureClock clock;
    DeadlineVerifier verifier{clock};
    const auto preflight = make_preflight(clock);
    if (!preflight.has_value()) {
        return false;
    }
    const auto admission = privilege::SeatBootProofAdmission::create(**preflight, verifier);
    const auto result = (*admission)->accept({.proof = proof(), .signature = {std::byte{10}}});
    return check(!result.has_value() && result.error() == privilege::Error::expired,
                 "verification cannot extend the target's preflight deadline");
}

} // namespace

auto main() -> int {
    return canonical_round_trip_and_rejections() && admits_once_only_for_prepared_context() &&
                   reserves_proof_while_verifying() && expired_or_revoked_preflight_refuses() &&
                   expiry_during_signature_verification_refuses()
               ? 0
               : 1;
}
