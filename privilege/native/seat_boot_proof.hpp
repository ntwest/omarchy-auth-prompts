#pragma once

#include "seat_observation.hpp"
#include "types.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {

// SBP v1 has a signature namespace separate from challenges, observations, admission, results,
// and hardware approvals. The enrolled seat broker alone signs this record.
enum class SeatBootProofSignaturePurpose : std::uint8_t {
    seat_boot_proof_v1 = 0xB9U,
};

struct SeatBootProof final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_preflight_nonce;
    MachineIdentity target_broker;
    MachineIdentity target_route;
    MachineIdentity seat_broker;
    MachineIdentity seat_route;
    BootIdentity target_boot_identity;
    BootIdentity seat_boot_identity;
};

struct SignedSeatBootProof final {
    SeatBootProof proof;
    Bytes signature;
};

// The target knows these fields from its held signed challenge and enrolled route before it
// receives a proof. The seat boot is deliberately absent: only the verified proof supplies it.
struct SeatBootProofExpected final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_preflight_nonce;
    MachineIdentity target_broker;
    MachineIdentity target_route;
    MachineIdentity seat_broker;
    MachineIdentity seat_route;
    BootIdentity target_boot_identity;
};

[[nodiscard]] auto encode_seat_boot_proof_record(const SeatBootProof &proof) -> Result<Bytes>;
[[nodiscard]] auto decode_seat_boot_proof_record(ByteView record) -> Result<SeatBootProof>;

class SeatBootProofVerifier {
  public:
    virtual ~SeatBootProofVerifier() = default;
    [[nodiscard]] virtual auto verify(const MachineIdentity &issuer, ByteView record,
                                      ByteView signature) const -> Result<void> = 0;
};

// The target controller retains exactly one of these with its held job. It owns the target
// preflight nonce from preparation through proof admission, expiry, or cancellation. All
// admission objects for that job share this state; replacing it would discard replay history.
class RetainedSeatBootPreflight final {
  private:
    class ConstructionToken final {
      private:
        friend class RetainedSeatBootPreflight;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto create(SeatBootProofExpected expected,
                                     std::chrono::nanoseconds deadline,
                                     const SeatObservationClock &clock)
        -> Result<std::unique_ptr<RetainedSeatBootPreflight>>;

    RetainedSeatBootPreflight(SeatBootProofExpected expected, std::chrono::nanoseconds issued_at,
                              std::chrono::nanoseconds deadline, const SeatObservationClock &clock,
                              ConstructionToken) noexcept
        : expected_{std::move(expected)}, issued_at_{issued_at}, deadline_{deadline},
          clock_{clock} {}

    RetainedSeatBootPreflight(const RetainedSeatBootPreflight &) = delete;
    auto operator=(const RetainedSeatBootPreflight &) -> RetainedSeatBootPreflight & = delete;
    RetainedSeatBootPreflight(RetainedSeatBootPreflight &&) = delete;
    auto operator=(RetainedSeatBootPreflight &&) -> RetainedSeatBootPreflight & = delete;
    ~RetainedSeatBootPreflight() = default;

    [[nodiscard]] auto expected() const noexcept -> const SeatBootProofExpected & {
        return expected_;
    }
    [[nodiscard]] auto reserve() -> Result<void>;
    [[nodiscard]] auto consume() -> Result<void>;
    auto release() -> void;
    auto revoke() -> void;

  private:
    [[nodiscard]] auto expired() const noexcept -> bool;

    SeatBootProofExpected expected_;
    std::chrono::nanoseconds issued_at_;
    std::chrono::nanoseconds deadline_;
    const SeatObservationClock &clock_;
    std::mutex mutex_;
    bool reserved_{};
    bool consumed_{};
    bool revoked_{};
};

// The root target builds the retained state from its target-signed ChallengeV2 and root-owned
// route enrollment. This adapter cannot reset its one-use nonce or extend its deadline.
class SeatBootProofAdmission final {
  private:
    class ConstructionToken final {
      private:
        friend class SeatBootProofAdmission;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto create(RetainedSeatBootPreflight &preflight,
                                     SeatBootProofVerifier &verifier)
        -> Result<std::unique_ptr<SeatBootProofAdmission>>;

    SeatBootProofAdmission(RetainedSeatBootPreflight &preflight, SeatBootProofVerifier &verifier,
                           ConstructionToken) noexcept
        : preflight_{preflight}, verifier_{verifier} {}

    SeatBootProofAdmission(const SeatBootProofAdmission &) = delete;
    auto operator=(const SeatBootProofAdmission &) -> SeatBootProofAdmission & = delete;
    SeatBootProofAdmission(SeatBootProofAdmission &&) = delete;
    auto operator=(SeatBootProofAdmission &&) -> SeatBootProofAdmission & = delete;
    ~SeatBootProofAdmission() = default;

    [[nodiscard]] auto accept(const SignedSeatBootProof &submission)
        -> Result<SeatObservationContext>;

  private:
    RetainedSeatBootPreflight &preflight_;
    SeatBootProofVerifier &verifier_;
};

} // namespace omarchy::privilege
