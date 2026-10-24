#pragma once

#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "types.hpp"

#include <memory>
#include <utility>

namespace omarchy::privilege {

// Root-only adapter for the dedicated SOB v1 signature domain. It invokes only the installed,
// root-owned verifier and accepts an observation only for its configured seat public key.
class RootSeatObservationVerifier final : public SeatObservationVerifier,
                                          public SeatBootProofVerifier {
  public:
    [[nodiscard]] static auto create(MachineIdentity seat_identity)
        -> Result<std::unique_ptr<RootSeatObservationVerifier>>;

    // Public only so std::make_unique can retain sole ownership. create() verifies this exact
    // root-owned enrollment before constructing the adapter.
    explicit RootSeatObservationVerifier(MachineIdentity seat_identity) noexcept
        : seat_identity_{std::move(seat_identity)} {}

    RootSeatObservationVerifier(const RootSeatObservationVerifier &) = delete;
    auto operator=(const RootSeatObservationVerifier &) -> RootSeatObservationVerifier & = delete;
    RootSeatObservationVerifier(RootSeatObservationVerifier &&) = delete;
    auto operator=(RootSeatObservationVerifier &&) -> RootSeatObservationVerifier & = delete;
    ~RootSeatObservationVerifier() override = default;

    [[nodiscard]] auto verify_seat_observation(SeatObservationSignaturePurpose purpose,
                                               const MachineIdentity &identity,
                                               const SeatObservation &observation,
                                               ByteView signature) const -> Result<void> override;

    [[nodiscard]] auto verify(const MachineIdentity &issuer, ByteView record,
                              ByteView signature) const -> Result<void> override;

  private:
    MachineIdentity seat_identity_;
};

#if defined(OMARCHY_PRIVILEGE_SEAT_OBSERVATION_VERIFIER_TEST_ACCESS)
// This test-only entry proves fallback cleanup reaps the owned child if a pidfd signal fails.
auto seat_observation_verifier_terminate_for_test(int child_pidfd, int child) -> void;
#endif

} // namespace omarchy::privilege
