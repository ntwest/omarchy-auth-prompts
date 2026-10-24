#pragma once

#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation_signer.hpp"
#include "types.hpp"

#include <filesystem>
#include <memory>
#include <utility>

namespace omarchy::privilege {

// The root service fixes the signing key and issuer identity before it accepts a seat-observation
// request. The caller of sign() cannot select either a helper, a key, or a signature namespace.
struct SeatObservationIssuerConfiguration final {
    std::filesystem::path private_key;
    MachineIdentity issuer;
};

// This deliberately narrow seam exposes only B6 signing. It cannot be reused for a target
// challenge, popup admission, or caller-selected helper purpose.
class SeatObservationRecordSigner {
  public:
    virtual ~SeatObservationRecordSigner() = default;
    [[nodiscard]] virtual auto sign_seat_observation_v1(ByteView canonical_record)
        -> Result<Bytes> = 0;
};

class SeatBootProofRecordSigner {
  public:
    virtual ~SeatBootProofRecordSigner() = default;
    [[nodiscard]] virtual auto sign_seat_boot_proof_v1(ByteView canonical_record)
        -> Result<Bytes> = 0;
};

class SeatBootIdentitySource {
  public:
    virtual ~SeatBootIdentitySource() = default;
    [[nodiscard]] virtual auto current() const -> Result<BootIdentity> = 0;
};

// Root-only adapter for signed SOB v1 records. Production construction fixes the root-owned
// helper and key. The testing factory exists only to verify purpose, issuer, and canonical-record
// binding without starting a helper.
class RootSeatObservationIssuer final : public SeatObservationIssuer {
  public:
    [[nodiscard]] static auto create_root_owned(SeatObservationIssuerConfiguration configuration)
        -> Result<std::unique_ptr<RootSeatObservationIssuer>>;
    [[nodiscard]] static auto
    create_for_testing(MachineIdentity issuer, std::unique_ptr<SeatObservationRecordSigner> signer,
                       std::unique_ptr<SeatBootIdentitySource> boot_source)
        -> Result<std::unique_ptr<RootSeatObservationIssuer>>;

    RootSeatObservationIssuer(const RootSeatObservationIssuer &) = delete;
    auto operator=(const RootSeatObservationIssuer &) -> RootSeatObservationIssuer & = delete;
    RootSeatObservationIssuer(RootSeatObservationIssuer &&) = delete;
    auto operator=(RootSeatObservationIssuer &&) -> RootSeatObservationIssuer & = delete;
    ~RootSeatObservationIssuer() override = default;

    // Public only so std::make_unique can retain sole ownership. Factories validate the issuer and
    // production root-owned configuration before constructing this adapter.
    RootSeatObservationIssuer(MachineIdentity issuer,
                              std::unique_ptr<SeatObservationRecordSigner> signer,
                              std::unique_ptr<SeatBootIdentitySource> boot_source,
                              BootIdentity boot_at_start) noexcept
        : issuer_{std::move(issuer)}, signer_{std::move(signer)},
          boot_source_{std::move(boot_source)}, boot_at_start_{std::move(boot_at_start)} {}

    [[nodiscard]] auto sign(SeatObservationSignaturePurpose purpose, const MachineIdentity &issuer,
                            ByteView record) -> Result<Bytes> override;

  private:
    MachineIdentity issuer_;
    std::unique_ptr<SeatObservationRecordSigner> signer_;
    std::unique_ptr<SeatBootIdentitySource> boot_source_;
    BootIdentity boot_at_start_;
};

// A boot proof is issued only after the configured target broker's exact ChallengeV2 verifies.
// The signer receives no relay-selected key or purpose and checks the captured kernel boot again
// immediately before each B9 signature.
class RootSeatBootProofIssuer final {
  public:
    [[nodiscard]] static auto
    create_root_owned(const SeatChallengeVerifierConfiguration &configuration,
                      std::filesystem::path private_key)
        -> Result<std::unique_ptr<RootSeatBootProofIssuer>>;
    [[nodiscard]] static auto
    create_for_testing(const SeatChallengeVerifierConfiguration &configuration,
                       std::unique_ptr<TargetChallengeRecordVerifier> challenge_verifier,
                       std::unique_ptr<SeatBootProofRecordSigner> signer,
                       std::unique_ptr<SeatBootIdentitySource> boot_source)
        -> Result<std::unique_ptr<RootSeatBootProofIssuer>>;

    RootSeatBootProofIssuer(const RootSeatBootProofIssuer &) = delete;
    auto operator=(const RootSeatBootProofIssuer &) -> RootSeatBootProofIssuer & = delete;
    RootSeatBootProofIssuer(RootSeatBootProofIssuer &&) = delete;
    auto operator=(RootSeatBootProofIssuer &&) -> RootSeatBootProofIssuer & = delete;
    ~RootSeatBootProofIssuer() = default;

    RootSeatBootProofIssuer(std::unique_ptr<RootSeatObservationChallengeVerifier> verifier,
                            std::unique_ptr<SeatBootProofRecordSigner> signer,
                            std::unique_ptr<SeatBootIdentitySource> boot_source,
                            BootIdentity boot_at_start) noexcept
        : verifier_{std::move(verifier)}, signer_{std::move(signer)},
          boot_source_{std::move(boot_source)}, boot_at_start_{std::move(boot_at_start)} {}

    [[nodiscard]] auto issue(ByteView target_challenge_record, ByteView target_challenge_signature)
        -> Result<SignedSeatBootProof>;

  private:
    std::unique_ptr<RootSeatObservationChallengeVerifier> verifier_;
    std::unique_ptr<SeatBootProofRecordSigner> signer_;
    std::unique_ptr<SeatBootIdentitySource> boot_source_;
    BootIdentity boot_at_start_;
};

} // namespace omarchy::privilege
