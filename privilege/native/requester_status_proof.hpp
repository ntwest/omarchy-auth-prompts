#pragma once

#include "broker.hpp"
#include "requester_submissions.hpp"
#include "status_session.hpp"

#include <memory>
#include <utility>

namespace omarchy::privilege {

// Exact transport bytes from the target's detached PST challenge. They remain untrusted until
// the requester verifies the target's enrolled broker signature and canonical record form.
struct SignedTargetStatusChallenge final {
    Bytes record;
    Bytes signature;
};

// The requester service creates these bytes itself. It never accepts an untrusted PST proof
// record as an input, so it cannot become a signing oracle for arbitrary status messages.
struct SignedRequesterStatusProof final {
    Bytes record;
    Bytes signature;
};

// Root-only requester boundary for one PST proof. The broker captures KernelPeer on its local
// PSPQ socket before calling this service; no caller identity or signing key comes from the wire.
class RequesterStatusProofService final {
  private:
    class ConstructionToken final {
      private:
        friend class RequesterStatusProofService;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto is_available_to_current_process() noexcept -> bool;
    [[nodiscard]] static auto create(RequesterSubmissionStore &submissions,
                                     const RootPolicy &policy, StatusRecordSigner &signer,
                                     StatusRecordVerifier &verifier)
        -> Result<std::unique_ptr<RequesterStatusProofService>>;

    RequesterStatusProofService(const RequesterStatusProofService &) = delete;
    auto operator=(const RequesterStatusProofService &) -> RequesterStatusProofService & = delete;
    RequesterStatusProofService(RequesterStatusProofService &&) = delete;
    auto operator=(RequesterStatusProofService &&) -> RequesterStatusProofService & = delete;
    ~RequesterStatusProofService() = default;

    // Public only so std::make_unique retains sole ownership. ConstructionToken confines
    // creation to create(), which admits only a root requester process.
    RequesterStatusProofService(RequesterSubmissionStore &submissions, const RootPolicy &policy,
                                StatusRecordSigner &signer, StatusRecordVerifier &verifier,
                                ConstructionToken) noexcept
        : submissions_{submissions}, policy_{policy}, signer_{signer}, verifier_{verifier} {}

    // The peer is captured by the root local transport. The service accepts a replacement
    // process after the original shell exits only when it has the same enrolled requester UID.
    [[nodiscard]] auto sign_proof(const KernelPeer &peer,
                                  const SignedTargetStatusChallenge &challenge)
        -> Result<SignedRequesterStatusProof>;

  private:
    RequesterSubmissionStore &submissions_;
    const RootPolicy &policy_;
    StatusRecordSigner &signer_;
    StatusRecordVerifier &verifier_;
};

} // namespace omarchy::privilege
