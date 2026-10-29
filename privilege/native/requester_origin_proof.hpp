#pragma once

#include "broker.hpp"
#include "requester_submissions.hpp"

#include <filesystem>
#include <memory>

namespace omarchy::privilege {

// The production adapter owns the requester broker private key. Tests inject this narrow seam,
// so no test key is a root credential and the service can verify the exact bytes it released.
class OriginProofSigner {
  public:
    virtual ~OriginProofSigner() = default;
    // The service supplies the generation it just matched to the target preflight. An adapter
    // must reload its root-owned policy and require this same value before every sign and verify.
    [[nodiscard]] virtual auto sign_origin(PolicyGeneration policy_generation,
                                           const OriginAttestation &attestation) const
        -> Result<Bytes> = 0;
    [[nodiscard]] virtual auto verify_origin(PolicyGeneration policy_generation,
                                             const MachineIdentity &identity, ByteView record,
                                             ByteView signature) const -> Result<void> = 0;
};

// The requester service reloads this source for each POR. Production uses the supplied
// root-owned-file source; tests use an in-memory source without creating any signing key.
class OriginProofPolicySource {
  public:
    virtual ~OriginProofPolicySource() = default;
    [[nodiscard]] virtual auto load_current() const -> Result<RootPolicy> = 0;
};

class RootOwnedOriginProofPolicySource final : public OriginProofPolicySource {
  public:
    explicit RootOwnedOriginProofPolicySource(std::filesystem::path path) noexcept
        : path_{std::move(path)} {}
    [[nodiscard]] auto load_current() const -> Result<RootPolicy> override;

  private:
    std::filesystem::path path_;
};

// Exact public fields in the target's PRAA preflight reply. The target keeps its lease and
// relay-process details private; the requester derives its own caller identity from KernelPeer.
struct OriginPreflightNotice final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    BootIdentity target_boot_identity;
    PolicyGeneration target_policy_generation{};
    ChallengeDigest invocation_digest;
};

// Root-only requester authority for one POR. It has no local transport and cannot be created by
// an unprivileged process. A later broker RPC must capture KernelPeer before calling
// submit_and_issue().
class RequesterOriginProofService final {
  private:
    class ConstructionToken final {
      private:
        friend class RequesterOriginProofService;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto is_available_to_current_process() noexcept -> bool;
    [[nodiscard]] static auto create(RequesterSubmissionStore &submissions,
                                     OriginProofPolicySource &policy_source,
                                     OriginProofSigner &signer)
        -> Result<std::unique_ptr<RequesterOriginProofService>>;

    RequesterOriginProofService(const RequesterOriginProofService &) = delete;
    auto operator=(const RequesterOriginProofService &) -> RequesterOriginProofService & = delete;
    RequesterOriginProofService(RequesterOriginProofService &&) = delete;
    auto operator=(RequesterOriginProofService &&) -> RequesterOriginProofService & = delete;
    ~RequesterOriginProofService() = default;

    RequesterOriginProofService(RequesterSubmissionStore &submissions,
                                OriginProofPolicySource &policy_source, OriginProofSigner &signer,
                                ConstructionToken) noexcept
        : submissions_{submissions}, policy_source_{policy_source}, signer_{signer} {}

    // Captures one live remote caller, writes its immutable submission record, and releases one
    // POR. The caller never supplies a UID, process identity, cgroup, broker key, or key path.
    // Target and requester route policies must retain the same enrolled generation until this
    // exchange completes; a generation mismatch fails closed.
    [[nodiscard]] auto submit_and_issue(const KernelPeer &peer, const OriginPreflightNotice &notice,
                                        const Invocation &invocation) -> Result<OriginAttestation>;
    // Broker-only queued path. The delegate carries retained wrapper evidence and is consumed
    // before durable POR reservation; no proxy or relay KernelPeer is accepted here.
    [[nodiscard]] auto issue_for_queued_owner(QueuedOriginalOwnerDelegate &delegate,
                                              const OriginPreflightNotice &notice)
        -> Result<OriginAttestation>;

  private:
    [[nodiscard]] auto queued_guard_is_current(const QueuedOriginalOwnerGuard &guard,
                                               const OriginPreflightNotice &notice) const
        -> Result<void>;

    RequesterSubmissionStore &submissions_;
    OriginProofPolicySource &policy_source_;
    OriginProofSigner &signer_;
};

} // namespace omarchy::privilege
