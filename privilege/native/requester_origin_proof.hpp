#pragma once

#include "broker.hpp"
#include "origin_preflight.hpp"
#include "requester_submissions.hpp"

#include <filesystem>
#include <memory>

namespace omarchy::privilege {

// The production adapter owns the requester broker private key. Tests inject this narrow seam,
// so no test key is a root credential and the service can verify the exact bytes it released.
class OriginProofSigner {
  public:
    virtual ~OriginProofSigner() = default;
    [[nodiscard]] virtual auto sign_origin(ByteView record) const -> Result<Bytes> = 0;
    [[nodiscard]] virtual auto verify_origin(const MachineIdentity &identity, ByteView record,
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

// Root-only requester authority for one POR. It has no local transport and cannot be created by
// an unprivileged process. A later broker RPC must capture KernelPeer before calling issue().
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
                                     const OriginProofPolicySource &policy_source,
                                     OriginProofSigner &signer)
        -> Result<std::unique_ptr<RequesterOriginProofService>>;

    RequesterOriginProofService(const RequesterOriginProofService &) = delete;
    auto operator=(const RequesterOriginProofService &) -> RequesterOriginProofService & = delete;
    RequesterOriginProofService(RequesterOriginProofService &&) = delete;
    auto operator=(RequesterOriginProofService &&) -> RequesterOriginProofService & = delete;
    ~RequesterOriginProofService() = default;

    RequesterOriginProofService(RequesterSubmissionStore &submissions,
                                const OriginProofPolicySource &policy_source,
                                OriginProofSigner &signer, ConstructionToken) noexcept
        : submissions_{submissions}, policy_source_{policy_source}, signer_{signer} {}

    // The peer must be the originally admitted process, still live with the same kernel identity.
    // A replacement same-account process is deliberately refused here; it is allowed only for
    // detached status recovery.
    [[nodiscard]] auto issue(const KernelPeer &peer, const OriginPreflight &preflight)
        -> Result<OriginAttestation>;

  private:
    RequesterSubmissionStore &submissions_;
    const OriginProofPolicySource &policy_source_;
    OriginProofSigner &signer_;
};

} // namespace omarchy::privilege
