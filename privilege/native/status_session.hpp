#pragma once

#include "scope.hpp"
#include "status_protocol.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>

namespace omarchy::privilege {

// This is intentionally not SignedPurpose. PST v1 recovery records have their own cryptographic
// namespace and must never be passed to an invocation, approval, route, or origin signer.
enum class StatusSignaturePurpose : std::uint8_t {
    recovery_status_v1 = 0xA5U,
};

// The production adapter must select a signing key/domain dedicated to recovery_status_v1. The
// record is the exact canonical PST bytes; it is not an invocation-protocol frame.
class StatusRecordSigner {
  public:
    virtual ~StatusRecordSigner() = default;
    [[nodiscard]] virtual auto sign_status(StatusSignaturePurpose purpose, ByteView record) const
        -> Result<Bytes> = 0;
};

class StatusRecordVerifier {
  public:
    virtual ~StatusRecordVerifier() = default;
    [[nodiscard]] virtual auto verify_status(StatusSignaturePurpose purpose,
                                             const MachineIdentity &identity, ByteView record,
                                             ByteView signature) const -> Result<void> = 0;
};

struct VerifiedStatusOutcome final {
    RequestOwner owner;
    ExecutionResult execution;
};

// This root-owned boundary must derive owner information from a durable record and live kernel
// peer. It must enforce the enrolled requester-machine/account policy, including a later
// same-account process after the original shell exits. It must never accept requester identity,
// route, or UID from the untrusted status packet.
class StatusOwnerAuthority {
  public:
    virtual ~StatusOwnerAuthority() = default;
    [[nodiscard]] virtual auto verify_owner(const KernelPeer &peer, const RequestId &request_id)
        -> Result<RequestOwner> = 0;
    // Verify the live peer and read the durable outcome in one authority transaction/critical
    // section. Returning them separately would leave a TOCTOU window between authorization and
    // disclosure.
    [[nodiscard]] virtual auto verify_owner_and_read_outcome(const KernelPeer &peer,
                                                             const RequestId &request_id)
        -> Result<VerifiedStatusOutcome> = 0;
};

class StatusNonceSource {
  public:
    virtual ~StatusNonceSource() = default;
    [[nodiscard]] virtual auto next() -> Result<Nonce> = 0;
};

class StatusClock {
  public:
    virtual ~StatusClock() = default;
    [[nodiscard]] virtual auto now() const noexcept -> std::chrono::nanoseconds = 0;
};

struct StatusSessionPolicy final {
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
    MachineIdentity target_broker;
    std::chrono::nanoseconds proof_lifetime{};
    std::size_t maximum_pending{};
};

struct SignedStatusChallenge final {
    StatusChallenge challenge;
    Bytes record;
    Bytes signature;
};

struct StatusProofSubmission final {
    Bytes record;
    Bytes signature;
};

struct SignedStatusOutcome final {
    StatusOutcome outcome;
    Bytes record;
    Bytes signature;
};

// This class only signs a recovered status. It has no execution, launch, approval, or retry API.
class StatusSession final {
  private:
    struct Pending final {
        StatusChallenge challenge;
        RequestOwner owner;
        std::chrono::nanoseconds expires_at{};
        bool proof_claimed{};
    };

  public:
    class ConstructionToken final {
      private:
        friend class StatusSession;
        ConstructionToken() = default;
    };

    // Public only so std::make_unique can retain sole ownership. ConstructionToken confines
    // construction to create(), which validates the policy first.
    StatusSession(StatusSessionPolicy policy, StatusOwnerAuthority &authority,
                  StatusNonceSource &nonces, StatusRecordSigner &signer,
                  StatusRecordVerifier &verifier, const StatusClock &clock, ConstructionToken);

    [[nodiscard]] static auto create(StatusSessionPolicy policy, StatusOwnerAuthority &authority,
                                     StatusNonceSource &nonces, StatusRecordSigner &signer,
                                     StatusRecordVerifier &verifier, const StatusClock &clock)
        -> Result<std::unique_ptr<StatusSession>>;

    StatusSession(const StatusSession &) = delete;
    auto operator=(const StatusSession &) -> StatusSession & = delete;
    StatusSession(StatusSession &&) = delete;
    auto operator=(StatusSession &&) -> StatusSession & = delete;
    ~StatusSession() = default;

    [[nodiscard]] auto issue(const KernelPeer &peer, const RequestId &request_id)
        -> Result<SignedStatusChallenge>;
    [[nodiscard]] auto answer(const KernelPeer &peer, const StatusProofSubmission &submission)
        -> Result<SignedStatusOutcome>;

  private:
    [[nodiscard]] auto pending_for_proof(const Nonce &nonce) -> Result<Pending>;
    [[nodiscard]] auto claim_pending_proof(const Nonce &nonce) -> Result<void>;
    [[nodiscard]] auto finalize_pending_proof(const Nonce &nonce) -> Result<void>;

    StatusSessionPolicy policy_;
    StatusOwnerAuthority &authority_;
    StatusNonceSource &nonces_;
    StatusRecordSigner &signer_;
    StatusRecordVerifier &verifier_;
    const StatusClock &clock_;
    std::mutex mutex_;
    std::map<std::array<std::byte, 32>, Pending> pending_;
};

} // namespace omarchy::privilege
