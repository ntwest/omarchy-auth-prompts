#pragma once

#include "scope.hpp"
#include "status_protocol.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <mutex>

namespace omarchy::privilege {

// PST records form a separate signature namespace. Implementations must not route these calls to
// the invocation, approval, route, or origin signing purposes.
class StatusRecordSigner {
  public:
    virtual ~StatusRecordSigner() = default;
    [[nodiscard]] virtual auto sign_status(ByteView record) const -> Result<Bytes> = 0;
};

class StatusRecordVerifier {
  public:
    virtual ~StatusRecordVerifier() = default;
    [[nodiscard]] virtual auto verify_status(const MachineIdentity &identity, ByteView record,
                                             ByteView signature) const -> Result<void> = 0;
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
    [[nodiscard]] virtual auto query_outcome(const RequestId &request_id)
        -> Result<ExecutionResult> = 0;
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
    };

    StatusSession(StatusSessionPolicy policy, StatusOwnerAuthority &authority,
                  StatusNonceSource &nonces, StatusRecordSigner &signer,
                  StatusRecordVerifier &verifier, const StatusClock &clock);

  public:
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
