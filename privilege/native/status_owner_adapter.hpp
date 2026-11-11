#pragma once

#include "broker.hpp"
#include "outcomes.hpp"
#include "status_session.hpp"

#include <optional>

namespace omarchy::privilege {

// A root-only composition seam. Production uses OutcomeStoreStatusOwnerRecordReader; a software
// fixture may supply a deterministic durable-record source without granting any RPC capability.
class StatusOwnerRecordReader {
  public:
    virtual ~StatusOwnerRecordReader() = default;
    [[nodiscard]] virtual auto read_owner_and_outcome(const RequestId &id)
        -> Result<std::optional<DurableOwnedOutcome>> = 0;
};

class OutcomeStoreStatusOwnerRecordReader final : public StatusOwnerRecordReader {
  public:
    explicit OutcomeStoreStatusOwnerRecordReader(OutcomeStore &store) noexcept : store_{store} {}

    [[nodiscard]] auto read_owner_and_outcome(const RequestId &id)
        -> Result<std::optional<DurableOwnedOutcome>> override;

  private:
    OutcomeStore &store_;
};

// This captures the live kernel-peer classification boundary. Production uses the native
// implementation; fixtures may exercise authority policy without changing host scope state.
class StatusPeerClassifier {
  public:
    virtual ~StatusPeerClassifier() = default;
    [[nodiscard]] virtual auto classify(const KernelPeer &peer) -> Result<ScopeClassification> = 0;
};

class NativeStatusPeerClassifier final : public StatusPeerClassifier {
  public:
    [[nodiscard]] auto classify(const KernelPeer &peer) -> Result<ScopeClassification> override;
};

// Root-only authority for recovery status. It has no broker socket, signer, invocation, approval,
// execution or retry API. The caller supplies no identity fields: every accepted owner comes from
// the durable record and is bound to the root policy and live kernel peer.
class StatusOwnerAuthorityAdapter final : public StatusOwnerAuthority {
  public:
    StatusOwnerAuthorityAdapter(StatusOwnerRecordReader &records, const RootPolicy &policy,
                                StatusPeerClassifier &classifier) noexcept
        : records_{records}, policy_{policy}, classifier_{classifier} {}

    [[nodiscard]] auto verify_owner(const KernelPeer &peer, const RequestId &request_id)
        -> Result<RequestOwner> override;
    [[nodiscard]] auto verify_owner_and_read_outcome(const KernelPeer &peer,
                                                     const RequestId &request_id)
        -> Result<VerifiedStatusOutcome> override;

  private:
    [[nodiscard]] auto read_authorized(const KernelPeer &peer, const RequestId &request_id)
        -> Result<DurableOwnedOutcome>;

    StatusOwnerRecordReader &records_;
    const RootPolicy &policy_;
    StatusPeerClassifier &classifier_;
};

} // namespace omarchy::privilege
