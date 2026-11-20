#pragma once

#include "approval_verification.hpp"
#include "popup_admission_issuer.hpp"
#include "seat_admission_wire.hpp"
#include "seat_lock_source.hpp"
#include "seat_popup_request_verifier.hpp"
#include "seat_popup_service.hpp"

#include <chrono>
#include <cstddef>
#include <expected>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace omarchy::privilege {

class SeatHardwareApprovalGuard : public SeatPopupReplyGuard {
  public:
    ~SeatHardwareApprovalGuard() override = default;
    [[nodiscard]] auto check() const -> Result<void> override = 0;
};

// One v4 approval signed by one of the challenge's listed keys. The record names that key.
// key_label is the root enrollment label of that key and tries counts the helper runs, the last
// of which signed; both exist only for the seat's log line.
struct SignedSeatKeyApproval final {
    ApprovalRecordV2 record;
    Bytes signature;
    Bytes key_label;
    std::size_t tries{};
};

// Root supplies this dependency. Neither its key selection nor its PIN comes from the
// user-side control wire. The implementation must check the guard while hardware is pending.
class SeatHardwareApprovalSigner {
  public:
    virtual ~SeatHardwareApprovalSigner() = default;
    [[nodiscard]] virtual auto sign(const ApprovalRecordV2 &record, ByteView pin,
                                    const SeatHardwareApprovalGuard &guard) -> Result<Bytes> = 0;
    // Signs a v4 challenge with one of its listed keys, trying them in turn on the one plugged
    // key within time_left. The caller owns the PIN buffer and wipes it once afterwards.
    // verification touch sends no PIN and asks the helper for presence only. only, when
    // non-empty, limits the tries to those keys; the challenge itself stays whole so the
    // approval record still digests it. touch_missed is set only when every try that ran was
    // the helper's stage 7, error -4. Any other failure leaves it false and still returns denied.
    // Callers pass pin mode, a null touch_missed and an empty span for the unfiltered PIN path.
    // Those are not default arguments: this method is virtual.
    [[nodiscard]] virtual auto
    sign_listed(const ChallengeV2 &challenge, ByteView pin, const SeatHardwareApprovalGuard &guard,
                std::chrono::nanoseconds time_left, ApprovalVerification verification,
                bool *touch_missed, std::span<const HardwareKeyFingerprint> only)
        -> Result<SignedSeatKeyApproval> {
        static_cast<void>(challenge);
        static_cast<void>(pin);
        static_cast<void>(guard);
        static_cast<void>(time_left);
        static_cast<void>(verification);
        static_cast<void>(touch_missed);
        static_cast<void>(only);
        return std::unexpected{Error::unsupported_operation};
    }
};

struct SignedSeatHardwareApproval final {
    Bytes record;
    Bytes signature;
};

// This factory is the only authority boundary between the root control wire and the two
// independently checked target-proof stages. Production uses the fixed root-owned factory;
// tests may use the existing checked test factories with deterministic signatures.
class SeatAdmissionAuthority {
  public:
    virtual ~SeatAdmissionAuthority() = default;
    [[nodiscard]] virtual auto create_exchange(RootRetainedPopupBegin begin, SeatPopupClock &clock)
        -> Result<std::unique_ptr<AuthenticatedTargetExchange>> = 0;
    [[nodiscard]] virtual auto create_request_verifier(const SeatPopupTrustedTargetSession &session,
                                                       SeatPopupClock &clock)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>> = 0;
};

// All dependencies are root-owned for the controller lifetime. The controller receives no
// callback address, PIN, key mapping, or signing material through its wire methods.
struct SeatAdmissionControllerDependencies final {
    std::unique_ptr<SeatPopupClock> clock;
    std::unique_ptr<SeatPopupNonceSource> nonces;
    std::unique_ptr<SeatPopupLockSource> lock_source;
    std::unique_ptr<RootPopupReplyListener> reply_listener;
    std::unique_ptr<PopupAdmissionIssuer> issuer;
    std::unique_ptr<PopupAdmissionKeyResolver> key_resolver;
    std::unique_ptr<SeatAdmissionAuthority> authority;
};

// These values are retained by root configuration. The controller reads none of them from SAQ.
struct RootSeatAdmissionControllerConfiguration final {
    SeatPopupAdmissionPolicy admission_policy;
    SeatLockSourceConfiguration lock_source;
    UserId popup_uid{};
    PopupAdmissionIssuerConfiguration issuer;
};

// Root-owned implementation of the SAQ begin/admit/cancel state machine. This is deliberately
// transport-free: a later root socket server supplies kernel-authenticated frames to handle().
class RootSeatAdmissionController final {
  private:
    struct Pending;
    class DispatchVerifier;
    class ApprovalGuard;
    struct ConstructionToken final {
      private:
        friend class RootSeatAdmissionController;
        ConstructionToken() = default;
    };

  public:
    RootSeatAdmissionController(const RootSeatAdmissionController &) = delete;
    auto operator=(const RootSeatAdmissionController &) -> RootSeatAdmissionController & = delete;
    RootSeatAdmissionController(RootSeatAdmissionController &&) = delete;
    auto operator=(RootSeatAdmissionController &&) -> RootSeatAdmissionController & = delete;
    ~RootSeatAdmissionController();

    [[nodiscard]] static auto create_for_testing(SeatPopupAdmissionPolicy policy,
                                                 SeatAdmissionControllerDependencies dependencies)
        -> Result<std::unique_ptr<RootSeatAdmissionController>>;
    [[nodiscard]] static auto
    create_root_owned(RootSeatAdmissionControllerConfiguration configuration)
        -> Result<std::unique_ptr<RootSeatAdmissionController>>;

    // ConstructionToken confines ownership setup to the checked factory above.
    RootSeatAdmissionController(SeatPopupAdmissionPolicy policy,
                                SeatAdmissionControllerDependencies dependencies,
                                ConstructionToken) noexcept;

    // The fixed verifier-context socket binds to this one persistent service. It obtains context
    // only from a PUA/PUC issued by handle(), never from the control-wire caller.
    [[nodiscard]] auto popup_service() noexcept -> SeatPopupAdmissionService &;

    // Produces PAP2 from the retained verified challenge, or PAP4 naming the listed key that
    // signed. A touch success closes the card without a PIN. A missed touch, and every other
    // approval, consumes one PIN and returns no PIN to the client. Cancellation, lock, expiry
    // or helper failure consumes the attempt too.
    [[nodiscard]] auto sign_approval(const RequestId &request_id,
                                     SeatHardwareApprovalSigner &signer)
        -> Result<SignedSeatHardwareApproval>;
    // The root socket event loop calls this without a client request. It closes stale endpoints,
    // removes expired one-use state, and bounds retained begin records and tombstones.
    auto tick() -> void;

    // Never returns a transport error for a valid variant: denial is framed with the matching
    // operation so the caller can distinguish an exact refusal from a lost response.
    [[nodiscard]] auto handle(const SeatAdmissionWireRequestMessage &request)
        -> SeatAdmissionWireResponse;

  private:
    [[nodiscard]] static auto create(SeatPopupAdmissionPolicy policy,
                                     SeatAdmissionControllerDependencies dependencies)
        -> Result<std::unique_ptr<RootSeatAdmissionController>>;
    [[nodiscard]] auto begin(const SeatAdmissionBeginWireRequest &request)
        -> Result<SeatAdmissionBeginWireSuccess>;
    [[nodiscard]] auto admit(const SeatAdmissionWireRequest &request)
        -> Result<SeatAdmissionWireSuccess>;
    [[nodiscard]] auto cancel(const SeatAdmissionCancelWireRequest &request)
        -> Result<SeatAdmissionCancelWireSuccess>;
    auto retire_locked(const RequestId &request_id, std::chrono::nanoseconds deadline) -> void;
    auto prune_locked(std::chrono::nanoseconds now) -> void;

    // Taken under the controller lock at the start of an approval. touch_first is an unflagged
    // v4 challenge. The key vectors are the enrolled classes on that challenge.
    struct PreparedSigning final {
        ChallengeV2 challenge;
        std::optional<ApprovalRecordV2> fixed_record;
        std::chrono::nanoseconds deadline{};
        Nonce nonce;
        bool touch_first{false};
        std::vector<HardwareKeyFingerprint> touch_keys;
        std::vector<HardwareKeyFingerprint> pin_keys;
    };

    // stopped is set when the caller must return that error without the shared signature check.
    // A touch failure that is not a miss, and a PIN-path signing failure, leave it empty so the
    // shared check can log approval_signing_failed.
    struct SigningAttempt final {
        Result<SignedSeatKeyApproval> signed_approval{std::unexpected{Error::cancelled}};
        std::optional<Error> stopped;
    };

    [[nodiscard]] auto prepare_signing(const RequestId &request_id) -> Result<PreparedSigning>;
    [[nodiscard]] auto sign_touch_or_pin(const RequestId &request_id,
                                         SeatHardwareApprovalSigner &signer,
                                         const PreparedSigning &prepared,
                                         const ApprovalGuard &guard) -> SigningAttempt;

    SeatPopupAdmissionPolicy policy_;
    SeatAdmissionControllerDependencies dependencies_;
    // The service borrows the dispatch verifier, so it is declared later and destroyed first.
    std::unique_ptr<DispatchVerifier> dispatch_verifier_;
    std::unique_ptr<SeatPopupAdmissionService> popup_service_;
    std::mutex mutex_;
    std::map<std::array<std::byte, 16>, Pending> pending_;
    std::map<std::array<std::byte, 16>, std::chrono::nanoseconds> retired_;
};

} // namespace omarchy::privilege
