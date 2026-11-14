#pragma once

#include "popup_admission.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <vector>

namespace omarchy::privilege {

namespace detail {
struct SeatPopupAdmissionTestAccess;
}

// A production adapter verifies the exact target challenge, requester origin proof, and enrolled
// route before returning this value. It must derive the card, key, broker identities, and target
// challenge digest from those records; the user-session caller cannot supply a trusted card.
struct SeatPopupAdmissionRequest final {
    RouteId route_id;
    Bytes target_challenge_record;
    Bytes target_challenge_signature;
    Bytes origin_proof_record;
    Bytes origin_proof_signature;
};

struct VerifiedSeatPopupAdmission final {
    RequestId request_id;
    RouteId route_id;
    ChallengeDigest target_challenge_digest;
    PopupAdmissionCard card;
    MachineIdentity issuer_broker;
    BootIdentity issuer_boot_identity;
    MachineIdentity approval_seat;
    // For a v2 challenge, the challenge's selected key. For a v4 challenge, key_set_fingerprint
    // of allowed_keys; it fills the PUA record's one key slot and the card's key field.
    HardwareKeyFingerprint selected_key;
    // Empty for a v2 challenge. For a v4 challenge, the verified list in challenge order.
    std::vector<HardwareKeyFingerprint> allowed_keys;
};

class SeatPopupRequestVerifier {
  public:
    virtual ~SeatPopupRequestVerifier() = default;
    [[nodiscard]] virtual auto verify(const SeatPopupAdmissionRequest &request)
        -> Result<VerifiedSeatPopupAdmission> = 0;
};

enum class SeatPopupLockState : std::uint8_t {
    unlocked,
    locked,
    uncertain,
};

class SeatPopupLockSource {
  public:
    virtual ~SeatPopupLockSource() = default;
    [[nodiscard]] virtual auto state() const -> Result<SeatPopupLockState> = 0;
};

class SeatPopupClock {
  public:
    virtual ~SeatPopupClock() = default;
    [[nodiscard]] virtual auto now() const noexcept -> std::chrono::nanoseconds = 0;
};

class SeatPopupReplyGuard {
  public:
    virtual ~SeatPopupReplyGuard() = default;
    [[nodiscard]] virtual auto check() const -> Result<void> = 0;
};

class SeatPopupNonceSource {
  public:
    virtual ~SeatPopupNonceSource() = default;
    [[nodiscard]] virtual auto next() -> Result<Nonce> = 0;
};

struct RootPopupReplyIdentity final {
    Bytes abstract_socket_address;
    UserId uid{};
    ProcessId pid{};
    ProcessStartIdentity start_identity{};
};

// The production endpoint owns an AF_UNIX listener as root. receive_pin() must check the live
// peer credentials and process start identity before returning data, bind the exact canonical
// request key, and it may return one value.
class RootPopupReplyEndpoint {
  public:
    virtual ~RootPopupReplyEndpoint() = default;
    [[nodiscard]] virtual auto identity() const -> const RootPopupReplyIdentity & = 0;
    [[nodiscard]] virtual auto receive_pin(const RequestId &request_id, ByteView request_key,
                                           std::chrono::nanoseconds deadline) -> Result<Bytes> = 0;
    [[nodiscard]] virtual auto
    receive_pin_guarded(const RequestId &request_id, ByteView request_key,
                        std::chrono::nanoseconds deadline, const SeatPopupReplyGuard *guard)
        -> Result<Bytes> {
        if (guard != nullptr) {
            const auto live = guard->check();
            if (!live.has_value()) {
                return std::unexpected{live.error()};
            }
        }
        return receive_pin(request_id, request_key, deadline);
    }
    // After a PIN is accepted, this nonblocking check accepts only the same endpoint's exact C
    // frame. A wrong, malformed, or incomplete peer reply is rejected without affecting signing.
    [[nodiscard]] virtual auto check_cancellation(const RequestId &, ByteView,
                                                  std::chrono::nanoseconds) -> Result<void> {
        return {};
    }
};

class RootPopupReplyListener {
  public:
    virtual ~RootPopupReplyListener() = default;
    [[nodiscard]] virtual auto open(const RequestId &request_id)
        -> Result<std::unique_ptr<RootPopupReplyEndpoint>> = 0;
};

class PopupAdmissionIssuer {
  public:
    virtual ~PopupAdmissionIssuer() = default;
    [[nodiscard]] virtual auto issue(const PopupAdmission &admission)
        -> Result<SignedPopupAdmission> = 0;
};

struct SeatPopupAdmissionPolicy final {
    std::size_t maximum_active{};
    std::size_t maximum_tracked_requests{};
    // This local seat-clock lifetime controls only when the fixed verifier may first open the
    // signed card. It cannot exceed the approved two-second freshness bound.
    std::chrono::nanoseconds admission_open_lifetime{};
    // This local cap limits the human PIN and touch window. The target's signed remaining
    // lifetime may shorten it, and the target independently enforces its own deadline.
    std::chrono::nanoseconds maximum_reply_lifetime{};
};

struct SeatPopupAdmissionReply final {
    PopupAdmissionCard card;
    SignedPopupAdmission admission;
    std::chrono::nanoseconds admission_open_deadline{};
    std::chrono::nanoseconds reply_deadline{};
};

// The shell supplies these bounded raw records through the future fixed context socket. They
// identify no authority by themselves: the root service compares each byte to its own pending
// admission before it returns a context.
struct PopupVerifierContextRequest final {
    ByteView admission_record;
    ByteView signature;
    ByteView card_record;
};

// This is the immutable per-request expectation for the fixed popup verifier. It comes only
// from a pending root admission after exact PUA and PUC comparison; it has no PIN or signing key.
struct PopupVerifierContext final {
    RequestId request_id;
    Bytes request_key;
    ChallengeDigest target_challenge_digest;
    MachineIdentity issuer_broker;
    BootIdentity issuer_boot_identity;
    MachineIdentity approval_seat;
    // A v2 card names one label. A v4 card leaves it empty, lists its labels here in challenge
    // order, and carries the key-set fingerprint; the response is then PVCR\x02.
    Bytes selected_key_label;
    std::vector<Bytes> allowed_key_labels;
    HardwareKeyFingerprint selected_key_fingerprint;
    RootPopupReplyIdentity reply_receiver;
};

// Root owns this service. It never accepts a reply address or a PIN from the user-session
// request. The user-session caller receives only a signed card and sends its answer to the
// endpoint that this service opened as root.
class SeatPopupAdmissionService final {
  private:
    struct Pending final {
        Pending() = default;
        Pending(const Pending &) = delete;
        auto operator=(const Pending &) -> Pending & = delete;
        Pending(Pending &&) = default;
        auto operator=(Pending &&) -> Pending & = default;
        ~Pending();

        SignedPopupAdmission admission;
        std::unique_ptr<RootPopupReplyEndpoint> endpoint;
        Bytes request_key;
        Bytes admission_record;
        Bytes card_record;
        std::chrono::nanoseconds reply_deadline{};
        bool verifier_context_claimed{};
    };

  public:
    // This move-only lease keeps the authenticated cancellation endpoint alive only while the
    // root hardware operation can still use the PIN. claim_pin() is private to the controller.
    struct ClaimedPin final {
      private:
        friend class SeatPopupAdmissionService;
        friend class RootSeatAdmissionController;
        friend struct detail::SeatPopupAdmissionTestAccess;
        ClaimedPin(Bytes pin_value, std::unique_ptr<RootPopupReplyEndpoint> endpoint_value,
                   RequestId request_id_value, Bytes request_key_value,
                   std::chrono::nanoseconds deadline_value) noexcept;

      public:
        ClaimedPin(const ClaimedPin &) = delete;
        auto operator=(const ClaimedPin &) -> ClaimedPin & = delete;
        ClaimedPin(ClaimedPin &&) = default;
        auto operator=(ClaimedPin &&) -> ClaimedPin & = delete;
        ~ClaimedPin();

        [[nodiscard]] auto check_cancellation() -> Result<void>;

      private:
        Bytes pin;
        std::unique_ptr<RootPopupReplyEndpoint> endpoint;
        RequestId request_id;
        Bytes request_key;
        std::chrono::nanoseconds deadline{};
        bool cancelled{};
    };

  private:
    class ConstructionToken final {
      private:
        friend class SeatPopupAdmissionService;
        ConstructionToken() = default;
    };

  public:
    SeatPopupAdmissionService(const SeatPopupAdmissionService &) = delete;
    auto operator=(const SeatPopupAdmissionService &) -> SeatPopupAdmissionService & = delete;
    SeatPopupAdmissionService(SeatPopupAdmissionService &&) = delete;
    auto operator=(SeatPopupAdmissionService &&) -> SeatPopupAdmissionService & = delete;
    ~SeatPopupAdmissionService() = default;

    [[nodiscard]] static auto
    create(SeatPopupAdmissionPolicy policy, SeatPopupRequestVerifier &request_verifier,
           SeatPopupLockSource &lock_source, SeatPopupClock &clock, SeatPopupNonceSource &nonces,
           RootPopupReplyListener &reply_listener, PopupAdmissionIssuer &issuer,
           PopupAdmissionKeyResolver &key_resolver)
        -> Result<std::unique_ptr<SeatPopupAdmissionService>>;

    SeatPopupAdmissionService(SeatPopupAdmissionPolicy policy,
                              SeatPopupRequestVerifier &request_verifier,
                              SeatPopupLockSource &lock_source, SeatPopupClock &clock,
                              SeatPopupNonceSource &nonces, RootPopupReplyListener &reply_listener,
                              PopupAdmissionIssuer &issuer, PopupAdmissionKeyResolver &key_resolver,
                              ConstructionToken) noexcept
        : policy_{policy}, request_verifier_{request_verifier}, lock_source_{lock_source},
          clock_{clock}, nonces_{nonces}, reply_listener_{reply_listener}, issuer_{issuer},
          key_resolver_{key_resolver} {}

    // Serializes one request ID. A lock transition, nonce failure, endpoint mismatch, or signer
    // refusal leaves no active endpoint. The verifier is called before any root reply endpoint
    // opens, and the lock state is checked again after that potentially slow verification.
    [[nodiscard]] auto admit(const SeatPopupAdmissionRequest &request)
        -> Result<SeatPopupAdmissionReply>;
    // Cancels the exact pending request. Endpoint destruction closes the root listener.
    [[nodiscard]] auto cancel(const RequestId &request_id) -> Result<void>;
    // Matches the exact raw PUA, signature, and PUC against a live pending admission, then
    // returns its root-derived verifier expectation once. A successful context lookup does not
    // consume the pending PIN reply. There is no production socket in this inactive component.
    [[nodiscard]] auto verifier_context(const PopupVerifierContextRequest &request)
        -> Result<PopupVerifierContext>;

  private:
    friend class RootSeatAdmissionController;
    friend struct detail::SeatPopupAdmissionTestAccess;
    // Only the root controller's hardware operation consumes the PIN in production. Deterministic
    // service tests define the otherwise incomplete test-access friend in their own translation
    // unit.
    [[nodiscard]] auto claim_pin(const RequestId &request_id, const SeatPopupReplyGuard *guard)
        -> Result<ClaimedPin>;
    [[nodiscard]] auto await_verifier_context(const RequestId &request_id,
                                              const SeatPopupReplyGuard &guard) -> Result<void>;
    [[nodiscard]] auto lock_is_unlocked() const -> Result<void>;
    [[nodiscard]] auto valid_verified_request(const SeatPopupAdmissionRequest &request,
                                              const VerifiedSeatPopupAdmission &verified)
        -> Result<void>;
    [[nodiscard]] auto issue_pending(const VerifiedSeatPopupAdmission &verified,
                                     std::chrono::nanoseconds receipt_at) -> Result<Pending>;
    [[nodiscard]] auto store_pending(const RequestId &request_id, Pending pending) -> Result<void>;
    [[nodiscard]] auto complete_reserved(const VerifiedSeatPopupAdmission &verified,
                                         std::chrono::nanoseconds receipt_at)
        -> Result<SeatPopupAdmissionReply>;
    [[nodiscard]] auto reserve(const RequestId &request_id) -> Result<void>;
    auto release_reservation(const RequestId &request_id) noexcept -> void;
    auto prune_expired_locked(std::chrono::nanoseconds now)
        -> std::vector<std::unique_ptr<RootPopupReplyEndpoint>>;
    [[nodiscard]] static auto request_key(const RequestId &request_id) noexcept
        -> std::array<std::byte, 16>;

    SeatPopupAdmissionPolicy policy_;
    SeatPopupRequestVerifier &request_verifier_;
    SeatPopupLockSource &lock_source_;
    SeatPopupClock &clock_;
    SeatPopupNonceSource &nonces_;
    RootPopupReplyListener &reply_listener_;
    PopupAdmissionIssuer &issuer_;
    PopupAdmissionKeyResolver &key_resolver_;
    std::mutex mutex_;
    std::condition_variable context_changed_;
    std::map<std::array<std::byte, 16>, Pending> pending_;
    std::map<std::array<std::byte, 16>, std::chrono::nanoseconds> tracked_requests_;
    std::set<std::array<std::byte, 16>> reservations_;
};

} // namespace omarchy::privilege
