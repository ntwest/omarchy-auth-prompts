#pragma once

#include "types.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>

namespace omarchy::privilege {

// This namespace is separate from invocation, approval, origin, and status signatures. A
// production adapter must select a key/domain dedicated to seat_observation_v1.
enum class SeatObservationSignaturePurpose : std::uint8_t {
    seat_observation_v1 = 0xB6U,
};

enum class SeatObservationState : std::uint8_t {
    unlocked,
    locked,
    uncertain,
};

// The target creates this context from its root-owned route policy and held job. It obtains the
// seat boot identity from an authenticated seat proof before the request starts. The context is
// never decoded from a seat response or accepted from a requester transport.
struct SeatObservationContext final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_preflight_nonce;
    MachineIdentity seat_broker;
    BootIdentity seat_boot_identity;
};

// The seat signs this complete value. Production transport must canonicalize its received
// representation before constructing this value for the verifier.
struct SeatObservation final {
    SeatObservationContext context;
    Nonce freshness_nonce;
    std::uint64_t sequence{};
    SeatObservationState state{SeatObservationState::uncertain};
};

struct SignedSeatObservation final {
    SeatObservation observation;
    Bytes signature;
};

struct SeatFreshnessChallenge final {
    SeatObservationContext context;
    Nonce freshness_nonce;
    std::uint64_t sequence{};
};

class SeatObservationVerifier {
  public:
    virtual ~SeatObservationVerifier() = default;
    [[nodiscard]] virtual auto verify_seat_observation(SeatObservationSignaturePurpose purpose,
                                                       const MachineIdentity &identity,
                                                       const SeatObservation &observation,
                                                       ByteView signature) const
        -> Result<void> = 0;
};

class SeatObservationNonceSource {
  public:
    virtual ~SeatObservationNonceSource() = default;
    // Production supplies cryptographically unpredictable nonces. Repeating an active nonce is
    // refused by the target; callers must not derive values from request data or a counter.
    [[nodiscard]] virtual auto next() -> Result<Nonce> = 0;
};

class SeatObservationClock {
  public:
    virtual ~SeatObservationClock() = default;
    [[nodiscard]] virtual auto now() const noexcept -> std::chrono::nanoseconds = 0;
};

struct SeatObservationPolicy final {
    std::size_t maximum_pending{};
    // Used request IDs remain tombstoned until this session is destroyed. The controller creates
    // a replacement session only after every held job using this one is closed, so a bounded
    // tombstone set cannot permit a replay against a live job.
    std::size_t maximum_tracked_requests{};
};

// Each challenge expires this long after the target issues it. A late reply does not move that
// deadline, so the next observation must arrive before the previous one. After the first reply the
// seat also waits one observation interval. The steady-state gap is two route round trips plus two
// intervals. The begin window still admits a route of just under five seconds, and the default
// interval is half a second. One extra second covers local signing.
inline constexpr auto seat_observation_freshness_lifetime = std::chrono::seconds{12};

// This target-side state machine owns the current one-use nonce for each held request. It has no
// transport, controller, execution, or approval interface. The target must call is_fresh()
// immediately before commitment while serializing that check with cancellation. A broker restart
// cancels every held job and creates fresh random request IDs; it never restores this state, so a
// response signed before restart cannot bind a new job.
class SeatObservationSession final {
  private:
    struct Pending final {
        SeatObservationContext context;
        Nonce freshness_nonce;
        std::uint64_t expected_sequence{1U};
        std::chrono::nanoseconds expires_at{};
        std::chrono::nanoseconds last_unlocked_at{};
        std::chrono::nanoseconds last_unlocked_fresh_until{};
        bool has_unlocked_observation{};
        bool nonce_outstanding{};
        bool verification_in_flight{};
        bool terminal{};
    };

    class ConstructionToken final {
      private:
        friend class SeatObservationSession;
        ConstructionToken() = default;
    };

  public:
    SeatObservationSession(const SeatObservationSession &) = delete;
    auto operator=(const SeatObservationSession &) -> SeatObservationSession & = delete;
    SeatObservationSession(SeatObservationSession &&) = delete;
    auto operator=(SeatObservationSession &&) -> SeatObservationSession & = delete;
    ~SeatObservationSession() = default;

    [[nodiscard]] static auto
    create(SeatObservationPolicy policy, SeatObservationNonceSource &nonces,
           SeatObservationVerifier &verifier, const SeatObservationClock &clock)
        -> Result<std::unique_ptr<SeatObservationSession>>;

    // Public only so std::make_unique can retain sole ownership. ConstructionToken confines
    // construction to create(), which validates the policy.
    SeatObservationSession(SeatObservationPolicy policy, SeatObservationNonceSource &nonces,
                           SeatObservationVerifier &verifier, const SeatObservationClock &clock,
                           ConstructionToken) noexcept
        : policy_{policy}, nonces_{nonces}, verifier_{verifier}, clock_{clock} {}

    // Starts exactly one request. A repeated request ID, including after retire(), is refused for
    // the session lifetime. Retire closes request state but preserves its bounded tombstone.
    [[nodiscard]] auto begin(const SeatObservationContext &context)
        -> Result<SeatFreshnessChallenge>;
    // Issues the next nonce only after the previous unlocked observation was accepted.
    [[nodiscard]] auto issue_next(const RequestId &request_id) -> Result<SeatFreshnessChallenge>;
    // A valid locked or uncertain signed observation terminally cancels this request. A bad
    // signature or mismatched field does not consume the outstanding nonce.
    [[nodiscard]] auto accept(const SignedSeatObservation &submission) -> Result<void>;
    // Requires an accepted unlocked observation no more than two seconds old on this target's
    // monotonic clock. It is the pre-commit check; callers serialize it with cancellation.
    [[nodiscard]] auto is_fresh(const RequestId &request_id) const -> Result<void>;
    // The root controller releases terminal request state only after closing its held job.
    [[nodiscard]] auto retire(const RequestId &request_id) -> Result<void>;

  private:
    [[nodiscard]] auto issue_locked(Pending &pending) -> Result<SeatFreshnessChallenge>;
    [[nodiscard]] static auto last_unlocked_expired(const Pending &pending,
                                                    std::chrono::nanoseconds now) noexcept -> bool;

    SeatObservationPolicy policy_;
    SeatObservationNonceSource &nonces_;
    SeatObservationVerifier &verifier_;
    const SeatObservationClock &clock_;
    mutable std::mutex mutex_;
    std::map<std::array<std::byte, 16>, Pending> pending_;
    std::set<std::array<std::byte, 16>> used_request_ids_;
};

} // namespace omarchy::privilege
