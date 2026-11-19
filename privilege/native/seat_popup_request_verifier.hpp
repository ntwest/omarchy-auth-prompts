#pragma once

#include "broker.hpp"
#include "seat_popup_service.hpp"
#include "target_exchange_wire.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <utility>

namespace omarchy::privilege {

inline constexpr auto maximum_begin_to_probe_age = std::chrono::seconds{5};

class PopupSignedRecordVerifier {
  public:
    virtual ~PopupSignedRecordVerifier() = default;
    [[nodiscard]] virtual auto verify_target_challenge(const MachineIdentity &target_broker,
                                                       ByteView record, ByteView signature) const
        -> Result<void> = 0;
    [[nodiscard]] virtual auto verify_origin_proof(const MachineIdentity &requester_broker,
                                                   ByteView record, ByteView signature) const
        -> Result<void> = 0;
    [[nodiscard]] virtual auto verify_target_admission_probe(const MachineIdentity &target_broker,
                                                             ByteView record,
                                                             ByteView signature) const
        -> Result<void> = 0;
};

class PopupAccountResolver {
  public:
    virtual ~PopupAccountResolver() = default;
    [[nodiscard]] virtual auto name_for(UserId uid) const -> Result<Bytes> = 0;
};

class AuthenticatedTargetExchange;

// This value is retained by the root seat-control service between its begin and admit operations.
// Its bytes are copied before the service returns the seat nonce; relay input never owns this
// state.
struct RootRetainedPopupBegin final {
    RouteId route_id;
    Bytes target_challenge_record;
    Bytes target_challenge_signature;
    Bytes origin_proof_record;
    Bytes origin_proof_signature;
    Nonce seat_nonce;
    std::chrono::nanoseconds receipt_at{};
};

// Produced only by the authenticated target-exchange state. Relay input must never construct it.
class SeatPopupTrustedTargetSession final {
  public:
    [[nodiscard]] auto route_id() const noexcept -> const RouteId & { return route_id_; }
    [[nodiscard]] auto target_boot_identity() const noexcept -> const BootIdentity & {
        return target_boot_identity_;
    }
    [[nodiscard]] auto target_deadline() const noexcept -> std::chrono::nanoseconds {
        return target_deadline_;
    }
    [[nodiscard]] auto target_probe_receipt() const noexcept -> std::chrono::nanoseconds {
        return target_probe_receipt_;
    }
    [[nodiscard]] auto has_exact_begin_records() const noexcept -> bool {
        return !target_challenge_record_.empty();
    }
    [[nodiscard]] auto target_challenge_record() const noexcept -> const Bytes & {
        return target_challenge_record_;
    }
    [[nodiscard]] auto target_challenge_signature() const noexcept -> const Bytes & {
        return target_challenge_signature_;
    }
    [[nodiscard]] auto origin_proof_record() const noexcept -> const Bytes & {
        return origin_proof_record_;
    }
    [[nodiscard]] auto origin_proof_signature() const noexcept -> const Bytes & {
        return origin_proof_signature_;
    }

  private:
    friend class AuthenticatedTargetExchange;
    friend class RootSeatPopupRequestVerifier;

    SeatPopupTrustedTargetSession(RouteId route_id, BootIdentity target_boot_identity,
                                  std::chrono::nanoseconds target_deadline,
                                  std::chrono::nanoseconds target_probe_receipt,
                                  Bytes target_challenge_record = {},
                                  Bytes target_challenge_signature = {},
                                  Bytes origin_proof_record = {},
                                  Bytes origin_proof_signature = {}) noexcept
        : route_id_{route_id}, target_boot_identity_{std::move(target_boot_identity)},
          target_deadline_{target_deadline}, target_probe_receipt_{target_probe_receipt},
          target_challenge_record_{std::move(target_challenge_record)},
          target_challenge_signature_{std::move(target_challenge_signature)},
          origin_proof_record_{std::move(origin_proof_record)},
          origin_proof_signature_{std::move(origin_proof_signature)} {}

    RouteId route_id_;
    BootIdentity target_boot_identity_;
    std::chrono::nanoseconds target_deadline_{};
    std::chrono::nanoseconds target_probe_receipt_{};
    Bytes target_challenge_record_;
    Bytes target_challenge_signature_;
    Bytes origin_proof_record_;
    Bytes origin_proof_signature_;
};

// Holds a root-retained begin record until one exact target-signed TAP proof consumes its nonce.
// A second admit attempt always fails, including one with the same proof bytes.
class AuthenticatedTargetExchange final {
  private:
    struct ConstructionToken final {};

  public:
    [[nodiscard]] static auto create_root_owned(RootRetainedPopupBegin begin, SeatPopupClock &clock)
        -> Result<std::unique_ptr<AuthenticatedTargetExchange>>;
    [[nodiscard]] static auto
    create_for_testing(std::shared_ptr<const RootPolicy> policy, RootRetainedPopupBegin begin,
                       SeatPopupClock &clock,
                       std::unique_ptr<PopupSignedRecordVerifier> signature_verifier)
        -> Result<std::unique_ptr<AuthenticatedTargetExchange>>;

    AuthenticatedTargetExchange(const AuthenticatedTargetExchange &) = delete;
    auto operator=(const AuthenticatedTargetExchange &) -> AuthenticatedTargetExchange & = delete;
    AuthenticatedTargetExchange(AuthenticatedTargetExchange &&) = delete;
    auto operator=(AuthenticatedTargetExchange &&) -> AuthenticatedTargetExchange & = delete;
    ~AuthenticatedTargetExchange() = default;

    // ConstructionToken is private, so callers can use only the checked factories above.
    AuthenticatedTargetExchange(
        ConstructionToken, std::shared_ptr<const RootPolicy> policy, RootRetainedPopupBegin begin,
        SeatPopupClock &clock,
        std::unique_ptr<PopupSignedRecordVerifier> signature_verifier) noexcept
        : policy_{std::move(policy)}, begin_{std::move(begin)}, clock_{clock},
          signature_verifier_{std::move(signature_verifier)} {}

    [[nodiscard]] auto admit(ByteView target_live_proof_record,
                             ByteView target_live_proof_signature)
        -> Result<SeatPopupTrustedTargetSession>;

  private:
    std::shared_ptr<const RootPolicy> policy_;
    RootRetainedPopupBegin begin_;
    SeatPopupClock &clock_;
    std::unique_ptr<PopupSignedRecordVerifier> signature_verifier_;
    std::atomic_bool consumed_{false};
};

class RootSeatPopupRequestVerifier final : public SeatPopupRequestVerifier {
  private:
    struct ConstructionToken final {};

  public:
    [[nodiscard]] static auto create_root_owned(const SeatPopupTrustedTargetSession &target_session,
                                                SeatPopupClock &clock)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>>;
    [[nodiscard]] static auto
    create_for_testing(std::shared_ptr<const RootPolicy> policy, RouteId target_route_id,
                       BootIdentity target_boot_identity, SeatPopupClock &clock,
                       std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
                       std::unique_ptr<PopupAccountResolver> account_resolver)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>>;
    [[nodiscard]] static auto
    create_for_testing(std::shared_ptr<const RootPolicy> policy,
                       SeatPopupTrustedTargetSession target_session, SeatPopupClock &clock,
                       std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
                       std::unique_ptr<PopupAccountResolver> account_resolver)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>>;

    RootSeatPopupRequestVerifier(const RootSeatPopupRequestVerifier &) = delete;
    auto operator=(const RootSeatPopupRequestVerifier &) -> RootSeatPopupRequestVerifier & = delete;
    RootSeatPopupRequestVerifier(RootSeatPopupRequestVerifier &&) = delete;
    auto operator=(RootSeatPopupRequestVerifier &&) -> RootSeatPopupRequestVerifier & = delete;
    ~RootSeatPopupRequestVerifier() override = default;

    // ConstructionToken is private, so callers can use only the checked factories above.
    RootSeatPopupRequestVerifier(std::shared_ptr<const RootPolicy> policy,
                                 SeatPopupTrustedTargetSession target_session,
                                 SeatPopupClock &clock,
                                 std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
                                 std::unique_ptr<PopupAccountResolver> account_resolver,
                                 ConstructionToken) noexcept;

    [[nodiscard]] auto verify(const SeatPopupAdmissionRequest &request)
        -> Result<VerifiedSeatPopupAdmission> override;
    // The seat's own route flag. Touch-first is an unflagged v4 challenge; key choice stays
    // today's one PIN for the listed handles.
    [[nodiscard]] auto offers_key_choice() const noexcept -> bool;
    // Enrollment class of one displayed key. A key with no enrollment is pin.
    [[nodiscard]] auto approval_factor(const HardwareKeyFingerprint &key) const noexcept
        -> ApprovalFactor;

  private:
    std::shared_ptr<const RootPolicy> policy_;
    SeatPopupTrustedTargetSession target_session_;
    SeatPopupClock &clock_;
    std::unique_ptr<PopupSignedRecordVerifier> signature_verifier_;
    std::unique_ptr<PopupAccountResolver> account_resolver_;
};

} // namespace omarchy::privilege
