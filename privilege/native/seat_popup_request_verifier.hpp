#pragma once

#include "broker.hpp"
#include "seat_popup_service.hpp"

#include <memory>
#include <utility>

namespace omarchy::privilege {

class PopupSignedRecordVerifier {
  public:
    virtual ~PopupSignedRecordVerifier() = default;
    [[nodiscard]] virtual auto verify_target_challenge(const MachineIdentity &target_broker,
                                                       ByteView record, ByteView signature) const
        -> Result<void> = 0;
    [[nodiscard]] virtual auto verify_origin_proof(const MachineIdentity &requester_broker,
                                                   ByteView record, ByteView signature) const
        -> Result<void> = 0;
};

class PopupAccountResolver {
  public:
    virtual ~PopupAccountResolver() = default;
    [[nodiscard]] virtual auto name_for(UserId uid) const -> Result<Bytes> = 0;
};

class AuthenticatedTargetExchange;

// Produced only by the authenticated target-exchange state. Relay input must never construct it.
class SeatPopupTrustedTargetSession final {
  public:
    [[nodiscard]] auto route_id() const noexcept -> const RouteId & { return route_id_; }
    [[nodiscard]] auto target_boot_identity() const noexcept -> const BootIdentity & {
        return target_boot_identity_;
    }

  private:
    friend class AuthenticatedTargetExchange;
    friend class RootSeatPopupRequestVerifier;

    SeatPopupTrustedTargetSession(RouteId route_id, BootIdentity target_boot_identity) noexcept
        : route_id_{route_id}, target_boot_identity_{std::move(target_boot_identity)} {}

    RouteId route_id_;
    BootIdentity target_boot_identity_;
};

class RootSeatPopupRequestVerifier final : public SeatPopupRequestVerifier {
  public:
    [[nodiscard]] static auto create_root_owned(const SeatPopupTrustedTargetSession &target_session)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>>;
    [[nodiscard]] static auto
    create_for_testing(std::shared_ptr<const RootPolicy> policy, RouteId target_route_id,
                       BootIdentity target_boot_identity,
                       std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
                       std::unique_ptr<PopupAccountResolver> account_resolver)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>>;

    RootSeatPopupRequestVerifier(const RootSeatPopupRequestVerifier &) = delete;
    auto operator=(const RootSeatPopupRequestVerifier &) -> RootSeatPopupRequestVerifier & = delete;
    RootSeatPopupRequestVerifier(RootSeatPopupRequestVerifier &&) = delete;
    auto operator=(RootSeatPopupRequestVerifier &&) -> RootSeatPopupRequestVerifier & = delete;
    ~RootSeatPopupRequestVerifier() override = default;

    RootSeatPopupRequestVerifier(std::shared_ptr<const RootPolicy> policy,
                                 SeatPopupTrustedTargetSession target_session,
                                 std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
                                 std::unique_ptr<PopupAccountResolver> account_resolver) noexcept;

    [[nodiscard]] auto verify(const SeatPopupAdmissionRequest &request)
        -> Result<VerifiedSeatPopupAdmission> override;

  private:
    std::shared_ptr<const RootPolicy> policy_;
    SeatPopupTrustedTargetSession target_session_;
    std::unique_ptr<PopupSignedRecordVerifier> signature_verifier_;
    std::unique_ptr<PopupAccountResolver> account_resolver_;
};

} // namespace omarchy::privilege
