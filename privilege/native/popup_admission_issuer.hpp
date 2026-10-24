#pragma once

#include "seat_popup_service.hpp"
#include "types.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <utility>

namespace omarchy::privilege {

// The root service fixes both values before it accepts any request. The caller of issue() cannot
// select a key, helper, issuer, or signature domain.
struct PopupAdmissionIssuerConfiguration final {
    std::filesystem::path private_key;
    MachineIdentity issuer;
};

// This deliberately narrow seam exposes only the B7 operation. It is not a generic signer and
// cannot be used to select another helper purpose or a private key.
class PopupAdmissionRecordSigner {
  public:
    virtual ~PopupAdmissionRecordSigner() = default;
    [[nodiscard]] virtual auto sign_popup_admission_v1(ByteView canonical_record)
        -> Result<Bytes> = 0;
};

// Root-only adapter for signed PUA v1 records. The production factory requires a root-owned
// fixed helper and private key; create_for_testing exists only to exercise its binding checks.
class RootPopupAdmissionIssuer final : public PopupAdmissionIssuer {
  public:
    [[nodiscard]] static auto create_root_owned(PopupAdmissionIssuerConfiguration configuration)
        -> Result<std::unique_ptr<RootPopupAdmissionIssuer>>;
    [[nodiscard]] static auto create_for_testing(MachineIdentity issuer,
                                                 std::unique_ptr<PopupAdmissionRecordSigner> signer)
        -> Result<std::unique_ptr<RootPopupAdmissionIssuer>>;

    RootPopupAdmissionIssuer(const RootPopupAdmissionIssuer &) = delete;
    auto operator=(const RootPopupAdmissionIssuer &) -> RootPopupAdmissionIssuer & = delete;
    RootPopupAdmissionIssuer(RootPopupAdmissionIssuer &&) = delete;
    auto operator=(RootPopupAdmissionIssuer &&) -> RootPopupAdmissionIssuer & = delete;
    ~RootPopupAdmissionIssuer() override = default;

    // Public only so std::make_unique can retain sole ownership. The factories validate the
    // identity and production root-owned configuration before constructing this adapter.
    RootPopupAdmissionIssuer(MachineIdentity issuer,
                             std::unique_ptr<PopupAdmissionRecordSigner> signer) noexcept
        : issuer_{std::move(issuer)}, signer_{std::move(signer)} {}

    [[nodiscard]] auto issue(const PopupAdmission &admission)
        -> Result<SignedPopupAdmission> override;

  private:
    MachineIdentity issuer_;
    std::unique_ptr<PopupAdmissionRecordSigner> signer_;
};

#if defined(OMARCHY_PRIVILEGE_POPUP_ADMISSION_ISSUER_TEST_ACCESS)
// This test-only entry exercises the production bounded-write primitive with a stalled peer.
[[nodiscard]] auto popup_admission_issuer_write_all_for_test(int descriptor, ByteView contents,
                                                             std::chrono::milliseconds timeout)
    -> bool;
#endif

} // namespace omarchy::privilege
