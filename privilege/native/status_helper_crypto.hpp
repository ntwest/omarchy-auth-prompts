#pragma once

#include "seat_inbox_controller.hpp"
#include "status_session.hpp"
#include "target_exchange_wire.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <utility>

namespace omarchy::privilege {

struct StatusHelperCryptoConfiguration final {
    std::filesystem::path signing_key;
};

// Root-only adapter for the dedicated PST v1 status signature domain. It invokes only the
// installed, root-owned helpers and never accepts a helper path from an RPC caller.
class StatusHelperCrypto final : public StatusRecordSigner, public StatusRecordVerifier {
  public:
    // The helper permits five seconds of signing plus bounded termination cleanup. Keep this
    // conservative reserve in a target admission proof so its declared lifetime remains valid
    // when the helper returns.
    [[nodiscard]] static constexpr auto target_admission_signing_reserve() noexcept
        -> std::chrono::seconds {
        return std::chrono::seconds{6};
    }

    [[nodiscard]] static auto create(StatusHelperCryptoConfiguration configuration)
        -> Result<std::unique_ptr<StatusHelperCrypto>>;

    // Public only so std::make_unique can retain sole ownership. create() validates the
    // configuration before constructing this root-only adapter.
    explicit StatusHelperCrypto(StatusHelperCryptoConfiguration configuration)
        : configuration_{std::move(configuration)} {}

    StatusHelperCrypto(const StatusHelperCrypto &) = delete;
    auto operator=(const StatusHelperCrypto &) -> StatusHelperCrypto & = delete;
    StatusHelperCrypto(StatusHelperCrypto &&) = delete;
    auto operator=(StatusHelperCrypto &&) -> StatusHelperCrypto & = delete;
    ~StatusHelperCrypto() override = default;

    [[nodiscard]] auto sign_status(StatusSignaturePurpose purpose, ByteView record) const
        -> Result<Bytes> override;
    [[nodiscard]] auto verify_status(StatusSignaturePurpose purpose,
                                     const MachineIdentity &identity, ByteView record,
                                     ByteView signature) const -> Result<void> override;
    [[nodiscard]] auto sign_target_result(const TargetExecutionResult &state,
                                          const MachineIdentity &target_broker) const
        -> Result<SignedTargetExecutionResult>;
    [[nodiscard]] auto verify_target_result(const SignedTargetExecutionResult &result,
                                            const MachineIdentity &target_broker) const
        -> Result<void>;
    [[nodiscard]] auto sign_target_admission_probe(const TargetAdmissionProbe &probe,
                                                   const MachineIdentity &target_broker) const
        -> Result<SignedTargetAdmissionProbe>;
    [[nodiscard]] auto verify_target_admission_probe(const SignedTargetAdmissionProbe &probe,
                                                     const MachineIdentity &target_broker) const
        -> Result<void>;
    // SIC is signed by the enrolled seat broker under its dedicated purpose. The caller still
    // compares the decoded claim with its locally retained route and live relay binding.
    [[nodiscard]] auto verify_seat_inbox_controller_claim(ByteView record, ByteView signature,
                                                          const MachineIdentity &seat_broker) const
        -> Result<void>;

  private:
    StatusHelperCryptoConfiguration configuration_;
};

} // namespace omarchy::privilege
